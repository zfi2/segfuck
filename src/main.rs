use clap::Parser;
use elf::abi;
use elf::endian::AnyEndian;
use elf::file::Class;
use elf::segment::ProgramHeader;
use elf::ElfBytes;
use std::error::Error;
use std::fs;

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    #[clap(short, long)]
    input: String,
    #[clap(short, long)]
    output: String,
    #[clap(short, long)]
    jumps: u32,
}

fn create_jump(ip: u64, destination: u64) -> [u8; 5] {
    let mut code = [0xE9u8, 0, 0, 0, 0]; // JMP rel32
    let offset = destination.wrapping_sub(ip).wrapping_sub(5) as u32;
    code[1..5].copy_from_slice(&offset.to_le_bytes());
    code
}

fn write_u16_le(slice: &mut [u8], offset: usize, value: u16) {
    slice[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}
fn write_u32_le(slice: &mut [u8], offset: usize, value: u32) {
    slice[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
fn write_u64_le(slice: &mut [u8], offset: usize, value: u64) {
    slice[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn patch(args: &Args) -> Result<(), Box<dyn Error>> {
    let mut file_bytes = fs::read(&args.input)?;

    let elf_obj = match ElfBytes::<AnyEndian>::minimal_parse(file_bytes.as_slice()) {
        Ok(parsed_elf) => parsed_elf,
        Err(e) => return Err(format!("Failed to parse ELF file: {}", e).into()),
    };

    let is_64bit = match elf_obj.ehdr.class {
        Class::ELF64 => true,
        Class::ELF32 => false,
        _ => return Err("Unsupported ELF class".into()),
    };
    log::debug!("ELF Class: {}, Endian: {:?}", if is_64bit { "64-bit" } else { "32-bit" }, elf_obj.ehdr.endianness);

    let orig_entry_point_from_elf = elf_obj.ehdr.e_entry;
    let original_e_phnum = elf_obj.ehdr.e_phnum;
    let original_e_phoff = elf_obj.ehdr.e_phoff;
    let original_e_phentsize = elf_obj.ehdr.e_phentsize;
    log::debug!("Original: EntryPoint={:#x}, e_phnum={}, e_phoff={:#x}, e_phentsize={}", 
        orig_entry_point_from_elf, original_e_phnum, original_e_phoff, original_e_phentsize);

    if original_e_phentsize == 0 && original_e_phnum > 0 {
        return Err(format!("e_phentsize is 0 but e_phnum ({}) > 0, invalid ELF header.", original_e_phnum).into());
    }

    let phdrs_vec: Vec<ProgramHeader> = match elf_obj.segments() {
        Some(segment_table) => segment_table.into_iter().collect(),
        None => return Err("Failed to retrieve segment/program headers.".into()),
    };

    let mut note_phdr_for_code_cave_opt: Option<(usize, u64)> = None; 
    for (idx, phdr_item) in phdrs_vec.iter().enumerate() {
        let phdr_struct_offset_in_file = original_e_phoff + (idx as u64 * original_e_phentsize as u64);
        if phdr_item.p_type == abi::PT_NOTE && note_phdr_for_code_cave_opt.is_none() {
            note_phdr_for_code_cave_opt = Some((idx, phdr_struct_offset_in_file));
            break; 
        }
    }
    let (_code_cave_note_idx, code_cave_phdr_sfo) = 
        note_phdr_for_code_cave_opt.ok_or("No PT_NOTE segment found for code cave.")?;

    // Code cave setup
    let page_size: u64 = 0x1000;
    let mut max_vaddr_plus_memsz: u64 = 0;
    for phdr_item in phdrs_vec.iter() {
        if phdr_item.p_type == abi::PT_LOAD {
            if phdr_item.p_vaddr.wrapping_add(phdr_item.p_memsz) > max_vaddr_plus_memsz {
                max_vaddr_plus_memsz = phdr_item.p_vaddr.wrapping_add(phdr_item.p_memsz);
            }
        }
    }
    let code_cave_base_vaddr = (max_vaddr_plus_memsz + page_size - 1) & !(page_size - 1);
    log::debug!("Code cave VAddr: {:#x}", code_cave_base_vaddr);

    let current_eof_A = file_bytes.len() as u64;
    let padding_A = (page_size - (current_eof_A % page_size)) % page_size;
    if padding_A > 0 { file_bytes.extend(vec![0u8; padding_A as usize]); }
    let code_cave_file_offset = file_bytes.len() as u64;
    
    let mut jump_instructions_payload = Vec::new();
    let new_elf_entry_point_va = code_cave_base_vaddr; 
    
    let total_jumps_in_chain = args.jumps.saturating_add(1); 
    let mut current_target_va_for_sled = orig_entry_point_from_elf;
    let mut reversed_jumps_to_add: Vec<[u8;5]> = Vec::new();
    for i in 0..total_jumps_in_chain {
        let jump_idx_from_end = total_jumps_in_chain - 1 - i; 
        let this_jump_va_in_cave = code_cave_base_vaddr + (jump_idx_from_end * 5) as u64;
        let jmp_instr = create_jump(this_jump_va_in_cave, current_target_va_for_sled);
        reversed_jumps_to_add.push(jmp_instr);
        current_target_va_for_sled = this_jump_va_in_cave; 
    }
    for jmp_instr in reversed_jumps_to_add.iter().rev() {
        jump_instructions_payload.extend_from_slice(jmp_instr);
    }
    
    let jump_code_total_len = jump_instructions_payload.len() as u64;
    file_bytes.extend_from_slice(&jump_instructions_payload);
    log::debug!("Jump sled: ({} jumps, total len {:#x}) appended. ELF e_entry: {:#x}", 
        total_jumps_in_chain, jump_code_total_len, new_elf_entry_point_va);

    // SHT fuckery
    let (e_shoff_offset_sht, e_shentsize_offset_sht, e_shnum_offset_sht, e_shstrndx_offset_sht) = if is_64bit { (40, 58, 60, 62) } else { (32, 46, 48, 50) };
    if is_64bit { write_u64_le(&mut file_bytes, e_shoff_offset_sht, 0); } else { write_u32_le(&mut file_bytes, e_shoff_offset_sht, 0); }
    write_u16_le(&mut file_bytes, e_shentsize_offset_sht, 1);
    write_u16_le(&mut file_bytes, e_shnum_offset_sht, 0xFFFF);
    write_u16_le(&mut file_bytes, e_shstrndx_offset_sht, 0);

    // PHT e_phnum
    let e_phnum_offset_elf_header = if is_64bit { 56 } else { 44 };
    write_u16_le(&mut file_bytes, e_phnum_offset_elf_header, original_e_phnum);

    // Patch ELF Header: e_entry (ppoints to the code cave)
    let e_entry_abs_file_offset = 24;
    if is_64bit { write_u64_le(&mut file_bytes, e_entry_abs_file_offset, new_elf_entry_point_va); }
    else { write_u32_le(&mut file_bytes, e_entry_abs_file_offset, new_elf_entry_point_va as u32); }

    // Patch the code cave segment (from PT_NOTE)
    write_u32_le(&mut file_bytes, code_cave_phdr_sfo as usize + 0, abi::PT_LOAD.into()); 
    
    // big (but not too big) BSS (cant be too big, otherwise program doesn't execute at all)
    let desired_bss_size: u64 = if is_64bit { 0x1_0000_0000 } else { 0x1000_0000 }; // 4GB / 256MB
    let code_cave_memsz = jump_code_total_len.saturating_add(desired_bss_size);
    
    // SET p_align = 1 for the code cave
    let code_cave_align_val: u64 = 1; 
    
    log::debug!("Code cave segment: p_filesz={:#x}, p_memsz={:#x}, p_align={}", 
        jump_code_total_len, code_cave_memsz, code_cave_align_val);

    if is_64bit {
        write_u32_le(&mut file_bytes, code_cave_phdr_sfo as usize + 4, (abi::PF_R | abi::PF_X).into());
        write_u64_le(&mut file_bytes, code_cave_phdr_sfo as usize + 8, code_cave_file_offset);
        write_u64_le(&mut file_bytes, code_cave_phdr_sfo as usize + 16, code_cave_base_vaddr);
        write_u64_le(&mut file_bytes, code_cave_phdr_sfo as usize + 24, code_cave_base_vaddr);
        write_u64_le(&mut file_bytes, code_cave_phdr_sfo as usize + 32, jump_code_total_len);
        write_u64_le(&mut file_bytes, code_cave_phdr_sfo as usize + 40, code_cave_memsz);
        write_u64_le(&mut file_bytes, code_cave_phdr_sfo as usize + 48, code_cave_align_val); // p_align = 1
    } else {
        // for 32-bit
        write_u32_le(&mut file_bytes, code_cave_phdr_sfo as usize + 4, code_cave_file_offset as u32);
        write_u32_le(&mut file_bytes, code_cave_phdr_sfo as usize + 8, code_cave_base_vaddr as u32);
        write_u32_le(&mut file_bytes, code_cave_phdr_sfo as usize + 12, code_cave_base_vaddr as u32);
        write_u32_le(&mut file_bytes, code_cave_phdr_sfo as usize + 16, jump_code_total_len as u32);
        write_u32_le(&mut file_bytes, code_cave_phdr_sfo as usize + 20, code_cave_memsz as u32);
        write_u32_le(&mut file_bytes, code_cave_phdr_sfo as usize + 24, (abi::PF_R | abi::PF_X).into());
        write_u32_le(&mut file_bytes, code_cave_phdr_sfo as usize + 28, code_cave_align_val as u32); // p_align = 1
    }
    
    fs::write(&args.output, file_bytes)?;
    log::info!("ELF patched with huge bss + SHT fuckery + code cave p_align=1'. Output: {}", args.output);
    Ok(())
}

fn main() {
    env_logger::builder().filter_level(log::LevelFilter::Debug).init();
    log::info!("ELF Patcher: huge BSS + SHT fuckery + code cave p_align=1 TEST"); 

    let args = Args::parse();

    match patch(&args) {
        Ok(_) => log::info!("Patching complete!!!"),
        Err(e) => log::error!("Error during patching: {}", e),
    }
}