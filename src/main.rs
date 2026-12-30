use clap::Parser;
use elf::abi;
use elf::endian::{AnyEndian, EndianParse};
use elf::file::Class;
use elf::segment::ProgramHeader;
use elf::ElfBytes;
use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    #[clap(short, long)]
    input: String,
    #[clap(short, long)]
    output: String,
    #[clap(short, long)]
    jumps: u32,
    /// Size of the fake .bss in MB, 0 turns it off [default: 4096, or 256 for 32-bit]
    #[clap(short, long)]
    bss: Option<u64>,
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

struct Segment {
    flags: u32,
    file_offset: u64,
    vaddr: u64,
    file_size: u64,
    mem_size: u64,
}

/// Turns the program header at `offset` into a PT_LOAD segment
fn write_load_segment(bytes: &mut [u8], offset: usize, is_64bit: bool, seg: &Segment) {
    write_u32_le(bytes, offset, abi::PT_LOAD);
    if is_64bit {
        write_u32_le(bytes, offset + 4, seg.flags);
        write_u64_le(bytes, offset + 8, seg.file_offset);
        write_u64_le(bytes, offset + 16, seg.vaddr);
        write_u64_le(bytes, offset + 24, seg.vaddr);
        write_u64_le(bytes, offset + 32, seg.file_size);
        write_u64_le(bytes, offset + 40, seg.mem_size);
        write_u64_le(bytes, offset + 48, 1); // p_align = 1
    } else {
        write_u32_le(bytes, offset + 4, seg.file_offset as u32);
        write_u32_le(bytes, offset + 8, seg.vaddr as u32);
        write_u32_le(bytes, offset + 12, seg.vaddr as u32);
        write_u32_le(bytes, offset + 16, seg.file_size as u32);
        write_u32_le(bytes, offset + 20, seg.mem_size as u32);
        write_u32_le(bytes, offset + 24, seg.flags);
        write_u32_le(bytes, offset + 28, 1); // p_align = 1
    }
}

fn patch(args: &Args) -> Result<(), Box<dyn Error>> {
    if fs::canonicalize(&args.output).is_ok_and(|output| fs::canonicalize(&args.input).is_ok_and(|input| input == output)) {
        return Err("Input and output are the same file, keep the original!".into());
    }
    let mut file_bytes = fs::read(&args.input)?;

    let elf_obj = match ElfBytes::<AnyEndian>::minimal_parse(file_bytes.as_slice()) {
        Ok(parsed_elf) => parsed_elf,
        Err(e) => return Err(format!("Failed to parse ELF file: {}", e).into()),
    };

    // The jumps are x86 code, anything else would only end up broken
    if !matches!(elf_obj.ehdr.e_machine, abi::EM_X86_64 | abi::EM_386) || !elf_obj.ehdr.endianness.is_little() {
        return Err("This isn't an x86 program.".into());
    }

    let is_64bit = match elf_obj.ehdr.class {
        Class::ELF64 => true,
        Class::ELF32 => false,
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

    // The first PT_NOTE becomes the code cave, the second one (if there is one) the fake .bss
    let mut note_phdr_offsets = phdrs_vec
        .iter()
        .enumerate()
        .filter(|(_, phdr)| phdr.p_type == abi::PT_NOTE)
        .map(|(idx, _)| (original_e_phoff + idx as u64 * original_e_phentsize as u64) as usize);
    let code_cave_phdr_offset = note_phdr_offsets.next().ok_or("No PT_NOTE segment found for code cave.")?;
    let bss_phdr_offset = note_phdr_offsets.next();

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

    let current_eof = file_bytes.len() as u64;
    let padding = (page_size - (current_eof % page_size)) % page_size;
    if padding > 0 { file_bytes.extend(vec![0u8; padding as usize]); }
    let code_cave_file_offset = file_bytes.len() as u64;
    
    let mut jump_instructions_payload = Vec::new();
    let new_elf_entry_point_va = code_cave_base_vaddr; 
    
    let total_jumps_in_chain = args.jumps.saturating_add(1); 
    // A jump reaches 2GB far, and the last one has to make it back to the original entry point
    let code_cave_end = code_cave_base_vaddr + total_jumps_in_chain as u64 * 5;
    if code_cave_end.saturating_sub(orig_entry_point_from_elf) > i32::MAX as u64 {
        return Err("The original entry point is too far away for a jump. Too many jumps, or did you segfuck this one already?".into());
    }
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

    // Patch ELF Header: e_entry (points to the code cave)
    let e_entry_abs_file_offset = 24;
    if is_64bit { write_u64_le(&mut file_bytes, e_entry_abs_file_offset, new_elf_entry_point_va); }
    else { write_u32_le(&mut file_bytes, e_entry_abs_file_offset, new_elf_entry_point_va as u32); }

    // Patch the code cave segment (from the first PT_NOTE)
    write_load_segment(&mut file_bytes, code_cave_phdr_offset, is_64bit, &Segment {
        flags: abi::PF_R | abi::PF_X,
        file_offset: code_cave_file_offset,
        vaddr: code_cave_base_vaddr,
        file_size: jump_code_total_len,
        mem_size: jump_code_total_len,
    });

    // big (but not too big) BSS (cant be too big, otherwise program doesn't execute at all)
    // It gets a segment of its own: in the code cave's one, those 4GB would be writable AND executable
    let bss_size = args.bss.unwrap_or(if is_64bit { 4096 } else { 256 }).saturating_mul(1024 * 1024);
    match bss_phdr_offset {
        _ if bss_size == 0 => log::info!("Fake .bss is turned off"),
        None => log::warn!("Only one PT_NOTE segment in there, so no fake .bss this time"),
        Some(offset) => {
            let bss_vaddr = (code_cave_base_vaddr + jump_code_total_len + page_size - 1) & !(page_size - 1);
            if !is_64bit && bss_vaddr.saturating_add(bss_size) > u32::MAX as u64 {
                return Err("A 32-bit program can't have that much fake .bss.".into());
            }
            log::debug!("Fake .bss: VAddr={:#x}, p_memsz={:#x}", bss_vaddr, bss_size);
            write_load_segment(&mut file_bytes, offset, is_64bit, &Segment {
                flags: abi::PF_R | abi::PF_W,
                file_offset: code_cave_file_offset,
                vaddr: bss_vaddr,
                file_size: 0,
                mem_size: bss_size,
            });
        }
    }

    fs::write(&args.output, file_bytes)?;
    // Keeps it executable, but not setuid
    let mode = fs::metadata(&args.input)?.permissions().mode() & 0o777;
    fs::set_permissions(&args.output, fs::Permissions::from_mode(mode))?;
    log::info!("ELF patched. Output: {}", args.output);
    Ok(())
}

fn main() {
    env_logger::builder().filter_level(log::LevelFilter::Debug).init();
    let args = Args::parse();

    match patch(&args) {
        Ok(_) => log::info!("Patching complete!!!"),
        Err(e) => {
            log::error!("Error during patching: {}", e);
            std::process::exit(1);
        }
    }
}