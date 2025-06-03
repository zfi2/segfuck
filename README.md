# segfuck

segfuck takes a normal elf binary and performs satanic rituals on it
the goal is to make static analysis tools like ghidra and ida pro throw a fit, crash, or at least waste a bunch of time
patched binary still runs (most of the time 😭), but reverse engineering it becomes a pain in the ass

## what it does

### 1. entry point hijack + code cave
- grabs the `PT_NOTE` segment from the program header table
- flips it into a `PT_LOAD` segment with `R-X` permissions
- allocates it a new virtual address right after the last legit segment
- appends our jump sled code to the file’s end
- updates the entry point to jump into our sled first

### 2. jump sled
- builds a chain of `JMP rel32` instructions (you choose how many, but 50k seems to be the sweet spot)
- sled eventually jumps back to the original entry point
- more jumps = more annoyance for analysis tools

### 3. nukes the section header table (ghidra hates this, apparently)
- sets `e_shoff` to 0
- sets `e_shnum` to `0xFFFF`
- sets `e_shentsize` to 1
- sets `e_shstrndx` to 0
- ghidra usually crashes or chokes trying to parse this nonsense, ida throws a warning.

### 4. segment trolling (slowing down ida)
- fucks up `p_memsz` for our code cave to include a fat, fake `.bss` (like 4gb+)
- sets `p_align` to 1 — technically fine but weird af
- ida tries to model the whole thing, becomes INSANELY slow

### results
- **ghidra**: often dies or fails to load properly
- **ida**: gets fucked up hard, but usually loads with complaints
- **the binary**: should still run (in most cases)

## deeper dive into what it does
### before (normal ELF):
```
memory layout:
┌─────────────────────────┐ ← 0x400000 (typical base)
│     .text segment       │   
│   (original code)       │
├─────────────────────────┤
│     .data segment       │
│   (initialized data)    │
├─────────────────────────┤
│     .bss segment        │
│  (uninitialized data)   │ ← small/reasonable size
└─────────────────────────┘

EP: 0x401234 → jumps directly to main()
```

### after segfuck rituals:
```
memory layout:
┌─────────────────────────┐ ← 0x400000 
│     .text segment       │   
│   (original code)       │ ← original EP (now orphaned)
├─────────────────────────┤
│     .data segment       │
├─────────────────────────┤
│     .bss segment        │
├─────────────────────────┤ ← end of legit segments
│                         │
│   [page alignment]      │
│                         │
├─────────────────────────┤ ← new code cave @ calculated vaddr
│  JMP +0x19 (5 bytes)    │ ← jump #1
│  JMP +0x14 (5 bytes)    │ ← jump #2  
│  JMP +0x0F (5 bytes)    │ ← jump #3
│       ...               │ ← 50,000 more jumps
│  JMP +0x05 (5 bytes)    │ ← jump #49,999
│  JMP original_entry     │ ← final jump to real code
├─────────────────────────┤
│                         │
│   FAKE MASSIVE BSS      │ ← 4GB+ of "memory" 
│   (p_memsz trolling)    │   (exists in memory map only)
│                         │
│                         │
└─────────────────────────┘ ← 4GB later...

new EP: code_cave_base → starts the jump sled fuckery

File Layout:
┌─────────────────────────┐
│    ELF Header           │ ← e_entry now points to code cave
│   (e_shoff = 0,         │ ← section header table nuked
│    e_shnum = 0xFFFF)    │   
├─────────────────────────┤
│  program header table   │ ← PT_NOTE converted to PT_LOAD
│  (PT_NOTE → PT_LOAD)    │   with p_align = 1
├─────────────────────────┤
│   original segments     │
│      (.text, .data)     │
├─────────────────────────┤
│   [padding to page]     │
├─────────────────────────┤ ← appended at EOF
│   jump sled code        │ ← 50k * 5 bytes = 250KB of jumps
│   (JMP JMP JMP...)      │
└─────────────────────────┘
```

**how it affects runtime execution:**
```
program starts → new EP (code cave)
     ↓
JMP #1 → JMP #2 → JMP #3 → ... → JMP #50000
     ↓
original EP → main() → program runs normally
```

## how to use

```bash
./segfuck --input <original.elf> --output <patched.elf> --jumps <num_jumps>
```

- `--input` or `-i`: path to the clean elf
- `--output` or `-o`: path for the mangled mess
- `--jumps` or `-j`: number of jmp hops in the sled before hitting the real entry point (tested with 50k)

## building it

requires rust + cargo

```bash
git clone https://github.com/zfi2/segfuck.git
cd segfuck
cargo build --release
```

output ends up in `target/release/`

## dependencies
- **rust**: 1.70+ (uses 2024 edition)  
- **clap**: 4.5+ (CLI argument parsing)
- **elf**: 0.8+ (ELF parsing/manipulation)
- **env_logger + log**: logging

targets linux x86_64 primarily, but should work on any platform where the ELF runs

## warnings + cya clause

- this tool was coded for EDUCATIONAL PURPOSES ONLY, don't be dumb please
- patching binaries like this can cause instability or weird crashes
- some systems or loaders might hate what you’ve done (they most likely will)
- no warranty. not responsible if your binary explodes or summons demons or some other insane shit

## license
this project is licensed under the GNU General Public License v3.0 license. see the [LICENSE](LICENSE) file for details.
