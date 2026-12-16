# Lab: Operating System and Programming Theory — inspecting OS internals (local & legal only)

Course: PEN-300 (Evasion Techniques and Breaching Defenses) · Module 01 · Level 300 (OSEP)

## Goal

Make the operating-system primitives that the rest of PEN-300 manipulates **concrete and measurable**
on hardware you own. You will read a live process's virtual-memory map and match it to the on-disk ELF;
recover the System V AMD64 **and** Microsoft x64 calling conventions from real disassembly; watch a
system call cross the user/kernel boundary with and without the libc wrapper; parse a Windows **PE**
you build yourself (DOS/NT headers, sections, IAT/EAT); connect file descriptors, inodes and
memory-mapped files to injection/persistence primitives; and finish by fully characterising two
"mystery" binaries and extracting a hidden flag from each.

This lab is **inspection, not attack**. There is no target, no exploit and no payload — only files you
compile locally and the OS structures they produce. That is deliberate: you are learning the substrate
so that process injection, in-memory execution and AV/EDR evasion later in the course rest on fact.

> **Legal / safety boundary.** Everything runs in a local Docker container (or your own Linux VM)
> against programs **you build yourself**. No ports are exposed; nothing is pointed at any third-party
> system, service or network. The MinGW-built PE and the capstone binaries are inert and are never
> executed — only parsed. Do not upload any lab artifact to an online multi-scanner.

## Requirements

- **Docker** (Docker Desktop or Docker Engine) with `docker compose`. ~2 GB disk, ~2 GB RAM.
- **Outbound HTTPS once** to build the toolbox image (pulls `debian:12.8-slim` and apt packages).
  After the build the lab runs fully offline.
- A text editor on your host for your deliverable, **`osep.md`** (in this `lab/` folder).
- No Windows licence or VM is required: the lab cross-compiles and parses a real PE on Linux. See the
  honesty note below for what a *live* Windows VM adds and where.

> **Honesty note — what is and isn't reproduced locally.** The Linux side (process maps, ELF, syscalls,
> System V AMD64) is reproduced exactly. The Windows **PE format** and the **Microsoft x64 calling
> convention** are reproduced exactly by building and disassembling a real PE with MinGW — the *bytes
> and structures are genuine*. What a container cannot show is the **live Windows runtime**: `VMMap`
> and Process Explorer's memory/handle view, `ntdll` syscall stubs under WinDbg (`u ntdll!NtWriteFile`),
> and thread contexts. Where an exercise would benefit from that, it says so and names the native tool.
> If you have your own Windows VM, the content.md "Windows substitute" notes tell you the equivalent
> native command; it is optional for completing this lab.

## Setup

```bash
cd lab
./setup.sh          # builds the toolbox image, starts the container, pre-builds the capstone targets
docker exec -it pen300-m01-labtools bash    # your working shell; cd /work
```

What you get:

```
   Your host (Docker)
   +------------------------------------------------------------------+
   |  private bridge: pen300-m01-oslab   (NO host/LAN ports exposed)   |
   |                                                                  |
   |   +----------------------------------------------------------+   |
   |   |  pen300-m01-labtools  (Debian 12.8)                      |   |
   |   |   gcc / binutils (readelf, objdump, nm, size, objcopy)   |   |
   |   |   x86_64-w64-mingw32-gcc  (build a real PE on Linux)     |   |
   |   |   gdb / strace / ltrace   (SYS_PTRACE enabled)           |   |
   |   |   python3 + pefile        (parse PE structures)          |   |
   |   |   /work  <-- this lab dir (src/ scripts/ build/)         |   |
   |   +----------------------------------------------------------+   |
   +------------------------------------------------------------------+
```

`setup.sh` also pre-builds the two capstone targets into `/work/build/` with a flag hidden in a custom
section: `build/mystery_elf` and `build/mystery_pe.dll`.

## Exercises

Work **inside the container** (`docker exec -it pen300-m01-labtools bash; cd /work`) and in order; each
builds on the last. Write every finding into `osep.md`. **Do not read `answers/` until you have
attempted all seven.** "Success condition" is how you know you are done.

### Exercise 1 — Read a live process's virtual-memory map

- Compile and run the inspector: `gcc -O0 -no-pie -g -o memlayout src/memlayout.c && ./memlayout &`.
- Read `/proc/<pid>/maps` for that PID and locate: the program's own `r-xp` (code) region and `rw-p`
  (data/bss) region, the `[heap]`, the `[stack]`, and `libc.so.6` mapped `r-xp`.
- **Success condition:** `osep.md` lists, with their permission strings, the five regions above for
  your running `memlayout`, and states which printed address (`.rodata`, `.data`, heap, stack) falls
  inside which region. Kill the process when done (`kill %1`).

### Exercise 2 — Map the on-disk ELF to the in-memory regions

- Run `size ./memlayout`, `readelf -S ./memlayout`, and `readelf -l ./memlayout`.
- **Success condition:** `osep.md` records the `text/data/bss` sizes from `size`; shows that `.bss` has
  a non-zero size but costs **zero** file bytes (explain how you can tell from `readelf`); and matches
  each `LOAD` segment's flags (`R E` vs `RW`) to the `r-xp` / `rw-p` regions you found in Exercise 1.

### Exercise 3 — Recover the System V AMD64 calling convention

- Compile `gcc -O0 -g -o callconv src/callconv.c` and disassemble the 7-argument function:
  `objdump -d --disassemble=call_me -M intel callconv` (or use `gdb -batch -ex 'disas call_me'`).
- **Success condition:** `osep.md` names which register holds each of arguments 1–6
  (expect `rdi, rsi, rdx, rcx, r8, r9`), shows where argument **7** comes from (a stack slot such as
  `[rbp+0x10]`), identifies the return-value register, and quotes the prologue instructions.

### Exercise 4 — Contrast the Microsoft x64 calling convention

- Cross-compile the same code to a PE and disassemble it:
  `x86_64-w64-mingw32-gcc -O0 -g -o callconv.exe src/callconv.c` then
  `x86_64-w64-mingw32-objdump -d -M intel callconv.exe` (find `call_me`).
- **Success condition:** `osep.md` shows the first four arguments arriving in `rcx, rdx, r8, r9`
  (not the SysV set), points to the **`sub rsp, 0x20`** (or larger) shadow-space reservation before a
  `call`, and states in one or two sentences why forgetting shadow space / 16-byte stack alignment
  crashes a hand-written Win32 API call.

### Exercise 5 — Watch the user/kernel boundary (syscalls)

- Trace the libc path: `strace -e trace=write ./memlayout` (observe the `write(1, ...)` line), then kill
  it. Build the no-libc version: `gcc -O0 -g -o rawsyscall src/rawsyscall.c`, run it under
  `strace -e trace=write ./rawsyscall`, and disassemble it: `objdump -d -M intel rawsyscall | grep -A3 -i syscall`.
- **Success condition:** `osep.md` shows the `write` syscall observed for **both** programs, identifies
  the syscall number placed in `rax`/`eax` (expect `1`) and the argument registers (`rdi, rsi, rdx`)
  from the disassembly, and explains in one sentence how this is the Linux analogue of the Windows
  `ntdll` stub `mov r10,rcx; mov eax,SSN; syscall; ret`.

### Exercise 6 — Parse a PE by hand (headers, sections, IAT/EAT)

- Build the sample DLL: `x86_64-w64-mingw32-gcc -O1 -shared -o winapi.dll src/winapi.c`.
- Parse it: `python3 scripts/pe_inspect.py winapi.dll` (cross-check with
  `x86_64-w64-mingw32-objdump -x winapi.dll`).
- **Success condition:** `osep.md` records the PE's `e_lfanew`, the `AddressOfEntryPoint` (RVA),
  `ImageBase`, `Subsystem`, and `NumberOfSections`; lists each section with its characteristics and
  identifies which section is `MEM_EXECUTE|MEM_READ`; and lists the **imported** DLLs/functions (the
  future IAT) and the **exported** function (`add_and_report`, the EAT). State in one line what the IAT
  will contain after the loader runs.

### Exercise 7 — Capstone: characterise two mystery binaries and extract both flags

`setup.sh` placed two inert, pre-built binaries in `build/`. Using **only** the techniques from
Exercises 1–6, fully characterise each and recover the flag hidden in a non-standard section of each.

For `build/mystery_elf`:
- Report its segments/sections and confirm (with evidence) which are executable vs writable.
- Enumerate its sections, find the one that is **not** part of a normal toolchain, dump its bytes, and
  decode them to a flag of the form `OSEP-SL{...}`.
  (Hint: `readelf -S`, then `readelf -x <section>` or `objcopy -O binary --only-section=<name> ... /dev/stdout`; the payload is base64.)

For `build/mystery_pe.dll`:
- Report `ImageBase`, `AddressOfEntryPoint`, the section table, the imports and the exported function.
- From the exported function's disassembly, state the calling convention it uses (name the argument
  registers you see).
- Enumerate the sections, find the non-standard one, dump it and decode the flag.
  (Hint: `python3 scripts/pe_inspect.py build/mystery_pe.dll --section .osep`, then base64-decode.)

- **Success condition:** `osep.md` contains **both** recovered flags (each an `OSEP-SL{...}` string),
  the name of the section each came from and the decode step used; the PE's `ImageBase` +
  `AddressOfEntryPoint` + import list + exported-function calling convention; and a 3–5 sentence
  "analyst note" mapping what you did to the live-attack primitives it underpins (memory permissions,
  IAT, calling convention, the section table).

## Teardown

```bash
./teardown.sh        # stops/removes the container + network, clears build/ and stray binaries
# optional: docker image rm pen300-m01-labtools:12.8
```

Your `src/`, `scripts/` and `osep.md` (your deliverable) are kept.
