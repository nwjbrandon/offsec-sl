# Operating System and Programming Theory

Course: PEN-300 (Evasion Techniques and Breaching Defenses) · Module 01 · Level 300 (OSEP)

> **Framing.** This is the foundation module for PEN-300. Everything later in the course — process
> injection, in-memory execution, AMSI/ETW tampering, AV/EDR evasion, shellcode loaders, hooking,
> syscall stub rewriting — is just *the deliberate manipulation of operating-system primitives you
> already use every day without thinking about them.* You cannot reliably inject into a process if you
> do not know what a process **is** in memory; you cannot unhook `ntdll` if you do not know how a PE is
> mapped and how the IAT resolves; you cannot write a direct syscall stub if you do not know the
> Windows x64 calling convention and the syscall boundary. This module makes those primitives concrete
> and measurable so the rest of the course rests on fact, not folklore.
>
> It assumes PEN-200 / OSCP knowledge: you have written exploits, used a debugger, read assembly, and
> understand a stack buffer overflow. We do **not** re-teach those. We go down one layer — to how the
> OS and the toolchain actually lay memory out, pass arguments, format an executable, and cross into
> the kernel — because that layer is where modern evasion lives.
>
> **Legal / safety boundary.** Every hands-on step runs on **your own** machine: a local Docker
> container, your own Linux VM, or your own Windows VM. Nothing here touches a third-party system, a
> production endpoint, or any network you do not own. The artifacts you inspect are ones you compile
> yourself. This is tradecraft *theory* and *local inspection*, not an attack on anything live.

## Learning objectives

By the end of this module you will be able to:

1. **Describe the virtual address space of a running process** — text, data, BSS, heap, stack,
   memory-mapped files and shared libraries — and read the live layout from `/proc/<pid>/maps` (Linux)
   or reason about it as `VMMap`/Process Explorer would show it (Windows), including the per-region
   permission bits (`r/w/x`) that W^X and DEP enforce.
2. **Map an on-disk executable to that in-memory layout** — relate ELF sections/segments and PE
   sections/headers to the regions the loader creates, so you can predict what a loader (or an
   in-memory loader you write later) must do.
3. **Read and reproduce the System V AMD64 and Windows x64 calling conventions** from disassembly —
   argument registers, the stack frame, the red zone vs the 32-byte shadow space, stack alignment,
   and volatile/non-volatile registers — the exact knowledge a shellcode or API caller needs.
4. **Explain and observe the user-to-kernel boundary** — how a libc/`ntdll` wrapper marshals arguments
   and issues `syscall`, what the syscall number and SSN mean, and why "direct/indirect syscalls" are a
   coherent evasion idea rather than magic.
5. **Parse the PE format by hand** — DOS stub, NT headers, `OptionalHeader` (ImageBase, entry point,
   subsystem, data directories), the section table, and the import table / IAT — the structures every
   Windows loader attack reads or rewrites.
6. **Relate OS scheduling, threads and the file-system/handle layer to offensive primitives** — thread
   states and context, handles/file descriptors and inodes, and memory-mapped files as the substrate
   for injection and persistence.
7. **State the detection and mitigation posture** for each primitive, so you understand not just how to
   bend it but how a defender sees the bend.

## Background

### The one idea the whole course rests on

A modern OS gives every process the **illusion of a private, flat, byte-addressable memory** and the
**illusion of owning the CPU**. Both are lies maintained by the kernel:

- The **memory lie** is maintained by the MMU and page tables: your pointers are *virtual* addresses
  the hardware translates to physical frames per-process, with per-page permission bits. Evasion lives
  in the gaps of this lie — allocating `RWX` memory, flipping a page from `RW` to `RX` after writing
  shellcode, mapping a file as a view in another process.
- The **CPU lie** is maintained by the scheduler: threads are time-sliced, saved and restored via a
  *context* (register snapshot). Injection techniques that "hijack" a thread, queue an APC, or spawn a
  thread at an address you chose are all manipulations of this machinery.

Hold those two sentences in your head for the entire course.

### Virtual address space of a process

Every process has its own virtual address space. On 64-bit systems only the low canonical half is
normally usable by user code (on Linux, roughly `0x0000'0000'0000'0000`–`0x0000'7fff'ffff'ffff`; the
kernel owns the high half). Within the user half the loader and runtime carve out well-known regions:

```
   high addresses
   ┌───────────────────────────────┐  ← stack base (grows DOWN)
   │  stack (per thread)            │     locals, saved regs, return addrs
   │        │                       │
   │        ▼                       │
   ├───────────────────────────────┤
   │  mmap region                   │     shared libs (libc / ntdll, kernel32…),
   │  (shared objects, file views,  │     thread stacks, VirtualAlloc/mmap blocks,
   │   anonymous allocations)       │     the heap of some allocators
   ├───────────────────────────────┤
   │        ▲                       │
   │        │                       │
   │  heap (grows UP, brk/sbrk)     │     malloc/HeapAlloc small allocations
   ├───────────────────────────────┤
   │  .bss   (zero-init globals)    │  RW   no bytes on disk; loader zero-fills
   │  .data  (init globals)         │  RW   bytes copied from file
   │  .rodata(const data)           │  R    strings, const tables
   │  .text  (code)                 │  R-X  the machine code itself
   └───────────────────────────────┘  ← image base (ELF load addr / PE ImageBase)
   low addresses (page 0 unmapped → NULL deref faults)
```

The critical, offense-relevant facts about this picture:

- **Permissions are per page, enforced by hardware (NX/DEP).** `.text` is `R-X`, data regions are
  `RW-`. A classic "write shellcode to the stack and jump to it" fails because the stack is `RW-`, not
  `--X`. Every in-memory loader therefore has to *obtain executable memory*: `VirtualAlloc(...,
  PAGE_EXECUTE_READWRITE)` / `mmap(..., PROT_EXEC)`, or allocate `RW`, write, then `VirtualProtect` /
  `mprotect` to `RX`. The second pattern exists *specifically because allocating `RWX` is a loud
  signal* — see Detection and mitigation.
- **ASLR randomises base addresses** of the image, libraries, heap and stack each run, which is why
  exploits leak a pointer before computing gadget/API addresses. On Windows the system libraries are
  randomised once per boot and **shared** across processes at the same base — a fact process-hollowing
  and ntdll-unhooking rely on.
- **Shared libraries are mapped, not copied.** `libc` / `ntdll` appear in the `mmap` region as
  file-backed read-only executable mappings shared between processes (copy-on-write for any writable
  parts). This is why an EDR can hook `ntdll` in every process by the same technique, and why
  "refreshing" `ntdll` from a clean on-disk copy is a viable unhooking move.

On Linux you read the real thing straight out of the kernel:

```bash
cat /proc/self/maps                 # the shell's own map
cat /proc/<pid>/maps                # any process you own
```

Each line is `start-end perms offset dev inode pathname`, e.g.:

```
55e3c1a00000-55e3c1a01000 r-xp 00001000 fe:01 1312  /home/u/app     # .text
55e3c1c01000-55e3c1c02000 rw-p 00002000 fe:01 1312  /home/u/app     # .data/.bss
7f1a2c000000-7f1a2c028000 r-xp 00000000 fe:01 9001  /usr/lib/libc.so.6
7fffe3b00000-7fffe3b21000 rw-p 00000000 00:00 0     [stack]
```

The Windows equivalent concepts — image, `Private Data`, `Mapped File`, thread stacks, and the
`PAGE_*` protection constants — are what `VMMap` and Process Explorer visualise. We inspect the Linux
form directly in the lab because it is free and scriptable, and reason about the Windows form, which is
conceptually identical (same MMU, same per-page protections).

### From on-disk executable to in-memory image

A process does not spring into existence; a **loader** builds its address space from a file. The file
format tells the loader where each piece goes and what permissions it gets.

#### ELF (Linux)

An ELF file has a header, a **program header table** (segments — the loader's view) and a **section
header table** (the linker's view). The loader cares about `PT_LOAD` segments, each with a file offset,
virtual address, file size, memory size and `R/W/X` flags. Sections (`.text`, `.rodata`, `.data`,
`.bss`) are grouped into those segments.

Key subtlety you will measure in the lab: `.bss` has a **memory size larger than its file size** — it
occupies zero bytes on disk but is zero-filled in memory by the loader. (`size` reports `text/data/bss`;
`.bss` is the uninitialised-globals region.)

```bash
readelf -l ./app     # program headers (segments) and the section→segment mapping
readelf -S ./app     # section headers
size ./app           # text / data / bss totals
```

#### PE (Windows) — the format the whole course reads and rewrites

The Portable Executable format is the Windows analogue, and almost every Windows evasion technique is
"read or edit a PE structure". Layout:

```
┌──────────────────────────────┐ offset 0
│ IMAGE_DOS_HEADER             │  e_magic == "MZ";  e_lfanew → file offset of NT headers
│ DOS stub ("This program...")│
├──────────────────────────────┤ e_lfanew
│ IMAGE_NT_HEADERS            │  Signature == "PE\0\0"
│   FILE_HEADER               │    Machine, NumberOfSections, Characteristics
│   OPTIONAL_HEADER           │    AddressOfEntryPoint (RVA), ImageBase,
│                             │    SectionAlignment/FileAlignment, Subsystem,
│                             │    SizeOfImage, DataDirectory[16]
├──────────────────────────────┤
│ Section table               │  per section: Name, VirtualAddress(RVA),
│  (IMAGE_SECTION_HEADER[])   │  VirtualSize, PointerToRawData, SizeOfRawData,
│                             │  Characteristics (MEM_EXECUTE/READ/WRITE)
├──────────────────────────────┤
│ Sections: .text .rdata      │
│ .data .pdata .reloc .rsrc … │
└──────────────────────────────┘
```

The two ideas you must internalise now, because the course returns to them constantly:

1. **RVA vs file offset.** Everything in the headers is a *Relative Virtual Address* — an offset from
   `ImageBase` once mapped. To read it from the file you convert RVA → raw offset using the section
   that contains it (`raw = RVA - VirtualAddress + PointerToRawData`). Loaders, manual mappers and PE
   parsers all do this conversion; `pefile`'s `get_offset_from_rva()` is exactly that.
2. **The data directories, especially Import and Export.** `DataDirectory[IMPORT]` points at the
   Import Directory, which lists each DLL the binary needs and, per function, two parallel arrays: the
   **ILT/INT** (names/ordinals, the "what I want") and the **IAT** (filled in at load with the real
   addresses, the "where it ended up"). When you call `MessageBoxA`, you are calling through a pointer
   the loader wrote into the IAT. **IAT hooking, API resolving by hash, and unhooking all operate on
   these tables** — which is why we parse them by hand in the lab.

`AddressOfEntryPoint` + `ImageBase` is where execution begins; `Subsystem` says GUI vs console;
`Characteristics`/`DllCharacteristics` carry flags like `DYNAMIC_BASE` (ASLR) and `NX_COMPAT` (DEP).

### Calling conventions — the contract shellcode has to honour

A calling convention is the ABI contract for how a caller passes arguments, where the return value
goes, who cleans up the stack, and which registers the callee must preserve. Get it wrong and your
API call crashes or corrupts state — the single most common reason hand-written loaders "mysteriously"
fail. The two that matter for this course are 64-bit.

**System V AMD64 (Linux, macOS) — used by Linux user code and the Linux syscall-adjacent ABI:**

| Purpose | Registers |
|---|---|
| Integer/pointer args 1–6 | `rdi, rsi, rdx, rcx, r8, r9` (further args on the stack) |
| Return value | `rax` (`rdx:rax` for 128-bit) |
| Callee-saved (non-volatile) | `rbx, rbp, r12–r15` |
| Caller-saved (volatile) | `rax, rcx, rdx, rsi, rdi, r8–r11` |
| Stack | 16-byte aligned at `call`; **128-byte red zone** below `rsp` usable by leaf funcs |

**Microsoft x64 (Windows) — what every Win32/Native API call uses:**

| Purpose | Registers |
|---|---|
| Integer/pointer args 1–4 | `rcx, rdx, r8, r9` (args 5+ on the stack) |
| Floating args 1–4 | `xmm0–xmm3` |
| Return value | `rax` |
| Callee-saved (non-volatile) | `rbx, rbp, rdi, rsi, r12–r15, rsp` |
| Caller-saved (volatile) | `rax, rcx, rdx, r8–r11` |
| Stack | 16-byte aligned; **caller allocates 32 bytes of "shadow space"** for args 1–4 before every call; **no red zone** |

The two traps that bite loader authors, spelled out:

- **Shadow space (a.k.a. home space).** On Windows the caller must reserve 32 bytes (`sub rsp, 0x20`)
  before `call`, *even when the callee takes ≤4 args*, because the callee is entitled to spill the
  register args there. Forget it and you corrupt the stack. Shellcode that calls Win32 APIs always does
  `sub rsp, 0x28` (0x20 shadow + 8 to realign after the implicit `call` push) — now you know why.
- **5th+ argument placement.** Arg 5 goes to `[rsp+0x20]`, arg 6 to `[rsp+0x28]`, i.e. **above** the
  shadow space, not starting at `[rsp]`. Mis-counting here is why `CreateProcess`-style calls (10
  args) are a classic source of silent failure.

The Windows **syscall** convention differs again: the SSN (System Service Number) goes in `eax`, and
argument 4 moves from `rcx` to **`r10`** (because `syscall` itself clobbers `rcx` with the return
address). This is exactly what a direct-syscall stub reproduces.

### The user/kernel boundary — syscalls

User code cannot touch hardware, other processes' memory, or kernel structures directly. It asks the
kernel via a **system call**: load the syscall number and arguments into registers, execute the
`syscall` instruction, which switches to ring 0 and vectors to the kernel's handler.

- **Linux** has a stable, documented syscall ABI: number in `rax`, args in `rdi, rsi, rdx, r10, r8,
  r9` (note `r10`, not `rcx`), `syscall`, result back in `rax` (negative = `-errno`). glibc functions
  like `write()` are thin wrappers that set this up. You can bypass glibc entirely and issue the
  `syscall` yourself — which is the Linux mirror of the Windows direct-syscall idea.
- **Windows** reaches the kernel through `ntdll.dll`. A documented API like `WriteFile` (kernel32)
  eventually calls `NtWriteFile` (ntdll), whose body is a tiny stub: `mov r10, rcx; mov eax, <SSN>;
  syscall; ret`. The **SSN is not stable** across Windows builds, which is why tools resolve it
  dynamically. EDRs commonly hook the *start of these ntdll stubs* in user mode; "direct syscalls"
  (run your own copy of the stub) and "indirect syscalls" (jump to the real `syscall` instruction
  inside ntdll) exist to step around that user-mode hook. You are not expected to build that here —
  only to understand, from this module, *exactly what the stub is and why bypassing a user-mode hook
  of it is coherent.*

```
   user mode                         | kernel mode
   WriteFile (kernel32)              |
     → NtWriteFile (ntdll stub):     |
         mov r10, rcx                |
         mov eax, SSN  ──syscall──►  |  System Service Dispatcher → nt!NtWriteFile
         ret            ◄──sysret──  |  (does the actual I/O)
```

### Processes, threads and scheduling

- A **process** is the container: a virtual address space, a handle/FD table, a security token, and
  one or more threads.
- A **thread** is the schedulable unit: its own stack and register **context** (the full register
  snapshot the scheduler saves on a context switch and restores to resume it). `GetThreadContext` /
  `SetThreadContext` read and write this snapshot — the heart of thread-hijacking injection, where you
  point a suspended thread's `RIP` at your shellcode and resume it.
- The **scheduler** time-slices runnable threads across cores and transitions each thread through
  states (running / ready / waiting-blocked). A thread created `SUSPENDED` never runs until resumed —
  which is why process hollowing creates the target suspended, rewrites its image, fixes the context,
  then resumes.
- A **handle** (Windows) or **file descriptor** (Linux) is an indirect, per-process index into a
  kernel object table. The same kernel object (a file, a section/mapping, a process) can be referenced
  by many handles. Handle/FD inheritance and duplication (`DuplicateHandle`, `SetHandleInformation`,
  `fork` keeping FDs) underpin a lot of post-exploitation plumbing.

### File systems, inodes, handles and memory-mapped files

The file system turns names into bytes, but the offense-relevant structure is one level down:

- A directory entry (name) points at an **inode** (Linux) / MFT record (NTFS): the actual metadata and
  data-block map. Multiple names can point to one inode (**hard links**); deleting a name only frees
  the data when the last link *and* the last open descriptor are gone. On Linux you can keep running a
  binary whose on-disk name you have unlinked — a crude persistence/anti-forensics trick.
- An **open file** is a descriptor/handle referencing that inode/object; you can enumerate a process's
  open files via `/proc/<pid>/fd` (Linux) or Process Explorer's handle view (Windows).
- A **memory-mapped file** (`mmap` / `CreateFileMapping`+`MapViewOfFile`) maps a file (or anonymous,
  swap-backed memory) straight into the address space, so file bytes *are* memory. This is the
  substrate for loading images, for shared memory between processes, and for several injection
  variants (mapping a section into a remote process instead of `WriteProcessMemory`). NTFS extras the
  course leans on later — **Alternate Data Streams** (`file.txt:hidden`) — are a file-system feature,
  not a trick, and live in the MFT the same way the main stream does.

## Technique walkthroughs

Each walkthrough is a local inspection you can run now. On Linux the commands are exact. The Windows
items note the closest free substitute and the native tool a real engagement would use.

### Walkthrough 1 — Read a live process's memory map

**What / why.** Confirm the address-space model from first principles: see text (`r-xp`), data
(`rw-p`), heap, stack and `libc` as distinct, permission-tagged regions. This is the ground truth
every injection technique manipulates.

```bash
# compile a tiny long-running program (see lab/src/memlayout.c), run it, inspect it
gcc -O0 -no-pie -g -o memlayout memlayout.c   # -no-pie keeps addresses predictable for learning
./memlayout & PID=$!
cat /proc/$PID/maps
# find the executable's own mappings and note r-xp vs rw-p:
grep "$(readlink -f ./memlayout)" /proc/$PID/maps
kill $PID
```

Expected: at least one `r-xp` line (code) and one `rw-p` line (data/bss) for `memlayout`, a `[heap]`
and `[stack]`, and `libc.so.6` mapped `r-xp`. **Windows substitute:** Process Explorer → *View lower
pane → DLLs*, or SysInternals `VMMap`, shows Image/Private/Mapped regions with `PAGE_*` protections —
the same model, different labels.

### Walkthrough 2 — Map the on-disk ELF to those regions

**What / why.** Prove that `.text` becomes the `r-xp` region and `.data`/`.bss` the `rw-p` one, and
that `.bss` costs zero disk bytes.

```bash
size ./memlayout                 # text  data  bss  (note bss > 0 with no file cost)
readelf -S ./memlayout | egrep ' \.text| \.data| \.bss| \.rodata'
readelf -l ./memlayout | sed -n '/Program Headers/,/Section to Segment/p'
```

Read off the `LOAD` segment flags (`R E` vs `RW`) and match them to the `perms` you saw in
Walkthrough 1. **PE equivalent:** the section table's `Characteristics` (`MEM_EXECUTE|MEM_READ` for
`.text`, `MEM_READ|MEM_WRITE` for `.data`) — Walkthrough 5.

### Walkthrough 3 — Recover the calling convention from disassembly

**What / why.** See System V AMD64 argument passing in real instructions so you can later hand-write
correct API calls and read shellcode.

```bash
gcc -O0 -g -o callconv callconv.c
objdump -d --disassemble=call_me -M intel callconv     # or: gdb -batch -ex 'disas call_me'
```

Look for the prologue (`push rbp; mov rbp,rsp`) and the argument moves: the first six integer args
arriving in `rdi, rsi, rdx, rcx, r8, r9`, the 7th read from `[rbp+0x10]` (it was pushed by the
caller), and the result left in `rax`. **Windows contrast:** compile the same logic with
`x86_64-w64-mingw32-gcc` and disassemble — you will see `rcx, rdx, r8, r9` instead, and `sub rsp,0x20`
shadow-space reservation before each `call`.

### Walkthrough 4 — Watch the user/kernel boundary

**What / why.** Make the syscall boundary observable: see the glibc wrapper turn `write()` into a
`syscall`, read the syscall number and arguments, then do the same call with no libc at all.

```bash
strace -f -e trace=write ./memlayout     # see write(fd=1, buf, count) crossing into the kernel
# raw syscall, no libc wrapper (see lab/src/rawsyscall.c): number in rax, args in rdi/rsi/rdx
gcc -O0 -g -o rawsyscall rawsyscall.c
strace -e trace=write ./rawsyscall       # same syscall, issued by inline 'syscall'
objdump -d -M intel rawsyscall | grep -A3 -i syscall
```

Expected: `strace` shows `write(1, "...", N) = N`; the disassembly shows `mov eax,1` (SSN for `write`
on x86-64 Linux) and the `syscall` instruction. **Windows equivalent to understand:** disassemble a
clean `ntdll` export in WinDbg (`u ntdll!NtWriteFile`) and you will see the `mov r10,rcx; mov eax,SSN;
syscall; ret` stub described above.

### Walkthrough 5 — Parse a PE by hand

**What / why.** The PE is the format every Windows-loader technique touches. Build one on Linux with
MinGW, then parse its structures with `pefile` the way a manual mapper or unhooking tool does.

```bash
# cross-compile a small Windows PE with an export and an import (see lab/src/winapi.c)
x86_64-w64-mingw32-gcc -O1 -shared -o winapi.dll winapi.c
python3 scripts/pe_inspect.py winapi.dll      # prints DOS/NT headers, sections, imports, exports
# or inspect with binutils:
x86_64-w64-mingw32-objdump -x winapi.dll | less
```

Read off: `e_lfanew` (where NT headers start), `Signature == PE\0\0`, `AddressOfEntryPoint`,
`ImageBase`, `Subsystem`, each section's RVA/raw-offset/characteristics, and the **imports** (which
DLLs and functions it needs — these become the IAT at load) and **exports** (functions it offers).
This is precisely the data an IAT-hook detector, an API-hashing resolver, or an `ntdll` refresher
reads. **Live Windows:** CFF Explorer / PE-bear / `dumpbin /headers /imports /exports` show the same
structures on a real PE.

### Walkthrough 6 — Handles, inodes and memory-mapped files

**What / why.** Connect the file-system/handle layer to injection and persistence primitives: one
kernel object, many references; a file mapped as memory.

```bash
# descriptors of a live process map to inodes (kernel objects)
ls -l /proc/$PID/fd                    # symlinks to the files/sockets this process holds open
stat -c '%i %n' somefile; ln somefile hardlink; stat -c '%i %n' hardlink   # same inode, two names
# a memory-mapped file appears in the maps as a file-backed region (see lab/src/fddemo.c)
./fddemo & P=$!; grep -i 'mapped\|fddemo.dat' /proc/$P/maps; cat /proc/$P/maps | grep 'r--s\|rw-s'; kill $P
```

Expected: two names sharing one inode number; the mapped file visible as its own region in `maps`.
**Windows parallel:** Process Explorer's handle view (files, sections, processes), and
`CreateFileMapping`+`MapViewOfFile` as the direct analogue of `mmap`.

## Tools reference

| Tool | Platform | Use here | One-liner |
|---|---|---|---|
| `/proc/<pid>/maps` | Linux | live virtual-memory layout + perms | `cat /proc/self/maps` |
| `readelf` | Linux | ELF headers, sections, segments | `readelf -lS ./app` |
| `size` | Linux | text/data/bss totals | `size ./app` |
| `objdump` | Linux/MinGW | disassemble, dump PE/ELF headers | `objdump -d -M intel ./app` |
| `nm` | Linux | symbol table / addresses | `nm ./app` |
| `gdb` | Linux | inspect registers, stack frames, memory | `gdb -batch -ex 'disas main' ./app` |
| `strace` | Linux | observe syscalls crossing the boundary | `strace -f -e trace=write ./app` |
| `ltrace` | Linux | observe library (libc) calls | `ltrace ./app` |
| `x86_64-w64-mingw32-gcc` | MinGW | build a real PE on Linux | `...gcc -shared -o x.dll x.c` |
| `pefile` (Python) | any | parse PE structures programmatically | `python3 -c "import pefile; pefile.PE('x.dll').print_info()"` |
| `VMMap` / Process Explorer | Windows | live memory + handle view (native) | GUI (SysInternals) |
| `WinDbg` | Windows | inspect ntdll syscall stubs, contexts | `u ntdll!NtWriteFile` |
| CFF Explorer / PE-bear / `dumpbin` | Windows | inspect a real PE (native) | `dumpbin /headers x.exe` |

## Common pitfalls

- **Confusing RVA with file offset** when reading a PE. Header values are RVAs; converting to a raw
  file offset needs the containing section. Dumping at the RVA as if it were a file offset reads
  garbage. Let `pefile.get_offset_from_rva()` do it, but know what it is doing.
- **Forgetting Windows shadow space / stack alignment.** `sub rsp,0x20` before a Win32 call is not
  optional, and the stack must be 16-byte aligned at the `call`. The usual bug is an odd number of
  pushes leaving `rsp` misaligned and crashing inside the API (often in an SSE instruction).
- **Assuming the Windows SSN is constant.** System service numbers change between Windows builds;
  hard-coding one is why a "working" direct-syscall PoC breaks after a patch. Resolve dynamically.
- **Reading `.bss` from the file.** It has no file bytes; expecting non-zero data at its file offset is
  a category error. It exists only after the loader zero-fills it in memory.
- **`-pie`/ASLR surprises while learning.** Modern GCC builds position-independent executables, so
  addresses change every run. Use `-no-pie` *only in the lab, for legibility*; never conclude real
  targets have fixed addresses.
- **Treating "allocate RWX and jump" as normal.** It works mechanically and is a glaring detection
  signal. The reason the course prefers `RW`→write→`RX` (and later, module-backed/`RX` regions) is
  entirely about the detection posture below.

## Detection and mitigation

This is a theory module, but the primitives map directly onto what defenders watch, and you should be
able to state both sides now.

**Memory / allocation.**
- *Signal:* private, non-image memory marked `RWX` or that flips `RW`→`RX` right before a thread
  starts there; executable memory with no backing module. EDRs scan for `MEM_PRIVATE|PAGE_EXECUTE*`
  regions and unbacked RX. (MITRE **T1055** Process Injection, **T1620** Reflective Loading.)
- *Mitigation:* enforce **DEP/NX** and **W^X** (never writable-and-executable simultaneously); enable
  **CFG/CET** so indirect calls/returns must hit valid targets; **ACG/Arbitrary-Code-Guard** to forbid
  dynamic code in hardened processes. For developers: avoid `RWX`; this is also why *defenders* flag
  it.

**ELF/PE loader manipulation.**
- *Signal:* IAT entries pointing outside the owning module, `ntdll` text that differs from the on-disk
  file (sign of user-mode hooks — or of someone restoring them), manually mapped images not present in
  the loaded-module list (PEB/`/proc/maps` vs reality mismatch). (**T1574**, **T1055.012** process
  hollowing, **T1055.001** DLL injection.)
- *Mitigation:* module-load and image-load telemetry (ETW `Microsoft-Windows-Kernel-Image`, Sysmon
  Event 7), signed-image enforcement / WDAC, periodic integrity checks of `ntdll` text.

**Syscalls / ntdll stubs.**
- *Signal:* a `syscall` instruction executing from outside `ntdll`/`win32u` (direct syscalls), or a
  `syscall` reached via a return to a non-ntdll caller (indirect). Kernel callbacks and some EDRs trace
  the call stack at the syscall. (**T1106** Native API, **T1562.001** Impair Defenses / unhooking.)
- *Mitigation:* kernel-mode ETW-Ti / Threat-Intelligence provider, stack-walk validation at syscall
  entry, PatchGuard protecting kernel structures; from the blue side, do not rely only on user-mode
  ntdll hooks since they are bypassable by design.

**Threads / scheduling.**
- *Signal:* remote thread creation (`CreateRemoteThread`), `SetThreadContext` on another process's
  thread, APC queueing into another process, thread start addresses in unbacked memory. (Sysmon Event
  8 CreateRemoteThread; **T1055.003/.004**.)
- *Mitigation:* thread-creation and context-modification telemetry, protected processes (PPL) for
  LSASS and AV, start-address reputation.

**File system / handles.**
- *Signal:* execution from deleted/unlinked inodes, unusual hard links to sensitive binaries, NTFS
  Alternate Data Streams, suspicious handle duplication to privileged objects. (**T1564.004** ADS,
  **T1070** Indicator Removal.)
- *Mitigation:* file-integrity monitoring, ADS enumeration (`dir /R`, `Get-Item -Stream *`),
  EDR handle-operation telemetry, least-privilege on object ACLs.

The through-line: every evasion technique later in PEN-300 trades one detection surface for another.
Understanding the primitive at this level is what lets you reason about *which* surface a given
technique actually moves the noise to.

## Key takeaways

- A process is a **private virtual address space** (per-page `R/W/X`) plus **schedulable threads**
  (each a saved register context). Memorise those two sentences; the whole course is manipulating them.
- `.text` is `R-X`, data is `RW-`; NX/DEP means code must live in executable pages, so loaders must
  *obtain* executable memory — and `RWX` is loud.
- On-disk formats (**ELF segments**, **PE headers/sections**) are the loader's instructions; reading
  and rewriting PE structures (headers, section table, **IAT/EAT**) is the basis of most Windows
  loader attacks.
- **System V AMD64** (`rdi,rsi,rdx,rcx,r8,r9`) vs **Microsoft x64** (`rcx,rdx,r8,r9` + 32-byte shadow
  space, no red zone) — get the convention and alignment right or your API calls crash.
- Syscalls cross to ring 0 via the `syscall` instruction; on Windows the `ntdll` stub `mov r10,rcx;
  mov eax,SSN; syscall; ret` is exactly what direct/indirect-syscall evasion reproduces, and the SSN
  is build-specific.
- Handles/FDs are indirection into kernel objects; memory-mapped files make file bytes into memory —
  the substrate for injection, shared memory and persistence.

## Further reading

- Intel® 64 and IA-32 Architectures Software Developer's Manuals (Vol. 1 & 3) — segmentation, paging,
  `syscall`/`sysret`. <https://www.intel.com/sdm>
- System V Application Binary Interface, AMD64 Architecture Processor Supplement (the SysV AMD64 ABI).
- Microsoft, "x64 calling convention" and "x64 software conventions" (shadow space, non-volatile
  registers). <https://learn.microsoft.com/cpp/build/x64-calling-convention>
- Microsoft, "PE Format" specification. <https://learn.microsoft.com/windows/win32/debug/pe-format>
- Tool Interface Standard (TIS) **ELF** Specification v1.2; `man 5 elf`.
- `man 2 syscall`, `man 2 mmap`, `man 2 mprotect`, `man 5 proc` (the `/proc/<pid>/maps` and `/fd`
  layout).
- Microsoft, Win32 memory API: `VirtualAlloc`, `VirtualProtect`, `CreateFileMapping`,
  `GetThreadContext`/`SetThreadContext` reference pages.
- MITRE ATT&CK: **T1055** (Process Injection) and sub-techniques, **T1106** (Native API), **T1620**
  (Reflective Code Loading), **T1562.001** (Impair Defenses), **T1564.004** (NTFS ADS).
- Russinovich, Solomon, Ionescu, *Windows Internals* (processes, threads, memory management, the
  loader) — the authoritative reference for the Windows side.
