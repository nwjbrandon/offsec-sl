# Answers: Operating System and Programming Theory — worked solutions and quiz

Course: PEN-300 (Evasion Techniques and Breaching Defenses) · Module 01 · Level 300 (OSEP)

Full worked solutions for `lab/README.md`. Exact addresses, section sizes and version strings vary by
host, kernel, GCC and MinGW version — the **reasoning and the structure** are what matter, not the
literal hex. Stand the lab up first (`cd lab && ./setup.sh`) and work inside the container
(`docker exec -it pen300-m01-labtools bash; cd /work`).

> Framing reminder: this lab is *inspection* of files you build yourself. Nothing is attacked. The two
> flags exist only to force you to read real OS/PE structures.

## Exercise 1 — Read a live process's virtual-memory map

```bash
gcc -O0 -no-pie -g -o memlayout src/memlayout.c
./memlayout &            # note the pid it prints
PID=$(pgrep -n memlayout)
cat /proc/$PID/maps
```

Representative (addresses will differ; with `-no-pie` the image sits near `0x400000`):

```
00400000-00401000 r--p 00000000 ...  /work/memlayout      # ELF header page
00401000-00402000 r-xp 00001000 ...  /work/memlayout      # .text   (R-X, code)
00402000-00403000 r--p 00002000 ...  /work/memlayout      # .rodata (R--)
00403000-00404000 rw-p 00002000 ...  /work/memlayout      # .data + .bss (RW-)
012aa000-012cb000 rw-p 00000000 ...  [heap]               # malloc()'d buffer
7f...-7f...       r-xp ...          /usr/lib/.../libc.so.6 # shared libc, R-X, mapped
7ffe...-7ffe...   rw-p 00000000 ...  [stack]              # thread stack
```

**What to write.** For each printed address from `memlayout`:
- `.rodata addr` falls inside the `r--p` file-backed region — read-only, so writing to it would
  SIGSEGV. (`.rodata` may share the `r-xp` or its own `r--p` region depending on GCC.)
- `.data addr` falls inside the `rw-p` file-backed region.
- heap addr falls inside `[heap]` (`rw-p`, anonymous).
- stack addr falls inside `[stack]` (`rw-p`, anonymous, high address).

The key observation: **code is `r-xp`, everything you can write is `rw-p`, and nothing is both writable
and executable.** That is NX/DEP + W^X in the raw. Every in-memory loader later in the course has to
*create* executable memory precisely because no normal region is `rwxp`.

```bash
kill %1          # or: kill "$PID"
```

Dead end worth knowing: if you built with the default `-pie`, every address (including the image)
randomises each run due to ASLR, and `grep` on a fixed address finds nothing. `-no-pie` is a
**learning** convenience only — never assume real targets have static addresses.

## Exercise 2 — Map the on-disk ELF to the in-memory regions

```bash
size ./memlayout
#   text    data     bss     dec     hex filename
#   1811     640   65584   68035   109c3 ./memlayout     # bss dominated by bss_global[65536]
readelf -S ./memlayout | egrep ' \.text| \.rodata| \.data| \.bss'
readelf -l ./memlayout
```

From `readelf -S`, note the `.bss` line has type `NOBITS` and a non-zero `Size`, while its file
`Offset` region contributes nothing to the file — that is how you *know* `.bss` costs zero disk bytes.
Contrast `.data` (type `PROGBITS`): its bytes are in the file.

From `readelf -l` the program headers show the `LOAD` segments and their flags:

```
  Type  ... VirtAddr   ...  FileSiz   MemSiz   Flg Align
  LOAD  ... 0x00401000 ...  0x00000... 0x00000... R E  0x1000   <- code  -> r-xp
  LOAD  ... 0x00403000 ...  0x0000xxx 0x0001xxx RW   0x1000    <- data+bss -> rw-p
```

The crucial detail to write down: for the RW `LOAD` segment, **`MemSiz > FileSiz`** — the extra bytes
are `.bss`, which the loader zero-fills in RAM. This is the on-disk → in-memory mapping: `R E` segment
became the `r-xp` region from Exercise 1, `RW` segment became the `rw-p` region.

## Exercise 3 — System V AMD64 calling convention

```bash
gcc -O0 -g -o callconv src/callconv.c
objdump -d --disassemble=call_me -M intel callconv
```

Representative (`-O0`, Intel syntax):

```
call_me:
  push   rbp                      ; prologue: save caller's frame pointer
  mov    rbp,rsp                  ; establish this frame
  mov    QWORD PTR [rbp-0x8], rdi ; arg1 a   -> rdi
  mov    QWORD PTR [rbp-0x10],rsi ; arg2 b   -> rsi
  mov    QWORD PTR [rbp-0x18],rdx ; arg3 c   -> rdx
  mov    QWORD PTR [rbp-0x20],rcx ; arg4 d   -> rcx
  mov    QWORD PTR [rbp-0x28],r8  ; arg5 e   -> r8
  mov    QWORD PTR [rbp-0x30],r9  ; arg6 f   -> r9
  ...                             ; arg7 g read from [rbp+0x10]  (caller pushed it)
  ...
  ; result computed into rax
  pop    rbp
  ret                             ; return value in rax
```

**What to write.** Args 1–6 = `rdi, rsi, rdx, rcx, r8, r9`; arg 7 comes off the stack at a positive
offset from `rbp` (`[rbp+0x10]`, above the saved `rbp` and return address); the return value is in
`rax`; prologue is `push rbp; mov rbp,rsp`. This is the convention a Linux shellcode or raw API caller
must honour.

## Exercise 4 — Microsoft x64 calling convention

```bash
x86_64-w64-mingw32-gcc -O0 -g -o callconv.exe src/callconv.c
x86_64-w64-mingw32-objdump -d -M intel callconv.exe | sed -n '/<call_me>:/,/ret/p'
```

You will see the first four args in `rcx, rdx, r8, r9`, args 5–7 read from the stack **above** the
shadow space, and — critically — in `main`, before the `call call_me`, a reservation of stack for the
shadow space and outgoing args, e.g.:

```
  sub    rsp, 0x38            ; 0x20 shadow space + room for stack args + alignment
  mov    ecx, 0x1            ; arg1
  mov    edx, 0x2            ; arg2
  mov    r8d, 0x3            ; arg3
  mov    r9d, 0x4            ; arg4
  mov    DWORD PTR [rsp+0x20], 0x5   ; arg5 goes ABOVE the 32-byte shadow space
  ...
  call   call_me
```

**What to write.** Args 1–4 = `rcx, rdx, r8, r9`; the caller reserves **32 bytes of shadow space**
(`sub rsp, 0x20` minimum) before every call even for ≤4 args; the 5th argument lands at `[rsp+0x20]`.
Why it matters: if you hand-write a Win32 call and either (a) skip the shadow space or (b) leave `rsp`
not 16-byte aligned at the `call`, the callee corrupts the stack or faults inside an SSE instruction —
the single most common reason loader shellcode "randomly" crashes.

## Exercise 5 — The user/kernel boundary

```bash
strace -e trace=write ./memlayout        # libc path
# write(1, "memlayout: inspect me via /proc/<pid>/maps\n", 43) = 43
kill %1

gcc -O0 -g -o rawsyscall src/rawsyscall.c
strace -e trace=write ./rawsyscall        # no-libc path, same syscall
# write(1, "rawsyscall: wrote this via 'sysca"..., 53) = 53
objdump -d -M intel rawsyscall | grep -A3 -i syscall
#   mov    eax, 0x1          ; SSN for write on x86-64 Linux
#   syscall                  ; cross into the kernel
```

**What to write.** Both programs make the same `write` syscall; the number `1` goes in `rax`/`eax`, and
the arguments are in `rdi` (fd=1), `rsi` (buf), `rdx` (count) — the Linux syscall ABI. The disassembly
of `raw_write` shows the explicit `syscall` instruction with no libc wrapper around it. This is the
exact mirror of the Windows `ntdll` stub `mov r10, rcx; mov eax, SSN; syscall; ret`: user code sets up
the registers and executes `syscall` to transition to ring 0. (Note the one difference stated in
content.md: the *syscall* ABI uses `r10` for arg 4, whereas the *function-call* ABI uses `rcx`.)

Dead end: trying to `strace` inside a container without `SYS_PTRACE` / unconfined seccomp gives
`strace: ptrace(PTRACE_TRACEME, ...): Operation not permitted`. The compose file grants both — if you
run the sources in a plain container you must add them yourself.

## Exercise 6 — Parse a PE by hand

```bash
x86_64-w64-mingw32-gcc -O1 -shared -o winapi.dll src/winapi.c
python3 scripts/pe_inspect.py winapi.dll
```

Representative output (values vary by MinGW version):

```
[ DOS HEADER ]  e_magic = 0x5a4d ('MZ')   e_lfanew = 0x80
[ NT HEADERS ]  Signature = 0x4550 ('PE\0\0')
[ FILE_HEADER ] Machine = 0x8664 (AMD64)  NumberOfSections = 6..9
[ OPTIONAL_HEADER ]
   AddressOfEntryPoint = 0x1XXX (RVA)      ImageBase = 0x69... (DLL default base)
   Subsystem = 3 (console)                 DllCharacteristics = 0x4160 (DYNAMIC_BASE|NX_COMPAT|...)
[ SECTIONS ]
   .text   ... MEM_EXECUTE|MEM_READ|CNT_CODE
   .data   ... MEM_READ|MEM_WRITE
   .rdata  ... MEM_READ
   .pdata/.reloc/.idata/.edata ...
[ IMPORTS ]  USER32.dll: wsprintfA   KERNEL32.dll: OutputDebugStringA, ...
[ EXPORTS ]  add_and_report  ord=1  RVA=0x1XXX
```

**What to write.** Record `e_lfanew`, `AddressOfEntryPoint`, `ImageBase`, `Subsystem`,
`NumberOfSections`; identify `.text` as the `MEM_EXECUTE|MEM_READ` section and `.data` as
`MEM_READ|MEM_WRITE`; list the imports (`wsprintfA` from USER32, `OutputDebugStringA` from KERNEL32 —
these are what the loader resolves into the **IAT**) and the single export `add_and_report`. One-line
answer on the IAT: after the loader runs, the IAT slot for each imported function holds the **actual
runtime address** of that function inside the mapped DLL — which is exactly what IAT-hooking and
API-by-hash resolution read or overwrite.

Cross-check: `x86_64-w64-mingw32-objdump -x winapi.dll` prints the same headers, "The Import Tables"
and "The Export Tables" — a good habit so you trust the Python parser.

## Exercise 7 — Capstone (full solution)

### mystery_elf

```bash
cd /work
file build/mystery_elf
readelf -l build/mystery_elf        # R E vs RW LOAD segments (evidence of exec vs writable)
readelf -S build/mystery_elf        # enumerate sections; spot the odd one out
```

Among the normal toolchain sections (`.text`, `.rodata`, `.data`, `.bss`, `.comment`, …) there is a
non-standard section named **`.osep_elf`**. Dump and decode it:

```bash
readelf -x .osep_elf build/mystery_elf           # shows the hex + ASCII of the base64 payload
# or extract raw bytes and decode in one step:
objcopy -O binary --only-section=.osep_elf build/mystery_elf /dev/stdout | base64 -d; echo
```

Result:

```
OSEP-SL{elf_pt_load_r-x_plus_rw_segments}
```

### mystery_pe.dll

```bash
python3 scripts/pe_inspect.py build/mystery_pe.dll
```

Record `ImageBase`, `AddressOfEntryPoint`, the section table, the imports (`wsprintfA`,
`OutputDebugStringA`) and the exported function **`compute`**. Confirm its calling convention from the
disassembly:

```bash
x86_64-w64-mingw32-objdump -d -M intel build/mystery_pe.dll | sed -n '/<compute>:/,/ret/p'
#   ...   ecx (arg a), edx (arg b), r8d (arg c), r9d (arg d)  -> Microsoft x64
```

`compute(int,int,int,int)` takes its four args in `rcx, rdx, r8, r9` — Microsoft x64, as expected for a
PE. Now extract the hidden section (named **`.osep`**) and decode it:

```bash
python3 scripts/pe_inspect.py build/mystery_pe.dll --section .osep
#   raw (... bytes): b'T1NFUC1TTHtwZV9pYXRfcmVzb2x2ZXNfaW1wb3J0c19hdF9sb2FkX3RpbWV9'
# decode it:
python3 scripts/pe_inspect.py build/mystery_pe.dll --section .osep \
  | grep -oE "b'[A-Za-z0-9+/=]+'" | tr -d "b'" | base64 -d; echo
# (or just copy the base64 and: echo <b64> | base64 -d)
```

Result:

```
OSEP-SL{pe_iat_resolves_imports_at_load_time}
```

> Note: the flags are stored **base64-encoded** inside the custom section precisely so that a lazy
> `strings` sweep shows only gibberish — you have to (a) enumerate the section table to find the
> non-standard section and (b) decode it. That is the point: read the structure, don't grep.

### Analyst note (model answer, 3–5 sentences)

> Both binaries show the same OS primitives the course will later manipulate. The `LOAD`/section
> permissions (`R E` code vs `RW` data) are the W^X boundary an in-memory loader has to defeat by
> allocating or re-protecting executable memory. The PE's import table is the pre-IAT: at load the
> loader resolves `wsprintfA`/`OutputDebugStringA` into IAT slots, which is exactly what IAT hooking and
> API-hash resolvers read. The exported `compute` uses Microsoft x64 (`rcx,rdx,r8,r9` + shadow space),
> the contract any shellcode calling Win32 must honour. And the non-standard section I dumped is a
> reminder that the section table is authoritative metadata an attacker (adding a stub) or a defender
> (spotting an anomalous section) both read first.

## Self-check quiz

1. A process maps `.text` as `r-xp` and the stack as `rw-p`. Why does "write shellcode onto the stack
   and jump to it" fail on a modern system, and what two-step pattern do loaders use instead?
2. In `/proc/<pid>/maps`, what does it mean that a `libc.so.6` region is `r-xp` and file-backed, and
   why is that fact useful to an attacker wanting to unhook `ntdll` on Windows?
3. `size ./app` reports a non-zero `bss`. How many bytes does `.bss` occupy in the file on disk, and how
   does `readelf` let you confirm your answer?
4. Give the first four integer-argument registers for (a) System V AMD64 and (b) Microsoft x64. What is
   "shadow space" and who allocates it?
5. You hand-write a Win32 API call in assembly and it crashes inside the API, often in an SSE
   instruction. Name the two alignment/stack mistakes most likely responsible.
6. On x86-64 Linux, which register holds the syscall number, and which registers hold syscall arguments
   1–4? (Watch the one that differs from the function-call convention.)
7. What is the Windows `ntdll` stub for a native API (e.g. `NtWriteFile`) made of, and why is the SSN
   not safe to hard-code?
8. In a PE, what is the difference between a field expressed as an **RVA** and a **file offset**, and
   what does `pefile.get_offset_from_rva()` do?
9. After the Windows loader finishes, what does each **IAT** entry contain, and name one offensive and
   one defensive operation that reads or writes the IAT.
10. Two directory names share one inode number. What is that relationship called, and what has to be
    true before the file's data blocks are actually freed?

### Answers

1. The stack is `rw-` (not executable); NX/DEP faults on an attempt to execute it. Loaders either
   allocate memory `RW`, write the payload, then flip it to `RX` (`VirtualProtect`/`mprotect`), or
   allocate `RWX` directly — the first is preferred because `RWX` is a loud detection signal.
2. It is a read-only, executable, **shared** mapping of the on-disk library file; many processes share
   the same bytes. Because the clean library exists on disk and is mapped the same way everywhere, you
   can read a pristine copy of `ntdll`'s `.text` from disk (or remap it) to overwrite EDR's user-mode
   hooks — "unhooking".
3. Zero bytes on disk. `readelf -S` shows `.bss` with type **`NOBITS`** (and `readelf -l` shows the RW
   `LOAD` segment's `MemSiz` > `FileSiz`); the loader zero-fills it in memory.
4. (a) `rdi, rsi, rdx, rcx`; (b) `rcx, rdx, r8, r9`. Shadow space is 32 bytes the **caller** reserves on
   the stack before a Windows call so the callee may spill the four register args; it is allocated even
   when fewer than four args are passed.
5. (a) Not reserving the 32-byte shadow space before the `call`; (b) the stack not being 16-byte
   aligned at the `call` (an odd number of pushes), which breaks SSE instructions in the prologue.
6. Number in `rax`; args 1–4 in `rdi, rsi, rdx, **r10**` (the syscall ABI uses `r10` for arg 4, not
   `rcx`, because `syscall` clobbers `rcx` with the return address). Args 5–6 in `r8, r9`.
7. `mov r10, rcx; mov eax, <SSN>; syscall; ret`. The SSN (System Service Number) changes between Windows
   builds, so a hard-coded value breaks after an update; it must be resolved dynamically.
8. An RVA is an offset from `ImageBase` in the **mapped** image; a file offset is where the bytes sit in
   the **on-disk** file. `get_offset_from_rva()` converts an RVA to its raw file offset using the
   section that contains it (`RVA - VirtualAddress + PointerToRawData`).
9. Each IAT entry holds the **resolved runtime address** of an imported function in the mapped DLL.
   Offensive: IAT hooking / redirecting a call, or resolving APIs by hash and patching the slot.
   Defensive: scanning for IAT entries that point outside the owning module (a hook indicator).
10. A **hard link**: both names reference the same inode. The data blocks are freed only when the link
    count reaches zero **and** no process still holds the file open (no open descriptor) — which is why
    a running, unlinked binary keeps executing.
