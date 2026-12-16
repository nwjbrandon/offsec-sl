; msgbox_x64.asm - SKELETON benign x64 MessageBox shellcode for PEN-300 Module 04.
;
; The INJECTED payload for the shellcode/APC/hijack exercises. It is deliberately
; inert: it pops a MessageBox and exits its thread cleanly (so the victim keeps
; running). You assemble it to a flat binary and feed that .bin to the injector.
;
; Your job: complete the PEB walk and API resolution so the stub resolves
; LoadLibraryA + GetProcAddress from kernel32, loads user32.dll, resolves
; MessageBoxA, and calls MessageBoxA(NULL,"injected","M04",MB_OK). The completed
; reference is in ../answers/msgbox_x64.asm.
;
; Assemble to raw bytes:
;     nasm -f bin msgbox_x64.asm -o msgbox.bin
;     python extract.py msgbox.bin          ; check it is clean, dump bytes
;
; HONESTY NOTE: a hand-written x64 PIC MessageBox stub is fiddly (stack alignment,
; ROR-13 hash constants). If yours misbehaves, assemble the output of
;     msfvenom -p windows/x64/messagebox TEXT="PEN-300 M04" TITLE="injected" -f raw -o msgbox.bin
; which is an equally BENIGN blob - this module is about the INJECTION, not about
; authoring shellcode (that is EXP-301 M06). Either way the bytes stay in your VM.

BITS 64
default rel

global start

start:
    ; Standard x64 shellcode prologue: save non-volatiles, align the stack to 16,
    ; and reserve 32 bytes of shadow space before any Win64 call.
    push rbp
    mov  rbp, rsp
    sub  rsp, 0x50
    and  rsp, -16

    ; TODO 1: locate kernel32.dll base via the PEB (x64)
    ;   mov rax, [gs:0x60]        ; PEB
    ;   mov rax, [rax+0x18]       ; PEB->Ldr
    ;   mov rsi, [rax+0x20]       ; InMemoryOrderModuleList.Flink
    ;   ... walk Flink twice (image -> ntdll -> kernel32), read DllBase at node+0x20

    ; TODO 2: parse kernel32 export directory; resolve LoadLibraryA + GetProcAddress
    ;   (ROR-13 hash loop, or name compare). Confirm hashes with:
    ;   python extract.py --hash LoadLibraryA --nul

    ; TODO 3: build "user32.dll",0 on the stack; call LoadLibraryA -> user32 base

    ; TODO 4: build "MessageBoxA",0 on the stack; call
    ;         GetProcAddress(user32, "MessageBoxA")

    ; TODO 5: MessageBoxA(NULL, "PEN-300 M04", "injected", MB_OK)
    ;   Win64 ABI: RCX=hWnd(0) RDX=lpText R8=lpCaption R9=uType(0). 32B shadow space.

    ; TODO 6: exit THIS thread cleanly so the victim survives:
    ;   resolve kernel32!RtlExitUserThread / ExitThread, or just return if the
    ;   injector started us as a thread (CreateRemoteThread) - a ret goes back to
    ;   RtlUserThreadStart and ends the thread without killing the process.
    mov  rsp, rbp
    pop  rbp
    ret
