/*
 * detect.yar - reference detection rules for PEN-300 Module 04.
 *
 * Rule 1 flags a cross-process injector by its API surface: no single import is
 * damning (debuggers and profilers use them too), so we require the COMBINATION
 * that spells "write code into another process and run it". Rule 2 looks for the
 * in-memory atoms a PEB-walk shellcode leaves. Test:
 *     yara detect.yar inject.exe                      -> matches rule 1
 *     yara detect.yar C:\Windows\System32\notepad.exe -> no match (no FP)
 *     yara detect.yar msgbox.bin                      -> may match rule 2
 */

import "pe"

rule Module04_Injector_Indicators
{
    meta:
        author = "pen300-student"
        description = "Cross-process injector API combination (lab)"

    strings:
        $a1 = "VirtualAllocEx"      ascii
        $a2 = "WriteProcessMemory"  ascii
        $a3 = "CreateRemoteThread"  ascii
        $a4 = "QueueUserApc"        ascii nocase
        $a5 = "SetThreadContext"    ascii
        $a6 = "NtUnmapViewOfSection" ascii
        $a7 = "OpenProcess"         ascii

    condition:
        uint16(0) == 0x5A4D and
        $a7 and 2 of ($a1, $a2, $a3, $a4, $a5, $a6)
}

rule Module04_Shellcode_InMemory
{
    meta:
        description = "PEB-walk / API-hash atoms in an injected x64 payload (lab)"

    strings:
        // x64 PEB access:  mov rax, gs:[0x60]  = 65 48 8B 04 25 60 00 00 00
        $peb = { 65 48 8B 04 25 60 00 00 00 }
        // ROR-13 hash step over a name (rotate amount/target reg may vary):
        //   lodsb ; ror r32,0x0d ; add ...   -> AC C1 C? 0D
        $ror13 = { AC C1 (C8|C9|CA|CB|CC|CD|CE|CF) 0D }

    condition:
        any of them
}
