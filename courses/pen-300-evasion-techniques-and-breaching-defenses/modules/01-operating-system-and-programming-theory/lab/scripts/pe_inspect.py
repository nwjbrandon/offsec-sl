#!/usr/bin/env python3
# pe_inspect.py - PEN-300 Module 01 lab (local, legal).
#
# Parse a PE file by hand-ish using the `pefile` library and print the exact
# structures the course cares about: DOS header (e_lfanew), NT signature,
# FILE_HEADER, OPTIONAL_HEADER (ImageBase, AddressOfEntryPoint, Subsystem,
# SizeOfImage), the section table (RVA / raw offset / characteristics), and the
# import and export directories (the data behind the IAT/EAT).
#
# This only READS a PE file you built locally. It executes nothing.
#
# Usage:  python3 scripts/pe_inspect.py winapi.dll
#         python3 scripts/pe_inspect.py mystery_pe.dll --section .osep
#
# Run with -I for extra safety when pointed at untrusted files:
#         python3 -I scripts/pe_inspect.py <file>

import argparse
import sys

try:
    import pefile
except ImportError:
    sys.exit("pefile not installed. In the lab container it is preinstalled; "
             "otherwise: pip install pefile")

CHARS = [
    ("MEM_EXECUTE", 0x20000000),
    ("MEM_READ",    0x40000000),
    ("MEM_WRITE",   0x80000000),
    ("CNT_CODE",    0x00000020),
    ("CNT_INIT_DATA", 0x00000040),
    ("CNT_UNINIT_DATA", 0x00000080),
]


def sec_chars(flags):
    return "|".join(name for name, bit in CHARS if flags & bit) or "(none)"


def main():
    ap = argparse.ArgumentParser(description="Inspect a PE file's structures.")
    ap.add_argument("path", help="path to the PE file")
    ap.add_argument("--section", help="dump raw bytes of this section (e.g. .osep)")
    args = ap.parse_args()

    pe = pefile.PE(args.path, fast_load=False)

    print("=" * 70)
    print(f"FILE: {args.path}")
    print("=" * 70)

    dos = pe.DOS_HEADER
    print("\n[ DOS HEADER ]")
    print(f"  e_magic   = {dos.e_magic:#06x}  ('MZ' = 0x5a4d)")
    print(f"  e_lfanew  = {dos.e_lfanew:#x}  (file offset of NT headers)")

    nt = pe.NT_HEADERS
    fh = pe.FILE_HEADER
    oh = pe.OPTIONAL_HEADER
    print("\n[ NT HEADERS ]")
    print(f"  Signature = {nt.Signature:#06x}  ('PE\\0\\0' = 0x4550)")
    print("\n[ FILE_HEADER ]")
    print(f"  Machine          = {fh.Machine:#06x}  (0x8664 = AMD64)")
    print(f"  NumberOfSections = {fh.NumberOfSections}")
    print(f"  Characteristics  = {fh.Characteristics:#06x}")
    print("\n[ OPTIONAL_HEADER ]")
    print(f"  Magic               = {oh.Magic:#06x}  (0x20b = PE32+)")
    print(f"  AddressOfEntryPoint = {oh.AddressOfEntryPoint:#x}  (RVA)")
    print(f"  ImageBase           = {oh.ImageBase:#x}")
    print(f"  SectionAlignment    = {oh.SectionAlignment:#x}")
    print(f"  FileAlignment       = {oh.FileAlignment:#x}")
    print(f"  SizeOfImage         = {oh.SizeOfImage:#x}")
    print(f"  Subsystem           = {oh.Subsystem}  (2 = GUI, 3 = CUI/console)")
    print(f"  DllCharacteristics  = {oh.DllCharacteristics:#06x}  "
          f"(0x40=DYNAMIC_BASE/ASLR, 0x100=NX_COMPAT/DEP)")

    print("\n[ SECTIONS ]")
    print(f"  {'Name':10} {'VA(RVA)':>10} {'VSize':>8} {'RawPtr':>10} "
          f"{'RawSize':>8}  Characteristics")
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin-1")
        print(f"  {name:10} {s.VirtualAddress:>#10x} {s.Misc_VirtualSize:>#8x} "
              f"{s.PointerToRawData:>#10x} {s.SizeOfRawData:>#8x}  "
              f"{sec_chars(s.Characteristics)}")

    print("\n[ IMPORTS (become the IAT at load) ]")
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("latin-1")
            funcs = [(imp.name.decode("latin-1") if imp.name
                      else f"ordinal#{imp.ordinal}") for imp in entry.imports]
            print(f"  {dll}: {', '.join(funcs)}")
    else:
        print("  (no import directory)")

    print("\n[ EXPORTS (the EAT) ]")
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            nm = exp.name.decode("latin-1") if exp.name else "(no name)"
            print(f"  {nm}  ord={exp.ordinal}  RVA={exp.address:#x}")
    else:
        print("  (no export directory)")

    if args.section:
        print(f"\n[ RAW BYTES OF SECTION {args.section} ]")
        found = False
        for s in pe.sections:
            name = s.Name.rstrip(b"\x00").decode("latin-1")
            if name == args.section:
                found = True
                data = s.get_data()
                # print both the raw repr and, if it decodes, the text
                print(f"  raw ({len(data)} bytes): {data!r}")
        if not found:
            print(f"  section {args.section} not found")

    pe.close()


if __name__ == "__main__":
    main()
