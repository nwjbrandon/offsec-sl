/*
 TH-200 Module 06 - Threat Hunting with IoCs (capstone)
 SAMPLE YARA rule. YARA (https://virustotal.github.io/yara/) matches files or
 memory against string/byte patterns -- it is how you turn a known sample into
 a reusable *content* detection that survives a file rename or a changed hash.

 TEACHING POINT / HONESTY: this lab ships NO malware and NO real binary, so this
 rule has nothing to scan here -- it is included to show the FORM of the
 artefact a hunter produces, and how it sits above a hash on the Pyramid of
 Pain (a hash dies the moment one byte changes; these strings/mutex survive a
 recompile, until the actor refactors the tool itself).

 To exercise YARA's syntax safely, create a throwaway text file that merely
 CONTAINS these ASCII strings and scan it -- do NOT create an executable:
     printf 'Global\\a7f3c2-wuc-lock WindowsUpdateCheck update_check' > /tmp/sample.txt
     yara wulfpack_implant.yar /tmp/sample.txt      # yara v4.5.x
 The condition below requires MZ, so a .txt will not match -- that is expected;
 it demonstrates the header guard, not a real detection.
*/

rule WULFPACK_Implant_Strings
{
    meta:
        author      = "TH-200 capstone (teaching sample)"
        description = "Heuristic strings for the synthetic WULFPACK svchost32 implant"
        reference   = "../intel/threat-report.md"
        attack      = "T1547.001, T1071.001, T1036.005"
        tlp         = "AMBER"
        note        = "SYNTHETIC teaching rule - no real sample exists"

    strings:
        $mutex   = "Global\\a7f3c2-wuc-lock" ascii wide
        $runval  = "WindowsUpdateCheck" ascii wide
        $sni     = "telemetry.cdn-content.example" ascii wide
        $masq    = "svchost32.exe" ascii wide nocase

    condition:
        // PE header present AND at least the tool-level mutex plus one other
        uint16(0) == 0x5A4D and $mutex and 1 of ($runval, $sni, $masq)
}
