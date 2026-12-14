# OffSec Self-Study

Self-study tree built from the public course pages at https://www.offsec.com/courses/ (scraped 2026-12-14).
14 courses, 208 modules. Each course folder has the official **Overview**, **Objectives** and **Syllabus**;
each module folder is a slot for generated learning content, a lab, and answers.

| Code | Course | Cert | Level | Modules |
|------|--------|------|-------|---------|
| [SEC-100](courses/sec-100-cybersecurity-essentials/README.md) | Cybersecurity Essentials | OSCC-SEC | 100 | 39 |
| [PEN-103](courses/pen-103-kali-linux-revealed/README.md) | Kali Linux Revealed | KLCP | 100 | 11 |
| [PEN-200](courses/pen-200-penetration-testing-with-kali-linux/README.md) | Penetration Testing with Kali Linux | OSCP | 200 | 19 |
| [PEN-210](courses/pen-210-wireless-network-attacks/README.md) | Wireless Network Attacks | OSWP | 200 | 16 |
| [PEN-300](courses/pen-300-evasion-techniques-and-breaching-defenses/README.md) | Evasion Techniques and Breaching Defenses | OSEP | 300 | 18 |
| [WEB-200](courses/web-200-web-attacks-with-kali-linux/README.md) | Web Attacks with Kali Linux | OSWA | 200 | 13 |
| [WEB-300](courses/web-300-advanced-web-attacks-and-exploitation/README.md) | Advanced Web Attacks and Exploitation | OSWE | 300 | 24 |
| [EXP-301](courses/exp-301-windows-user-mode-exploit-development/README.md) | Windows User Mode Exploit Development | OSED | 300 | 10 |
| [EXP-401](courses/exp-401-advanced-windows-exploitation/README.md) | Advanced Windows Exploitation | OSEE | 400 | 4 |
| [SOC-200](courses/soc-200-security-operations-and-defensive-analysis/README.md) | Security Operations and Defensive Analysis | OSDA | 200 | 16 |
| [IR-200](courses/ir-200-foundational-incident-response/README.md) | Foundational Incident Response | OSIR | 200 | 12 |
| [TH-200](courses/th-200-foundational-threat-hunting/README.md) | Foundational Threat Hunting | OSTH | 200 | 6 |
| [SJD-100](courses/sjd-100-secure-java-development-essentials/README.md) | Secure Java Development Essentials | OSCC-SJD | 100 | 9 |
| [AI-300](courses/ai-300-advanced-ai-red-teaming/README.md) | Advanced AI Red Teaming | OSAI | 300 | 11 |

## Layout

```
courses/<code>-<name>/
  README.md          Overview, Objectives, Syllabus, prerequisites, exam, FAQ
  course.json        same data, machine-readable
  syllabus.pdf/.txt  official syllabus PDF (all courses except EXP-401)
  modules/NN-<topic>/
    README.md        module brief + progress checklist
    module.json      context for the content agent
    content.md       learning notes        (generated)
    lab/README.md    hands-on lab          (generated)
    answers/README.md worked solutions     (generated)
courses.json         every course in one file
AGENTS.md            spec for the agent that writes content, labs and answers
PROGRESS.md          generation status per module (run scripts/status.py)
_sources/            raw scraped HTML, decoded page data, syllabus PDFs
scripts/             refresh.sh (re-scrape + rebuild), build.py, decode.py, status.py
```

Generated files start with `<!-- STATUS: TODO -->` until the agent fills them.

## Notes

- **EXP-401** is in-person only. OffSec publishes no objectives or module syllabus for it, so its modules are the
  four "Topics covered" areas from the course page.
- Course objectives are published per course, not per module; each module carries the full list for context.
- Re-running the scraper (`scripts/refresh.sh`) refreshes READMEs and JSON but never overwrites
  `content.md`, `lab/` or `answers/` once they exist.
