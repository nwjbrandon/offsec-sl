# PEN-300: Evasion Techniques and Breaching Defenses

**Certification:** OSEP · **Level:** 300 · **Content:** 671h of content · **Source:** https://www.offsec.com/courses/pen-300/ (scraped 2026-12-14)

> Develop advanced ethical hacking skills, including executing client-side attacks, bypassing application whitelisting, and performing advanced Active Directory attacks.

## Overview

PEN-300 is OffSec’s advanced penetration testing course, focused on evading defenses, developing custom techniques, and preparing for the OSEP exam. Learners engage with hands-on, live machines to perform a realistic penetration test using customized tools and countermeasures, building advanced skills in ethical hacking

PEN-300 is an advanced penetration testing course for experienced offensive security practitioners. The course is designed for the advanced penetration tester looking to sharpen offensive tradecraft against modern enterprise defenses. Building on the skills taught in PEN-200, PEN-300 focuses on real-world techniques for breaching and operating within hardened targets and mature organizations with established security programs. It prepares each security professional to tackle modern cybersecurity threats through realistic offensive operations and hands-on attack simulation. The course emphasizes hands-on development of techniques and tooling, encouraging learners to move beyond off-the-shelf solutions and craft custom approaches that work against modern defenses and evolving cyber threats.

Learners will practice advanced techniques covering client-side exploitation, social engineering, credential theft, lateral movement, privilege escalation, and persistence. The curriculum teaches how to evade detection from EDR and AV solutions, live off the land, and exploit application and operating system weaknesses across Windows and Linux environments. These concepts reinforce advanced security testing methodologies used in real-world offensive security engagements.

What You’ll Learn

Advanced offensive techniques and tool development Learn when to use common frameworks such as Metasploit and when to build custom toolchains or exploits tailored to the target environment.

Client-side attacks and social engineering Design and execute convincing client-side vectors that compromise users and applications, including advanced phishing methods.

EDR and AV evasion Master advanced antivirus evasion tactics, detection avoidance strategies, process migration, and in-memory payload delivery techniques.

Privilege escalation and lateral movement Chain exploits to escalate privileges on Windows and Linux hosts, leverage Active Directory weaknesses, and reduce exposure created by a single misconfiguration or vulnerability. Learners will also develop vulnerability assessment skills to identify and prioritize weaknesses across enterprise environments.

Advanced Windows offensive tradecraft Cover Windows-specific techniques such as credential harvesting, exploitation of administrative groups, persistence mechanisms, reflection-based stealth techniques, and executing staged payloads directly in memory.

Application exploitation Find and exploit weaknesses in modern application stacks, including Java and JavaScript components, and craft reliable attack vectors against web and enterprise applications. Learners will perform realistic penetration tests that simulate modern enterprise attack scenarios.

Maintaining access and post-exploitation Implement advanced methods for persistence, data exfiltration, and long-term control while minimizing detection risk and protecting sensitive data across enterprise systems and applications.

Course Structure and Hands-on Work

PEN-300 is organized into 20-plus modules. Each module begins with theory and then moves into practical application through hands-on exercises and code examples. These exercises are designed to build practical skills that learners can immediately apply during offensive security engagements. Many modules include video walk-throughs for visual learners. After completing the modules, learners apply what they learned in seven Challenge Labs that simulate complex, realistic engagements and prepare them for the OSEP exam. The Challenge Labs also serve as structured exam prep for the hands-on OSEP certification exam. This certification exam validates the learner’s ability to identify, exploit, and report vulnerabilities in professional offensive security environments. The exam requires demonstration of the ability to identify, exploit, and report on vulnerabilities, including the development of custom exploits, reflecting professional pen test reporting standards.

Prerequisites

This course is intended for those with a strong foundation in offensive security. We expect students to have completed PEN-200 and passed OSCP+ or to possess equivalent knowledge and experience. Learners should be comfortable with operating systems, TCP/IP networking, scripting (for example Python or Bash), and basic exploit development. Without that base, students may find the material challenging. The course is intended for cybersecurity professionals who already possess foundational offensive security experience and want to advance into more sophisticated attack methodologies.

Certification

Upon successful completion of the proctored exam, learners earn OffSec’s Experienced Penetration Tester certification, OSEP, validating practical pen testing capability in advanced offensive security engagements. The certification helps establish credibility as a cybersecurity professional capable of conducting advanced offensive operations in hardened environments. Many organizations view OSEP holders as certified advanced penetration testers equipped to simulate sophisticated real-world adversaries.

## Objectives

The following learning objectives highlight the key skills and knowledge areas students will develop as they progress through the PEN-300 course, including advanced penetration testing techniques

- Develop client-side attack techniques using Microsoft Office and other common applications, including building a reliable attack vector
- Master antivirus evasion methods and tools
- Bypass application whitelisting mechanisms like AppLocker
- Implement advanced lateral movement strategies in Windows and Linux environments
- Conduct sophisticated Active Directory exploitation and attacks to uncover hidden vulnerabilities
- Evade network detection systems, including IDS and IPS
- Perform advanced exploitation of Microsoft SQL and Active Directory
- Use advanced programming concepts and Win32 APIs for attack development

## Syllabus

The PEN-300 syllabus details an advanced-level penetration testing course focused on evasion techniques, client-side code execution, and post-exploitation tactics. It teaches methods for breaching defenses, exploiting Windows and Linux systems, and attacking Active Directory environments through hands-on labs and real-world scenarios

Source: official module list (course page + syllabus PDF). Official PDF: `syllabus.pdf` (text in `syllabus.txt`).

| # | Module | Description |
|---|--------|-------------|
| 01 | [Operating System and Programming Theory](modules/01-operating-system-and-programming-theory/README.md) | Study memory management, process scheduling, file systems, and other essential OS components, gaining a solid foundation for understanding and exploiting vulnerabilities |
| 02 | [Client-Side Code Execution with Office](modules/02-client-side-code-execution-with-office/README.md) | Focus on leveraging known vulnerabilities in Microsoft Office applications to craft malicious documents that trigger code execution on a victim's machine, gaining unauthorized access and control |
| 03 | [Client-Side Code Execution with Jscript](modules/03-client-side-code-execution-with-jscript/README.md) | Exploit Jscript for code execution attacks, gaining unauthorized access and control of machines in Windows environments |
| 04 | [Process Injection and Migration](modules/04-process-injection-and-migration/README.md) | Master the art of stealth and persistence by injecting malicious code into legitimate running processes, migrating between processes to evade detection and maintain control when processes are terminated |
| 05 | [Introduction to Antivirus Evasion](modules/05-introduction-to-antivirus-evasion/README.md) | Create malware that goes undetected with basic techniques like obfuscation and packing to bypass and evade antivirus software |
| 06 | [Advanced Antivirus Evasion](modules/06-advanced-antivirus-evasion/README.md) | Use advanced methods like signature-based and heuristic-based evasion to create malware that goes undetected by complex antivirus solutions |
| 07 | [Application Whitelisting](modules/07-application-whitelisting/README.md) | Bypass security measures intended to restrict the execution of unauthorized software |
| 08 | [Bypassing Network Filters](modules/08-bypassing-network-filters/README.md) | Gain access to restricted resources and networks with different techniques for bypassing network filters and firewalls |
| 09 | [Linux Post-Exploitation](modules/09-linux-post-exploitation/README.md) | Navigate file systems, manipulate user accounts, extract sensitive information, and establish persistent backdoors on compromised Linux systems |
| 10 | [Windows Post-Exploitation](modules/10-windows-post-exploitation/README.md) | Navigate file systems, manipulate user accounts, extract sensitive information, and establish persistent backdoors on compromised Windows systems |
| 11 | [Kiosk Breakouts](modules/11-kiosk-breakouts/README.md) | Break out of restricted kiosk environments like ATMs or point-of-sale terminals to gain control of their operating systems |
| 12 | [Windows Credentials](modules/12-windows-credentials/README.md) | Use different methods and techniques to extract valuable credentials like passwords and hashes from Windows systems |
| 13 | [Windows Lateral Movement](modules/13-windows-lateral-movement/README.md) | Exploit trust relationships, leverage vulnerabilities in services and protocols with tools like PsExec and Mimikatz to gain access to systems throughout a compromised Windows network |
| 14 | [Linux Lateral Movement](modules/14-linux-lateral-movement/README.md) | Exploit trust relationships, leverage vulnerabilities in services and protocols to gain access to systems throughout a compromised Linux network |
| 15 | [Microsoft SQL Attacks](modules/15-microsoft-sql-attacks/README.md) | Attack vulnerabilities in Microsoft SQL Server databases to extract sensitive data, escalate privileges, and gain control over entire systems |
| 16 | [Active Directory Exploitation](modules/16-active-directory-exploitation/README.md) | Exploit vulnerabilities in Active Directory to compromise domains in Windows networks |
| 17 | [Combining the Pieces](modules/17-combining-the-pieces/README.md) | Combine multiple exploits, techniques, and tools to create complex, multi-stage attacks to bypass multiple layers of security |
| 18 | [Trying Harder](modules/18-trying-harder/README.md) | Apply your knowledge and skills in challenging, real-world scenarios with complex network environments, hardened security measures, and realistic attack scenarios |

## Prerequisites

All learners are recommended to have either taken Penetration Testing with Kali Linux ([PEN-200](https://www.offsec.com/courses/pen-200/)) and passed the[OSCP+ certification](https://www.offsec.com/products/oscp-plus/) or have equivalent knowledge and skills.

These skills include:

- Working familiarity with Kali Linux and the Linux command line
- Solid ability in the enumeration of targets to identify vulnerabilities
- Basic scripting abilities in Bash, Python, and PowerShell
- Ability to identify and exploit vulnerabilities like SQL injection, file inclusion, and local privilege escalation
- Foundational understanding of Active Directory and knowledge of basic AD attacks
- Familiarity of C# programming is a plus for this course


## Exam

- 48-Hour Proctored Exam
- All exams are proctored by an OffSec employee in a private VPN
- Hands-On Labs
- Identify, exploit, and report real-world vulnerabilities in live lab systems
- Corporate Network Simulation
- Compromise multiple machines on one large network
- Multiple Attack Paths
- Some machines require multiple exploitation steps, while others will be fully exploitable remotely
- OSEP Certification
- About the OSEP Exam
- The OffSec Experienced Penetration Tester certification demonstrates advanced penetration skills making them highly sought-after experts in security organizations from sophisticated threats. The certification is highly respected among cybersecurity professionals seeking advanced offensive security expertise. It validates real-world offensive tradecraft in hardened environments and the responsible handling of sensitive information under exam conditions


## FAQ (from course page)

### Who is the PEN-300 course for?

The PEN-300 course is ideal for:

- Experienced penetration testers and security professionals
- Those seeking to master advanced penetration testing methodologies
- Existing OSCP+ certification holders

While the completion of [PEN-200](https://www.offsec.com/courses/pen-200/) (Penetration Testing with Kali Linux) is not a formal prerequisite, it is highly recommended due to the advanced nature of PEN-300.

### What are the PEN-300/OSEP prerequisites?

All learners are recommended to have either taken Penetration Testing with Kali Linux ([PEN-200](https://www.offsec.com/courses/pen-200/)) and passed the[OSCP+ certification](https://www.offsec.com/products/oscp-plus/) or have equivalent knowledge and skills.

These skills include:

- Working familiarity with Kali Linux and the Linux command line
- Solid ability in the enumeration of targets to identify vulnerabilities
- Basic scripting abilities in Bash, Python, and PowerShell
- Ability to identify and exploit vulnerabilities like SQL injection, file inclusion, and local privilege escalation
- Foundational understanding of Active Directory and knowledge of basic AD attacks
- Familiarity of C# programming is a plus for this course

### Which attack vectors are covered in PEN-300?

PEN-300 covers client-side vectors (malicious JavaScript, Java applets, browser-based chains), network service exploitation, application-level attacks, and social engineering tactics that target users and applications.

### Will I learn advanced techniques for evading detection?

Yes. Modules focus on detection-aware tradecraft: modifying payloads to bypass EDR/AV, living-off-the-land techniques, and reducing forensics artifacts while maintaining access.

### What about applications, web tech, and client-side scripting?

Expect hands-on tasks that involve exploiting insecure application logic, unsafe deserialization, and client-side scripting issues (e.g., unsafe JavaScript flows), plus guidance on testing both server-side applications and client stacks.

### Do labs include both Linux and Windows systems?

Yes. Labs intentionally span multiple operating systems and application stacks so you can practice cross-platform exploitation, privilege escalation, and post-exploitation activity.

### How does PEN-300 address emerging threats?

Course content and labs are updated to reflect new attack patterns, recent CVEs, and evolving defensive products. You’ll practice exploiting known vulnerabilities as well as developing adaptive strategies for newly observed threats.

### How does PEN-300 prepare me for real-world blue team interactions?

By teaching advanced evade-and-persist techniques and showing how defenders detect and respond, PEN-300 helps you write actionable findings that improve detection, hardening, and incident response.

### Are specific tools and languages taught?

The course covers major frameworks (including Metasploit) and demonstrates payloads and proof-of-concept code in common languages and environments—Java, JavaScript, Python, and shell scripting—plus guidance on building custom tooling.

### What job roles do OSEP certified professionals often hold?

The **OffSec Experienced Penetration Tester (OSEP)** certification is designed for professionals who want to take their offensive security skills to the next level. It emphasizes advanced penetration testing techniques, including evasive attack methods, Active Directory exploitation, and custom payload development.

OSEP-certified professionals are well-equipped to handle complex environments and simulate real-world attacker behavior, making them ideal candidates for a variety of specialized roles in cybersecurity. The certification is especially valuable for any cybersecurity professional pursuing advanced red teaming or penetration testing roles.

Common job roles for OSEP holders include:

- Advanced [Penetration Tester](https://www.offsec.com/cybersecurity-roles/penetration-tester/)
- Certified Advanced Penetration Tester
- Red Team Operator
- Security Researcher
- [Incident Responder](https://www.offsec.com/cybersecurity-roles/incident-responder/)
- [Threat Hunter](https://www.offsec.com/cybersecurity-roles/threat-hunter/)
- [Exploit Developer](https://www.offsec.com/cybersecurity-roles/exploit-developer/)
- Cybersecurity Consultant
- Offensive Security Engineer

The OSEP builds on foundational skills and demonstrates your ability to conduct stealthy, targeted attacks against hardened systems—qualities that are highly valued in roles involving proactive defense, adversary simulation, and advanced threat detection.

### Does the OSEP certification expire?

Unlike the [OSCP+](https://www.offsec.com/courses/pen-200/), [OSIR](https://www.offsec.com/courses/ir-200/), and [OSTH](https://www.offsec.com/courses/th-200/), the OffSec Experienced Penetration Tester (OSEP) certification does not expire.

### What's next after the OSEP?

The OSEP illustrates your expertise in advanced-level penetration testing and is part of the OSCE³ certification. Once you also pass the exam and earn your [OSWE](https://www.offsec.com/courses/web-300/) and [OSED](https://www.offsec.com/courses/exp-301/), you are automatically awarded the [OSCE³](https://www.offsec.com/certificates/osce3/), which showcases your dedication to the offensive security field and your ability to tackle complex security challenges.

### How do I get CPE points for the PEN-300 course?

All of our fully released courses may qualify students for up to 40 (ISC)² CPE credits. To know if you are eligible to request a completion letter or to find course completion requirements, please visit our [How can I obtain (ISC)² CPE credits and/or a course completion letter for my course](https://help.offsec.com/hc/en-us/articles/15568144981780-How-can-I-obtain-ISC-CPE-credits-and-or-a-course-completion-letter-for-my-course) article.
