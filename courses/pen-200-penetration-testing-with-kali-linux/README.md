# PEN-200: Penetration Testing with Kali Linux

**Certification:** OSCP · **Level:** 200 · **Content:** 321h of content · **Source:** https://www.offsec.com/courses/pen-200/ (scraped 2026-12-14)

> Gain expertise in penetration testing topics, including XSS, SQL Injection, privilege escalation, Active Directory and AWS exploitation

## Overview

PEN-200 is OffSec’s hands-on ethical hacking and penetration testing certification course, teaching core pentesting skills including enumeration, exploitation, and evidence gathering for proof of work. It’s designed to prepare you for the OSCP+ exam, providing you with a lifetime penetration testing certification (OSCP). It offers a strong foundation for cybersecurity professionals looking to strengthen their understanding of penetration testing methodology

The Penetration Testing with Kali Linux (PEN-200) course is OffSec’s essential training program for aspiring penetration testers. The course teaches learners how to identify and exploit real-world vulnerabilities across computers, network security, web applications, and basic cloud environments. Emphasizing hands-on, practical learning, PEN-200 provides the core technical skills and mindset required to simulate offensive information security operations—and defend against them. It’s a critical resource for those pursuing roles such as penetration tester, security analyst, security specialist, or certified ethical hacker.

PEN-200 covers a wide range of topics and attack techniques, including:

- Providing an introduction to cybersecurity and an effective learning strategy to help you get started
- Performing enumeration and information gathering, including vulnerability scanning and vulnerability assessment
- Understanding encryption and cryptography
- Utilizing perimeter attacks in web and application security as well as client-side attacks, where we go into depth in the commonly seen vulnerabilities such as XSS, Command Injection, Directory Traversal, File Uploads, and SQL Injection. We also cover password attacks and touch on Anti-Virus Evasion
- Performing Windows and Linux privilege escalation and lateral movements, including pivoting and tunneling techniques
- Using Active Directory, attacking Active Directory authentication, and lateral movement in Active Directory
- Enumerating and attacking AWS cloud infrastructure
- Learning how to use commonly used tools and commands in penetration testing, such as Nmap, Metasploit, Burp Suite, Hydra, Nessus, sqlmap, and Shellter

PEN-200 is organized into 20+ modules. Most modules have companion videos for the visually inclined learners. Most modules have hands-on labs to help learners practice the concept and theory taught in that module. After mastering each of the techniques and skills taught in all modules, learners can move on to the 9 challenge labs to practice a combination of skills in one lab, mimicking the real-world penetration test engagement. To help learners get ready for their OSCP+ certification exam, three challenge labs are designed to closely replicate the OSCP+ exam environment.

PEN-200 is suitable for those wishing to embark on a professional pen testing career, or wanting to learn ethical hacking skills possessed by pen testers. Before taking this course, we do suggest having hands-on practical knowledge of Linux and Windows administration, networking, and network scripting.

## Objectives

The following learning objectives highlight the key skills and knowledge areas that students will develop as they progress through the PEN-200 course

- Master information gathering and enumeration techniques
- Conduct vulnerability scanning with Nessus and Nmap
- Perform web application and client-side attacks
- Execute Windows and Linux privilege escalation techniques
- Implement port redirection and SSH tunneling
- Analyze and attack Active Directory environments
- Utilize public exploit resources and adapt them for specific scenarios
- Evade antivirus detection
- Generate and debug shellcode for penetration testing
- Write detailed and effective pen test reports

## Syllabus

The PEN-200 syllabus outlines a foundational penetration testing course designed to develop core skills through hands-on practice. It covers key techniques for attacking computers, networks, websites, and basic cloud environments, providing students with practical experience in real-world scenarios

Source: official module list (course page + syllabus PDF). Official PDF: `syllabus.pdf` (text in `syllabus.txt`).

| # | Module | Description |
|---|--------|-------------|
| 01 | [Introduction to Cybersecurity](modules/01-introduction-to-cybersecurity/README.md) | Master the core concepts, technologies, and best practices that form the bedrock of information security, providing a solid foundation for your pen testing journey |
| 02 | [Report Writing for Penetration Testers](modules/02-report-writing-for-penetration-testers/README.md) | Craft clear, actionable reports to detail security vulnerabilities, their potential impact, and step-by-step remediation guidance |
| 03 | [Information Gathering](modules/03-information-gathering/README.md) | Use advanced ethical hacking techniques and tools like Nmap and Shodan to map target systems and discover exploitable vulnerabilities |
| 04 | [Vulnerability Scanning](modules/04-vulnerability-scanning/README.md) | Use tools like Nessus and OpenVAS to identify known vulnerabilities in networks, applications, and systems to streamline your penetration testing process |
| 05 | [Introduction to Web Applications](modules/05-introduction-to-web-applications/README.md) | Learn how web applications function, what their underlying technologies are, and the architectural weaknesses that create common web security attack vectors |
| 06 | [Common Web Application Attacks](modules/06-common-web-application-attacks/README.md) | Explore the techniques behind common web attacks, injection flaws, session hijacking, and the essential strategies to stop them |
| 07 | [SQL Injection Attacks](modules/07-sql-injection-attacks/README.md) | Master the art of manipulating databases through SQL injections to extract sensitive information, compromise backend systems, and escalate your privileges |
| 08 | [Client-Side Attacks](modules/08-client-side-attacks/README.md) | Exploit vulnerabilities in web browsers, browser extensions, and client-side technologies to compromise user systems and gain access |
| 09 | [Locating Public Exploits](modules/09-locating-public-exploits/README.md) | Find reliable public exploits, assess their significance, and responsibly integrate them into your security testing workflow |
| 10 | [Fixing Exploits](modules/10-fixing-exploits/README.md) | Adapt and customize existing exploits, employ obfuscation techniques, and develop creative payloads to bypass defenses and successfully test target systems |
| 11 | [Antivirus Evasion](modules/11-antivirus-evasion/README.md) | Develop strategies and techniques to disguise exploits, obfuscate payloads, and evade detection by antivirus solutions to simulate real-world attacker behavior |
| 12 | [Password Attacks](modules/12-password-attacks/README.md) | Uncover weak authentication practices using password cracking techniques like brute-force, dictionary attacks, and rainbow table methods to improve password security |
| 13 | [Windows Privilege Escalation](modules/13-windows-privilege-escalation/README.md) | Identify and exploit misconfigurations and vulnerabilities in Windows systems to gain admin-level access and more control within a network security framework |
| 14 | [Linux Privilege Escalation](modules/14-linux-privilege-escalation/README.md) | Escalate your privileges and gain root-level access to fully compromised servers and critical infrastructure on Linux systems |
| 15 | [Advanced Tunneling](modules/15-advanced-tunneling/README.md) | Establish covert channels, pivot through networks, evade detection, and maintain persistence during penetration tests with sophisticated tunneling protocols and techniques |
| 16 | [The Metasploit Framework](modules/16-the-metasploit-framework/README.md) | Use Metasploit’s broad capabilities for exploit development, payload generations, and post-exploitation activities to streamline your penetration testing tasks |
| 17 | [Active Directory: Introduction and Enumeration](modules/17-active-directory-introduction-and-enumeration/README.md) | Understand the structure of Active Directory, learn to enumerate users, groups, trusts, and sensitive configurations using tools like BloodHound and PowerView to identify attack paths |
| 18 | [Attacking Active Directory Authentication](modules/18-attacking-active-directory-authentication/README.md) | Exploit weaknesses in Active Directory authentication mechanisms (Kerberos, NTLM, etc) to compromise credentials and gain unauthorized access |
| 19 | [Lateral Movement in Active Directory](modules/19-lateral-movement-in-active-directory/README.md) | Move laterally in Active Directory environments, expand your control, and achieve your penetration testing objectives with post-exploitation techniques and tools |

## Prerequisites

While there are no formal prerequisites, it is strongly recommended that you have:

- A solid understanding of TCP/IP networking
- Reasonable Windows and Linux administration experience
- Familiarity with basic Bash and/or Python scripting


## Exam

- 24-Hour Proctored Exam
- All certification exams are proctored by an OffSec employee in a private VPN
- Hands-On Labs
- Identify, exploit, and report real-world vulnerabilities in live lab systems
- 3 Standalone Machines
- Machines are graded on initial access and privilege escalation
- 1 Active Directory Set
- Simulated breach scenario across 3 machines
- OSCP certification
- About the OSCP Exam
- The Offensive Security (OffSec) Certified Professional certification demonstrates your ability to ethically identify vulnerabilities, exploit systems, and escalate privileges.


## FAQ (from course page)

### Who is the PEN-200 course for?

The PEN-200 course is ideal for:

- Infosec professionals transitioning into penetration testing
- Ethical hackers seeking to master penetration testing certficiations
- Pen testers seeking an industry-recognized pentesting certification
- Those interested in a penetration testing career path
- Security professionals
- Network administrators
- Other technology professionals

### What are the PEN-200 prerequisites?

While there are no formal prerequisites, it is strongly recommended that you have:

- A solid understanding of TCP/IP networking
- Reasonable Windows and Linux administration experience
- Familiarity with basic Bash and/or Python scripting

### What's the difference between OSCP and OSCP+?

The OSCP+ designation will differ from the existing OSCP certification in only one way; it will expire three (3) years from issuance. During those three years, learners will have the opportunity to maintain the “+” designation by completing one of three continuing education paths:

- Take and pass a recertification exam within 6 months of the + expiration date
- Take and pass another qualifying OffSec certification exam before your + expires. List of qualifying exams:

 -  [OSEP](https://www.offsec.com/courses/pen-300/) (OffSec Experienced Penetration Tester)
 -  [OSWA](https://www.offsec.com/courses/web-200/) (OffSec Web Assessor)
 -  [OSED](https://www.offsec.com/courses/exp-301/) (OffSec Exploit Developer)
 -  [OSEE](https://www.offsec.com/courses/exp-401/) (OffSec Exploitation Expert)

- Successful completion of OffSec’s new [CPE program](https://help.offsec.com/hc/en-us/articles/35366391096596-OffSec-CPE-Program-and-Annual-Maintenance-Handbook).

Learners who choose not to maintain the + designation will still keep their OSCP certification, as the OSCP certification has no expiration date and continues to be valid indefinitely. For more info, read our article on [Changes to the OSCP](https://help.offsec.com/hc/en-us/articles/29840452210580-Changes-to-the-OSCP#h_01J6E5VRJD0VDSYK43DKSGRKRP).

The OSCP certification was previously named the Offensive Security Certified Professional.

### What job roles do OSCP+ certified professionals often hold?

The **OffSec Certified Professional (OSCP+) **is a highly respected cybersecurity certification in the cybersecurity industry. It demonstrates your hands-on skills in offensive security, ethical hacking, and penetration testing—making you a strong candidate for a variety of technical roles across the security landscape.

Earning the OSCP can open the door to roles such as:

- Licensed [Penetration Tester](https://www.offsec.com/cybersecurity-roles/penetration-tester/) (Network, Web App, or Red Team specialist)
- [Security Operations Center (SOC) Analyst](https://www.offsec.com/cybersecurity-roles/soc-analyst/)
- Security Researcher or Consultant
- IT Generalist
- [Incident Responder](https://www.offsec.com/cybersecurity-roles/incident-responder/)
- [Threat Hunter](https://www.offsec.com/cybersecurity-roles/threat-hunter/)
- [Cloud Engineer](https://www.offsec.com/cybersecurity-roles/cloud-security-engineer/)
- [DevSecOps Engineer](https://www.offsec.com/cybersecurity-roles/devsecops-engineer/)
- System Administrator
- Vulnerability Analyst
- [Cloud Security Engineer](https://www.offsec.com/cybersecurity-roles/cloud-security-engineer/)
- Cybersecurity Engineer

Employers value the OSCP+ for its rigorous, practical nature. Whether you're breaking into the field or aiming to advance your career, the OSCP+ signals a high level of technical competency and determination.

### What's next after the OSCP+?

After completion of your OSCP, we encourage you to maintain your OSCP+ Certification by renewing every 3 years. To master advanced penetration testing techniques, OffSec also offers the [PEN-300 Course and OSEP Certification](https://www.offsec.com/courses/pen-300/) as well as other certifications in [Exploit Development](https://www.offsec.com/courses/exp-301/), [Web Applications](https://www.offsec.com/courses/web-200/), [Security Operations](https://www.offsec.com/courses/soc-200/), [Threat Hunting](https://www.offsec.com/courses/th-200/), and [Incident Response](https://www.offsec.com/courses/ir-200/).

### How do I get CPE points for the PEN-200 course?

All of our fully released courses may qualify students for up to 40 (ISC)² CPE credits. To know if you are eligible to request a completion letter or to find course completion requirements, please visit our [How can I obtain (ISC)² CPE credits and/or a course completion letter for my course](https://help.offsec.com/hc/en-us/articles/15568144981780-How-can-I-obtain-ISC-CPE-credits-and-or-a-course-completion-letter-for-my-course) article.
