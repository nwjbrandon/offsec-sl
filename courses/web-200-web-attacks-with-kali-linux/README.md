# WEB-200: Web Attacks with Kali Linux

**Certification:** OSWA · **Level:** 200 · **Content:** 231h of content · **Source:** https://www.offsec.com/courses/web-200/ (scraped 2026-12-14)

> Learn web application security fundamentals using Kali Linux to find and exploit XSS, CSRF, SQLi, SSRF, XXE, CORS, SSTI, and more

## Overview

WEB-200 teaches web application vulnerability exploitation using Kali Linux tools. It covers essential techniques for identifying and exploiting XSS, SQL Injection, SSRF, and more, preparing learners for professional web application assessments and the OSWA certification

The WEB-200 course provides a comprehensive overview of web application vulnerabilities and their exploitation using tools available in Kali Linux. The purpose of this course is to explore the fundamental concepts needed to begin a much longer journey within Information Security, Penetration Testing, or Application Security. Web applications often represent the largest attack surface for an organization - anyone with a browser and internet access can discover and interact with a public-facing web application. By mastering the skills and techniques within this course, you will be prepared to identify and exploit vulnerabilities in web applications.

WEB-200 has topics and examples covering a large number of web application skills, including:

- Leveraging various types of Cross-Site Scripting (XSS) vulnerabilities using our Kali Linux environment
- Performing web application reconnaissance, enumerating web applications, and sourcing or generating wordlists
- Using fuzzing tools for SQL Injection vulnerabilities and sqlmap for automated site crawls, but also when a manual approach is preferred
- Mastering Burp Suite tools: Repeater, Comparer, Intruder, and Decoder, to be effective web assessors
- Understanding the impact of Server-side Request Forgery (SSRF) including how the vulnerability occurs, and how it interacts with the vulnerable server through a case study with two SSRF vulnerabilities found in a real-world application.

WEB-200 is organized into 16 modules, each with detailed explanations, specific case studies, and hands-on activities to emphasize the discovery, testing, and exploitation of these vulnerabilities to enhance offensive security skills. After the completion of the modules, learners will be able to test their knowledge on any one of 9 Challenge labs. Once prepared, the learner can sit for the OffSec Web Assessor (OSWA) certification, earning the right to share this accomplishment with employers.

WEB-200 is designed for learners who want to build foundational skills in professional web application assessments. The course material will help clarify the attacks and techniques used by malicious actors against web applications. Note that basic Linux, networking, and scripting skills will help significantly with this course.

## Objectives

The following learning objectives highlight the key skills and knowledge areas students will develop as they progress through the WEB-200 course

- Understand and discover various types of Cross-Site Scripting (XSS) vulnerabilities
- Exploit XSS vulnerabilities by injecting and executing malicious scripts
- Comprehend and identify SQL Injection points and exploit them to manipulate database queries
- Utilize fuzzing tools to discover SQL Injection vulnerabilities
- Learn the Same-Origin Policy and how it interacts with cross-origin requests
- Test and exploit Cross-Origin Resource Sharing (CORS) vulnerabilities
- Identify and exploit Cross-Site Request Forgery (CSRF) vulnerabilities
- Use tools like Burp Suite, Nmap, and Gobuster for web application testing
- Perform file, directory, and parameter discovery using tools like Wfuzz and Hakrawler
- Apply offensive JavaScript techniques for web application exploitation

## Syllabus

The WEB-200 syllabus provides a comprehensive curriculum on web application security, covering key vulnerabilities such as XSS, SQL Injection, SSRF, and more. The course includes hands-on labs focused on using tools like Burp Suite for web application enumeration, testing, and exploitation, preparing learners for professional assessments

Source: official module list (course page + syllabus PDF). Official PDF: `syllabus.pdf` (text in `syllabus.txt`).

| # | Module | Description |
|---|--------|-------------|
| 01 | [Tools for the Web Assessor](modules/01-tools-for-the-web-assessor/README.md) | Gain hands-on experience with industry-standard tools used by web application penetration testers |
| 02 | [Cross-Site Scripting (XSS) Introduction, Discovery, Exploitation and Case Study](modules/02-cross-site-scripting-xss-introduction-discovery-exploitation/README.md) | Learn how attackers inject malicious code into web pages to hijack user sessions, steal sensitive data, or deface websites |
| 03 | [Cross-Site Request Forgery (CSRF)](modules/03-cross-site-request-forgery-csrf/README.md) | Discover how attackers trick authenticated users in web applications and learn how you can identify and exploit CSRF vulnerabilities |
| 04 | [Exploiting CORS Misconfigurations](modules/04-exploiting-cors-misconfigurations/README.md) | Understand how to identify and fix CORS misconfigurations to keep your web applications safe |
| 05 | [Database Enumeration](modules/05-database-enumeration/README.md) | Discover the techniques that attackers use to steal sensitive information related to a web application’s database structure and how to stop them |
| 06 | [SQL Injection (SQLi)](modules/06-sql-injection-sqli/README.md) | Exploit vulnerabilities in web applications through SQL injections and learn techniques to prevent and mitigate SQL injection attacks |
| 07 | [Directory Traversal](modules/07-directory-traversal/README.md) | Learn how to identify and exploit directory traversal vulnerabilities and how you can prevent attackers from accessing restricted areas in your web servers |
| 08 | [XML External Entities](modules/08-xml-external-entities/README.md) | Learn how attackers user manipulate XML processors to exploit input vulnerabilities, how to secure your XML parsers, and to prevent XXE vulnerabilities in your web applications |
| 09 | [Server-Side Template Injection (SSTI)](modules/09-server-side-template-injection-ssti/README.md) | Learn how to identify and exploit SSTI vulnerabilities and how you can protect your web applications from server-side template injections |
| 10 | [Server-Side Request Forgery (SSRF)](modules/10-server-side-request-forgery-ssrf/README.md) | Understand different SSRF attack vectors and how to implement countermeasures against them |
| 11 | [Command Injection](modules/11-command-injection/README.md) | Learn how attackers take advantage of command injection vulnerabilities and the potential impact on your system’s integrity. Practice identifying, exploiting, and mitigating command injection vulnerabilities |
| 12 | [Insecure Direct Object Referencing](modules/12-insecure-direct-object-referencing/README.md) | Learn how to handle object references in a secure manner to prevent attackers from accessing private data or performing unauthorized actions |
| 13 | [Assembling the Pieces: Web Application Assessment Breakdown](modules/13-assembling-the-pieces-web-application-assessment-breakdown/README.md) | Combine and expand different web application attack and assessment techniques you’ve learned throughout the course |

## Prerequisites

While there are no formal prerequisites, it’s strongly recommended that you have a basic understanding of:

- Web development technologies (HTML, CSS, JavaScript)
- Networking Fundamentals
- Linux operation system basics

All of the above can be found in our [Web Application Assessment Essentials Learning Path](https://www.offsec.com/learning/paths/web-application-essentials/) which will give you the skills necessary for success in this course


## Exam

- 24-Hour Proctored Exam
- All exams are proctored by an OffSec employee in a private VPN
- Hands-On Labs
- Identify, exploit, and report real-world vulnerabilities in live lab systems
- 5 Independent Targets
- Each target contains local.txt and proof.txt files
- Exploit a Web Application
- Gain access to an authenticated administrator session and the proof.txt file from the server
- OSWA certification
- About the OSWA Exam
- The OffSec Web Assessor certification demonstrates your ability to identify and exploit vulnerabilities in web applications and stand out in the web security field


## FAQ (from course page)

### Who is the WEB-200 course for?

The WEB-200 course is ideal for:

- Security professionals seeking to enhance their web application security testing skills
- Those with knowledge of web development technologies and familiarity with Linux systems

### What are the WEB-200 prerequisites?

While there are no formal prerequisites, it’s strongly recommended that you have a basic understanding of:

- Web development technologies (HTML, CSS, JavaScript)
- Networking Fundamentals
- Linux operation system basics

All of the above can be found in our [Web Application Assessment Essentials Learning Path](https://www.offsec.com/learning/paths/web-application-essentials/) which will give you the skills necessary for success in this course

### Does the OSWA certification expire?

Unlike the [OSCP+](https://www.offsec.com/courses/pen-200/), [OSIR](https://www.offsec.com/courses/ir-200/), and [OSTH](https://www.offsec.com/courses/th-200/), the OffSecWeb Assessor (OSWA) certification does not expire.

### What job roles do OSWA certified professionals often hold?

The **OffSec Web Assessor (OSWA)** certification demonstrates your ability to identify and exploit common web application vulnerabilities through a practical, hands-on assessment. It’s ideal for those focused on securing modern web technologies and applications.

With OSWA, you’ll be equipped to pursue roles that involve offensive and defensive strategies for web application security, including:

- [Penetration Tester](https://www.offsec.com/cybersecurity-roles/penetration-tester/)(specializing in web applications)
- Web Application Security Tester
- Security Researcher
- [Cloud Security Engineer](https://www.offsec.com/cybersecurity-roles/cloud-security-engineer/)
- [DevSecOps Engineer](https://www.offsec.com/cybersecurity-roles/devsecops-engineer/)
- Application Security Analyst
- [Software Developer](https://www.offsec.com/cybersecurity-roles/software-developer/)(with a focus on secure coding practices)
- Bug Bounty Hunter

The OSWA is particularly valuable for professionals working with or building web-based systems, as it provides a strong understanding of vulnerabilities like injection attacks, authentication flaws, and client-side issues—all from an attacker’s perspective.

### What's next after the OSWA?

To learn advanced web attacks and exploitation techniques, OffSec also offers the [WEB-300 and OSWE certification](https://www.offsec.com/courses/web-300/) as well as other certifications in [Penetration Testing](https://www.offsec.com/courses/pen-200/), [Exploit Development](https://www.offsec.com/courses/exp-301/), [Security Operations](https://www.offsec.com/courses/soc-200/), [Threat Hunting](https://www.offsec.com/courses/th-200/), and [Incident Response](https://www.offsec.com/courses/ir-200/).

### How do I get CPE points for the WEB-200 course?

All of our fully released courses may qualify students for up to 40 (ISC)² CPE credits. To know if you are eligible to request a completion letter or to find course completion requirements, please visit our [How can I obtain (ISC)² CPE credits and/or a course completion letter for my course](https://help.offsec.com/hc/en-us/articles/15568144981780-How-can-I-obtain-ISC-CPE-credits-and-or-a-course-completion-letter-for-my-course) article.
