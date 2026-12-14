# TH-200: Foundational Threat Hunting

**Certification:** OSTH · **Level:** 200 · **Content:** 54h of content · **Source:** https://www.offsec.com/courses/th-200/ (scraped 2026-12-14)

> Learn threat hunting basic concepts and skills, including using common tools like CrowdStrike Falcon and Splunk to detect network and endpoint Indicators of Compromise (IoCs) and respond to threats

## Overview

TH-200 equips learners with essential skills to proactively detect and investigate cyber threats through behavioral analysis, threat actor profiling, and the use of network and endpoint indicators

TH-200: Foundational Threat Hunting equips learners with the essential skills and mindset to operate on the defensive side of cybersecurity. In today’s threat landscape, defenders must go beyond reactive security measures. Threat hunting is a proactive practice where security professionals seek out and identify threats before they can cause harm.

This course introduces the core concepts, tools, and methodologies used by enterprise defenders to detect, track, and respond to adversaries within networks and endpoints.

Learners will develop key capabilities, including:

- Understanding the threat actor landscape, with a focus on ransomware and Advanced Persistent Threats (APTs)
- Utilizing both network and endpoint Indicators of Compromise (IoCs) for proactive threat detection
- Highlighting the role of Intrusion Detection Systems (IDS) and Intrusion Prevention Systems (IPS), like Suricata, in monitoring for suspicious activities
- Explorations of various ransomware groups, including LockBit, CLOP, and BlackCat/ALPHV, with examples of how they exploit specific vulnerabilities
- Recognizing custom threat hunting, focusing on behavioral analysis and data correlation to detect advanced threats, using tools like CrowdStrike Falcon

TH-200 is organized into 7 modules with associated hands-on lab experiences and assessment questions. After completion of the content modules and labs, learners can work on a comprehensive Challenge Lab, which brings all of the skills they have learned in the course together and prepares them for the OSTH exam.

TH-200 is for anyone looking to build a strong foundation in threat hunting, including SOC analysts, IT security specialists, and those aiming to transition into specialized cybersecurity roles. While there are no course prerequisites, it is encouraged that learners have some experience in cybersecurity, a solid foundation in TCP/IP networking, and a familiarity with Linux and Windows operating systems.

## Objectives

The following learning objectives highlight the key skills and knowledge areas that students will develop as they progress through the TH-200 course

- Understand foundational concepts and practices of threat hunting
- Analyze the threat actor landscape to identify potential risks
- Learn to hunt for threats using network data and traffic analysis
- Conduct endpoint-based threat hunting to detect malicious activity
- Explore advanced hunting techniques without relying on indicators of compromise (IoCs)
- Gain hands-on experience with CrowdStrike Falcon and Splunk tools
- Create structured threat hunting strategies for enterprise environments

## Syllabus

The TH-200 syllabus covers essential threat hunting concepts, analysis of the threat actor landscape, advanced techniques without relying on IoCs, threat hunting in Azure environments, and hands-on Challenge Labs to apply skills in practical scenarios

Source: official module list (course page + syllabus PDF). Official PDF: `syllabus.pdf` (text in `syllabus.txt`).

| # | Module | Description |
|---|--------|-------------|
| 01 | [Threat Hunting Concepts and Practices](modules/01-threat-hunting-concepts-and-practices/README.md) | Learn about the different stages and types of threat hunts that enterprises use through an overview of basic objectives, concepts, and practices |
| 02 | [Threat Actor Landscape Overview](modules/02-threat-actor-landscape-overview/README.md) | Get an overview of various threat actors, with a focus on ransomware groups and Advanced Persistent Threats (APTs), and review in-depth discussions of several well-known actors |
| 03 | [Communication and Reporting for Threat Hunters](modules/03-communication-and-reporting-for-threat-hunters/README.md) | Discover how threat hunters use the Traffic Light Protocol to receive and use threat intelligence to create reports |
| 04 | [Hunting with Network Data](modules/04-hunting-with-network-data/README.md) | Use Network Indicators of Compromise (IoCs) with IDS/IPS tools like Suricata to monitor for suspicious activity, identify network compromises, and build practical threat-detection skills |
| 05 | [Hunting on Endpoints](modules/05-hunting-on-endpoints/README.md) | Hunt for threats with Endpoint IoCs and use intelligence- and hypothesis-based approaches to make your hunts more effective |
| 06 | [Threat Hunting with IoCs](modules/06-threat-hunting-with-iocs/README.md) | Hunt for threats without relying on known IoCs and focus on behavioral analysis and data correlation to detect advanced threats with tools like CrowdStrike Falcon |

## Prerequisites

While there are no formal prerequisites, it’s strongly encouraged that you have:

- A solid foundation in TCP/IP networking
- Familiarity with Linux and Windows operating systems
- Basic understanding of cybersecurity concepts

All of the above can be found in our [Threat Hunting Foundations Learning Path](https://www.offsec.com/learning/paths/threat-hunting-foundations/)


## Exam

- 8-Hour Proctored Exam
- All exams are proctored by an OffSec employee in a private VPN
- Hands-On Labs
- Identify, exploit, and report real-world vulnerabilities in live lab systems
- Conduct a Threat Hunting Sprint
- Identify indicators of a compromise by a threat actor
- Identify Compromised Systems
- Assess the impact of attacker actions and determine if data has been exfiltrated or encrypted
- OSTH certification
- About the OSTH Exam
- The OffSec Threat Hunter certification demonstrates proficiency in foundational threat hunting practices


## FAQ (from course page)

### Who is the TH-200 course for?

TH-200 is ideal for:

- Individuals looking to build a strong foundation in threat hunting
- Those aiming to transition into specialized security roles
- SOC Analysts
- IT Security Specialists

### What are the TH-200 prerequisites?

While there are no formal prerequisites, it’s strongly encouraged that you have:

- A solid foundation in TCP/IP networking
- Familiarity with Linux and Windows operating systems
- Basic understanding of cybersecurity concepts

All of the above can be found in our [Threat Hunting Foundations Learning Path](https://www.offsec.com/learning/paths/threat-hunting-foundations/)

### Does the OSTH certification expire?

Yes, the OSTH will expire 3 years after the date you passed the exam. To maintain the validity of your certification, consider one of the following renewal options before your expiration date:

- [Pass a Qualifying Exam](https://help.offsec.com/hc/en-us/articles/36010548001812): Take and pass an OffSec certification exam within the same category at the same level or higher before your certification expires.
- [Recertification Exam](https://help.offsec.com/hc/en-us/articles/31628469995412): Take and pass a recertification exam within six months before your certification’s expiration date to extend validity.
- [Continuing Professional Education (CPE) Program](https://help.offsec.com/hc/en-us/articles/35366391096596). You may refer to the CPE handbook for more information.

Please note that, if your certification expires, you will need to retake and pass the same certification exam.

### What job roles do OSTH certified professionals often hold?

The **OffSec Threat Hunter (OSTH)** certification is designed for cybersecurity professionals who want to specialize in proactively detecting and responding to threats within enterprise environments. It emphasizes advanced threat hunting techniques, including behavioral analysis, endpoint forensics, and adversary emulation.

With the OSTH certification, you demonstrate the ability to go beyond alerts and logs—identifying stealthy intrusions, uncovering hidden attacker behaviors, and strengthening an organization’s overall security posture.

Career roles suited to OSTH-certified professionals include:

- [Threat Hunter](https://www.offsec.com/cybersecurity-roles/threat-hunter/)
- [Incident Responder](https://www.offsec.com/cybersecurity-roles/incident-responder/)
- [SOC Analyst](https://www.offsec.com/cybersecurity-roles/soc-analyst/) (Tier 2 or 3)
- Blue Team Analyst
- Cyber Threat Intelligence Analyst
- Defensive Security Engineer

OSTH is especially valuable for professionals in environments where proactive defense and in-depth investigation are key to minimizing dwell time and reducing the impact of advanced persistent threats (APTs). It pairs well with other defensive or offensive certifications to round out a complete detection and response skill set.

### How do I get CPE points for the IR-200 course?

All of our fully released courses may qualify students for up to 40 (ISC)² CPE credits. To know if you are eligible to request a completion letter or to find course completion requirements, please visit our [How can I obtain (ISC)² CPE credits and/or a course completion letter for my course](https://help.offsec.com/hc/en-us/articles/15568144981780-How-can-I-obtain-ISC-CPE-credits-and-or-a-course-completion-letter-for-my-course) article.
