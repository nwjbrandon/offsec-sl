# PEN-210: Wireless Network Attacks

**Certification:** OSWP · **Level:** 200 · **Content:** 480h of content · **Source:** https://www.offsec.com/courses/pen-210/ (scraped 2026-12-14)

> Learn the basics of wireless network security, including wireless standards, analyzing encryption vulnerabilities, capturing and interpreting wireless traffic, and ethically conducting attacks

## Overview

PEN-210 equips learners with practical skills in identifying, analyzing, and exploiting wireless network vulnerabilities, and provides you with hands-on exercises to set up and detect rogue access points and analyze wireless traffic with Wireshark

PEN-210 (Wireless Attacks) introduces the foundations of wireless network security, exploring common vulnerabilities and exploitation techniques. The course prepares learners in skills related to different types and architectures of Wi-Fi networks, wireless reconnaissance, and exploiting vulnerabilities in WPS.

PEN-210 teaches a range of wireless attack skills throughout the course, including:

- Utilizing mac80211, the wireless framework included in all modern Linux kernels under which most common functions are standardized
- Using Aircrack-ng, a suite of tools for wireless security assessment, including capturing packets, cracking passwords, and deauthenticating clients
- Creating a rogue AP and look for devices trying to connect to a legitimate AP with the same name
- Determining the chipset and driver for a Wi-Fi adapter, even if you can't physically access the hardware itself
- Capturing and decoding raw wireless frames with Kismet to identify access points and devices on the network

PEN-210 is constructed of 16 content modules, many with videos to assist learners in following along with the text. Upon completing PEN-210, learners will have mastered wireless security risk methodologies. Passing the accompanying exam to earn the OffSec Wireless Professional (OSWP) certification demonstrates a learner’s ability to identify and exploit vulnerabilities in 802.11 networks.

PEN-210 is ideal for penetration testers and security professionals seeking to expand their skill set to include wireless security policies and assessments. It has no formal prerequisites, though it’s strongly recommended that you have experience using the Linux command line, a solid understanding of TCP/IP networking, basic knowledge of wireless networking concepts (e.g., 802.11 protocols, encryption), and some familiarity with the standard skills of penetration testing.

## Objectives

The following learning objectives highlight the key skills and knowledge areas that students will develop as they progress through the PEN-210 course. These are aligned with the real-world tasks handled by a certified wireless network expert

- Understand IEEE 802.11 standards and amendments
- Describe various wireless network architectures and their components
- Analyze Wi-Fi encryption methods and their vulnerabilities
- Differentiate between packets and frames in the OSI model
- Use tools like Wireshark to capture and analyze wireless frames
- Perform wireless network attacks using tools such as Aircrack-ng and Kismet
- Implement and detect rogue access points
- Conduct attacks on WPA and WPA2 encrypted networks
- Explore and exploit WPS vulnerabilities
- Configure and secure wireless devices for ethical hacking

## Syllabus

The PEN-210 syllabus provides a comprehensive course that includes wireless standards, encryption, packet analysis, and hands-on attack techniques ranging from WPS and WPA exploitation to rogue access points and captive portals. These are crucial for professionals involved in security operations and penetration testing

Source: official module list (course page + syllabus PDF). Official PDF: `syllabus.pdf` (text in `syllabus.txt`).

| # | Module | Description |
|---|--------|-------------|
| 01 | [IEEE 802.11](modules/01-ieee-802-11/README.md) | Gain a deep understanding of the IEEE 802.11 wireless networking standards that form the foundation of Wi-Fi technology |
| 02 | [Wireless Networks](modules/02-wireless-networks/README.md) | Explore the architecture, components, and security challenges of wireless networks, including both infrastructure and ad-hoc modes |
| 03 | [WiFi Encryption](modules/03-wifi-encryption/README.md) | Learn about the various encryption protocols used in wireless networks, such as WEP, WPA, and WPA2, and their vulnerabilities |
| 04 | [Linux Wireless Tools, Drivers, and Stacks](modules/04-linux-wireless-tools-drivers-and-stacks/README.md) | Master essential Linux tools and drivers used for wireless network configuration, monitoring, and troubleshooting |
| 05 | [Wireshark Essentials](modules/05-wireshark-essentials/README.md) | Learn how to analyze wireless network traffic using Wireshark, a powerful packet capture and analysis tool |
| 06 | [Frames and Network Interaction](modules/06-frames-and-network-interaction/README.md) | Gain insights into wireless frame structure, network interactions, and protocols to understand the inner workings of wireless communications |
| 07 | [Aircrack-ng Essentials](modules/07-aircrack-ng-essentials/README.md) | Familiarize yourself with Aircrack-ng, a versatile suite of tools for wireless security assessment, including capturing packets, cracking passwords, and deauthenticating clients |
| 08 | [Cracking Authentication Hashes](modules/08-cracking-authentication-hashes/README.md) | Learn how to crack various wireless authentication hashes, such as WPA/WPA2 PSKs, to gain access to secured networks |
| 09 | [Attacking WPS Networks](modules/09-attacking-wps-networks/README.md) | Explore vulnerabilities in Wi-Fi Protected Setup (WPS) and learn how to exploit them to compromise wireless networks |
| 10 | [Rogue Access Points](modules/10-rogue-access-points/README.md) | Understand the risks posed by rogue access points, learn how to detect them, and implement mitigation measures |
| 11 | [Attacking WPA Enterprise](modules/11-attacking-wpa-enterprise/README.md) | Discover vulnerabilities in Wi-Fi Protected Access (WPA) and learn how to exploit them to compromise wireless enterprise networks |
| 12 | [Attacking Captive Portals](modules/12-attacking-captive-portals/README.md) | Learn how to exploit and bypass the login restrictions of a Wi-Fi network |
| 13 | [bettercap Essentials](modules/13-bettercap-essentials/README.md) | Gain insight on the installation, execution, and interaction with Bettercap to implement effective security measures to defend against vulnerabilities and man-in-the-middle techniques |
| 14 | [Kismet Essentials](modules/14-kismet-essentials/README.md) | Learn how to install Kismet, configure files, detect rogue devices and unauthorized access points while monitoring real-time network traffic |
| 15 | [Determining Chipsets and Drivers](modules/15-determining-chipsets-and-drivers/README.md) | Identify vulnerabilities tied to specific chipsets or drivers, and choose the right tools for detecting and defending against wireless network attacks |
| 16 | [Manual Network Connections](modules/16-manual-network-connections/README.md) | Spot suspicious behavior, avoid insecure automatic connections, and configure connections securely to reduce the risk of wireless network attacks |

## Prerequisites

While there are no formal prerequisites, it’s strongly recommended that you have:

- Comfort using the Linux command line
- Solid understanding of TCP/IP networking
- Basic knowledge of wireless networking concepts (e.g., 802.11 protocols, encryption


## Exam

- 4-Hour Proctored Exam
- All exams are proctored by an OffSec employee in a private VPN
- Hands-On Labs
- Identify, exploit, and report real-world vulnerabilities in live lab systems
- 3 Network Scenarios
- Obtain the wireless key in each scenario. Only one scenario can work at a time
- Connect to the Target Access Point (AP)
- Gain a proof file from the http://192.168.1.1/proof.txt
- OSWP certification
- About the OSWP Exam
- The OffSec Wireless Professional certification demonstrates the ability to identify and exploit vulnerabilities in 802.11 networks


## FAQ (from course page)

### Who is the PEN-210 course for?

PEN-210 is ideal for:

- Penetration Testers and Security Professionals seeking to expand their skillset to include wireless security policies and assessments
- Individuals with a foundation in networking and basic familiarity with Linux command line

### What are the PEN-210 prerequisites?

While there are no formal prerequisites, it’s strongly recommended that you have:

- Comfort using the Linux command line
- Solid understanding of TCP/IP networking
- Basic knowledge of wireless networking concepts (e.g., 802.11 protocols, encryption

### Does the OSWP certification expire?

Unlike the [OSCP+](https://www.offsec.com/courses/pen-200/), [OSIR](https://www.offsec.com/courses/ir-200/), and [OSTH](https://www.offsec.com/courses/th-200/), the OffSec Wireless Professional (OSWP) certification does not expire.

### What job roles do OSWP certified professionals often hold?

The **OffSec Wireless Security Professional (OSWP)** certification validates your expertise in analyzing, exploiting, and securing wireless networks—an increasingly critical area of cybersecurity.

By earning the OSWP, you demonstrate hands-on skills in wireless protocol analysis, network reconnaissance, encryption weaknesses, and wireless attack vectors. This makes you a strong candidate for a variety of roles that intersect with network security and infrastructure.

Career paths that can benefit from the OSWP include:

- Wireless Security Specialist
- [Penetration Tester](https://www.offsec.com/cybersecurity-roles/penetration-tester/) (with a focus on Wi-Fi and wireless attack surfaces)
- Network Security Analyst
- System Administrator
- Security Engineer
- IT Administrator (with security responsibilities)
- Technical Support Specialist (in security-focused environments)

While OSWP is more specialized than broader certifications like [OSCP+](https://www.offsec.com/courses/pen-200/), it’s a powerful addition for professionals aiming to deepen their skill set in wireless environments or expand into offensive security roles involving Wi-Fi and wireless technologies.

### How do I get CPE points for the PEN-210 course?

All of our fully released courses may qualify students for up to 40 (ISC)² CPE credits. To know if you are eligible to request a completion letter or to find course completion requirements, please visit our [How can I obtain (ISC)² CPE credits and/or a course completion letter for my course](https://help.offsec.com/hc/en-us/articles/15568144981780-How-can-I-obtain-ISC-CPE-credits-and-or-a-course-completion-letter-for-my-course) article.
