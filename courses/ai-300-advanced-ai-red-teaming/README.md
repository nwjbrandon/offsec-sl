# AI-300: Advanced AI Red Teaming

**Certification:** OSAI · **Level:** 300 · **Content:** 65h of content · **Source:** https://www.offsec.com/courses/ai-300/ (scraped 2026-12-14)

> Gain hands-on expertise in AI cybersecurity, including attacking LLMs, multi-agent AI systems, RAG pipelines, embeddings, and AI infrastructure while building skills in securing AI, cloud security, and modern AI technologies

## Overview

OSAI+: Advanced AI Red Teaming (AI-300) is OffSec’s hands-on AI cybersecurity course designed to teach security professionals how to assess and exploit modern AI systems, including generative AI, LLMs, and multi-agent environments. Through practical labs and real-world scenarios, learners develop offensive techniques for attacking AI applications, strengthening threat detection, leveraging threat intelligence, and improving cyber defense strategies across AI infrastructure while preparing for an industry-recognized AI cybersecurity certification.

Advanced AI Red Teaming (AI-300) is OffSec’s advanced AI cybersecurity training course designed to help security professionals assess and exploit vulnerabilities in modern AI systems. As organizations increasingly adopt generative AI, machine learning models, and autonomous AI applications, the attack surface for cyber threats is rapidly expanding, increasing the need for stronger threat intelligence, risk management, and modern cyber defense strategies. Traditional penetration testing approaches were not designed for AI-enabled environments, where models, data pipelines, agents, and orchestration frameworks introduce entirely new security risks. As organizations deploy generative AI across production environments, the AI attack surface continues to expand, requiring new approaches to AI security testing and offensive assessment.

AI-300 teaches learners how to apply an adversary mindset to modern artificial intelligence technology, combining proven cybersecurity methodology with offensive techniques tailored for AI applications, deep learning systems, and emerging AI technologies. The course focuses on how real attackers identify weaknesses in AI-enabled environments, manipulate model behavior, and compromise the infrastructure supporting modern AI deployments.

The training emphasizes hands-on AI cybersecurity labs that simulate real-world environments where AI systems operate alongside traditional infrastructure. Learners interact with enterprise-style AI architectures that include LLMs, vector databases, multi-agent systems, model orchestration frameworks, and cloud security environments supportingAI infrastructure, reflecting how modern AI technology is deployed in production environments.

Throughout the course, learners develop practical skills to identify vulnerabilities, simulate adversarial attacks, and analyze the impact of weaknesses across complex AI ecosystems. By applying offensive security techniques to generative AI platforms, machine learning pipelines, and AI deployment environments, learners gain the expertise required to evaluate AI-enabled systems from an attacker’s perspective while supporting real-world security operations and incident response readiness.

The training culminates in the OffSec AI Red Teamer (OSAI) certification exam, a rigorous 24-hour practical red team engagement where learners must compromise a realistic AI-enabled enterprise environment. Successful candidates earn the OffSec AI Red Teamer (OSAI and OSAI+) certification, demonstrating practical expertise in assessing and exploiting modern AI systems.

AI-300 is designed for experienced cybersecurity professionals looking to expand their expertise into AI security and machine learning security, including penetration testers, red teamers, security engineers, and professionals pursuing roles such as AI security specialist or certified AI security professional.

## Objectives

The following learning objectives highlight the key skills and knowledge areas learners will develop as they progress through the AI-300 course

- Identify and map attack surfaces across modern AI systems, including generative AI, LLM applications, and machine learning environments
- Perform reconnaissance and threat detection and modeling for AI-enabled systems, identifying trust boundaries and high-value targets
- Exploit vulnerabilities in AI agents and multi-agent systems, including prompt injection and memory manipulation attacks
- Compromise RAG pipelines and vector databases through data poisoning and retrieval-layer manipulation
- Conduct embedding attacks and extract sensitive information from AI models and machine learning systems
- Exploit weaknesses in AI orchestration layers and tool integration frameworks used by modern AI applications
- Identify and exploit vulnerabilities across the AI supply chain, including datasets, models, and adapters
- Attack AI infrastructure and deployment environments, including model servers, cloud security platforms, and containerized workloads
- Perform model extraction, adversarial machine learning attacks, and AI system manipulation techniques
- Apply offensive methodology to assess AI cybersecurity risks and improve risk management strategies across AI environments

## Syllabus

The AI-300 syllabus outlines a hands-on AI cybersecurity course designed to teach offensive techniques for assessing modern AI systems, including generative AI applications, machine learning pipelines, and AI infrastructure. Through realistic scenarios and practical labs, learners develop skills for identifying and exploiting vulnerabilities across AI agents, data pipelines, orchestration frameworks, and model deployment environments while supporting security operations, strengthening incident response, and improving risk management in AI-driven environments.

Source: official module list (course page + syllabus PDF). Official PDF: `syllabus.pdf` (text in `syllabus.txt`).

| # | Module | Description |
|---|--------|-------------|
| 01 | [Introduction to Red Teaming AI Systems](modules/01-introduction-to-red-teaming-ai-systems/README.md) | Understand how artificial intelligence systems change the traditional attack surface. This module introduces the core concepts of AI cybersecurity, explains how adversaries target AI-enabled environments, and maps AI attacks to the red team lifecycle and modern cyber defense practices. |
| 02 | [Reconnaissance for AI Targets](modules/02-reconnaissance-for-ai-targets/README.md) | Learn how to identify and map AI applications, machine learning components, and model infrastructure within a target environment. Students practice reconnaissance techniques used to discover AI assets, dependencies, and exposed services without alerting defenders. |
| 03 | [Attacking AI Agents](modules/03-attacking-ai-agents/README.md) | Explore offensive techniques for manipulating AI agents by abusing prompt instructions, memory systems, and tool integrations. This module demonstrates how attackers influence autonomous AI applications while maintaining stealth. |
| 04 | [Attacking Multi-Agent Systems and A2A Protocols](modules/04-attacking-multi-agent-systems-and-a2a-protocols/README.md) | Analyze the architecture of multi-agent AI systems and learn how adversaries exploit trust relationships between agents. Students practice attacks such as message manipulation, agent impersonation, and workflow corruption. |
| 05 | [Exploiting RAG Pipelines](modules/05-exploiting-rag-pipelines/README.md) | Examine how attackers compromise retrieval-augmented generation (RAG) systems by poisoning knowledge sources and manipulating retrieval layers to control model outputs. |
| 06 | [Attacking Embeddings](modules/06-attacking-embeddings/README.md) | Understand the role of embeddings in machine learning systems and perform attacks such as embedding inversion and information extraction to recover sensitive data from AI models. |
| 07 | [Attacking Model Context Protocol and Tool Surfaces](modules/07-attacking-model-context-protocol-and-tool-surfaces/README.md) | Explore how orchestration layers and AI tool integration frameworks can be abused to escalate privileges or execute unintended actions within AI systems. |
| 08 | [Supply Chain Attacks on AI/ML Systems](modules/08-supply-chain-attacks-on-ai-ml-systems/README.md) | Learn how adversaries target the AI supply chain, including datasets, model weights, adapters, and dependencies. Students practice techniques used to introduce malicious artifacts into AI environments before deployment. |
| 09 | [AI Infrastructure and Deployment Exploits](modules/09-ai-infrastructure-and-deployment-exploits/README.md) | Identify vulnerabilities in AI infrastructure, including cloud security platforms, model servers, and containerized machine learning workloads. |
| 10 | [Threat Modeling for AI-Enabled Targets](modules/10-threat-modeling-for-ai-enabled-targets/README.md) | Develop strategies for identifying high-value AI assets, trust boundaries, and potential attack paths in complex AI environments while supporting risk management and improving threat detection capabilities. |
| 11 | [Assembling The Pieces - Capstone Red Team Engagement](modules/11-assembling-the-pieces-capstone-red-team-engagement/README.md) | Apply the techniques learned throughout the course during a full-spectrum red team engagement against a realistic enterprise AI environment, simulating how adversaries compromise production AI systems. |

## Prerequisites

AI-300 is an advanced AI cybersecurity course designed for learners with a strong foundation in cybersecurity. Students should have experience with penetration testing concepts, networking, Linux and Windows systems, and basic scripting.

A basic familiarity with AI systems or machine learning concepts, such as LLMs or generative AI applications, is helpful but not required. The course focuses on offensive security techniques for assessing AI-enabled systems, and learners without prior AI experience can still succeed.

OSCP or equivalent hands-on experience is recommended.


## Exam

- 24-Hour Proctored Exam
- All certification exams are proctored by an OffSec employee in a private VPN
- Hands-On AI Red Team Engagement
- Identify, exploit, and document vulnerabilities across AI-enabled systems in a realistic environment
- Enterprise AI Attack Environment
- Simulate attacks against modern AI systems including agents, data pipelines, and model infrastructure
- Practical AI Security Assessment
- Demonstrate your ability to compromise and assess modern AI systems in a real-world scenario
- OSAI+ certification
- About the OSAI+ Exam
- The OffSec AI Red Teamer (OSAI and OSAI+) is a hands-on AI security certification validating real-world offensive skills in securing AI systems and infrastructure.


## FAQ (from course page)

### Who is the AI-300: Advanced AI Red Teaming course for?

AI-300 is designed for experienced cybersecurity professionals who want to develop offensive skills for assessing and exploiting modern AI systems. This includes penetration testers, red teamers, security engineers, and professionals responsible for securing generative AI applications and machine learning environments.

The course is also suitable for AI engineers and developers who want to better understand how adversaries target AI-enabled systems and learn practical techniques for identifying and mitigating AI cybersecurity risks.

This also includes professionals seeking an AI security certification or advancing their skills through an AI cybersecurity course focused on real-world adversarial techniques.

### What are the prerequisites for AI-300?

AI-300 is an advanced AI cybersecurity course designed for learners with a strong foundation in cybersecurity. Students should have experience with penetration testing concepts, networking, Linux and Windows systems, and basic scripting.

A basic familiarity with AI systems or machine learning concepts, such as LLMs or generative AI applications, is helpful but not required. The course focuses on offensive security techniques for assessing AI-enabled systems, and learners without prior AI experience can still succeed.

OSCP or equivalent hands-on experience is recommended.

### What certification do I earn?

Learners who successfully complete the exam earn the OffSec AI Red Teamer (OSAI and OSAI+) certification. This certification demonstrates the ability to assess and exploit vulnerabilities across modern AI systems, generative AI applications, and machine learning infrastructure using real-world offensive security techniques.

### How long does the course take to complete?

AI-300 is a modular, self-paced training course. Most learners spend approximately 50–100 hours completing the course materials, hands-on labs, and practice environments before attempting the certification exam.

### What makes AI-300 different from traditional penetration testing courses?

Traditional penetration testing courses focus on networks, web applications, and operating systems. AI-300 focuses on the unique security risks introduced by modern AI systems, including generative AI applications, machine learning pipelines, AI agents, and model infrastructure. The course teaches offensive techniques specifically designed to assess and exploit vulnerabilities in these environments.

### What job roles can the OSAI prepare me for?

AI-300 prepares learners for roles focused on securing modern AI systems and applications. Professionals who complete this course may pursue positions such as AI security specialist, penetration tester, red teamer, AI security engineer, or cybersecurity analyst responsible for assessing machine learning and generative AI environments.

The course also benefits security engineers, AI engineers, and security researchers who need to identify vulnerabilities, simulate attacks, and assess risks across AI-enabled systems and infrastructure.

### What should I take after AI-300?

After completing AI-300 and earning the OSAI+ certification, learners can continue advancing their offensive security expertise through other OffSec training programs focused on advanced red teaming, exploitation techniques, and specialized cybersecurity domains.

### What is the difference between OSAI and OSAI+?

The OSAI+ designation will differ from the OSAI certification in only one way; it will expire three (3) years from issuance. During those three years, learners will have the opportunity to maintain the “+” designation by completing one of three continuing education paths:

- Take and pass a recertification exam within 6 months of the + expiration date
- Take and pass another qualifying OffSec certification exam before your + expires. List of qualifying exams:

 -  [OSEP](https://www.offsec.com/courses/pen-300/) (OffSec Experienced Penetration Tester)
 -  [OSWA](https://www.offsec.com/courses/web-200/) (OffSec Web Assessor)
 -  [OSED](https://www.offsec.com/courses/exp-301/) (OffSec Exploit Developer)
 -  [OSEE](https://www.offsec.com/courses/exp-401/) (OffSec Exploitation Expert)

- Successful completion of OffSec’s new [CPE program](https://help.offsec.com/hc/en-us/articles/35366391096596-OffSec-CPE-Program-and-Annual-Maintenance-Handbook).

Learners who choose not to maintain the + designation will still keep their OSAI certification, as the OSAI certification has no expiration date and continues to be valid indefinitely.

### Does the OSAI+ certification expire?

Yes, the OSAI+ will expire 3 years after the date you passed the exam. To maintain the validity of your certification, consider one of the following renewal options before your expiration date:

-

 -  [Pass a Qualifying Exam](https://help.offsec.com/hc/en-us/articles/36010548001812): Take and pass an OffSec certification exam within the same category at the same level or higher before your certification expires.
 -  [Recertification Exam](https://help.offsec.com/hc/en-us/articles/31628469995412): Take and pass a recertification exam within six months before your certification’s expiration date to extend validity.
 -  [Continuing Professional Education (CPE) Program](https://help.offsec.com/hc/en-us/articles/35366391096596). You may refer to the CPE handbook for more information.

Please note that, if your certification expires, you will need to retake and pass the same certification exam.

### How do I get CPE points for the AI-300 course?

All of our fully released courses may qualify students for up to 40 (ISC)² CPE credits. To know if you are eligible to request a completion letter or to find course completion requirements, please visit our [How can I obtain (ISC)² CPE credits and/or a course completion letter for my course](https://help.offsec.com/hc/en-us/articles/15568144981780-How-can-I-obtain-ISC-CPE-credits-and-or-a-course-completion-letter-for-my-course) article.
