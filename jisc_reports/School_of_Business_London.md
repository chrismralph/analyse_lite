# GTI Analysis Report
Generated on: 2026-07-31 13:32:44


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

---

## I. Executive Summary

This Executive Risk Report presents a threat intelligence analysis of the primary domain target **[sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/sbusinesslondon.ac.uk)** based on multi-source security vendor telemetry compiled via VirusTotal / Google Threat Intelligence (GTI).

The primary evaluation target, **[sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/sbusinesslondon.ac.uk)**, is an academic and vocational education domain registered in the United Kingdom (`.ac.uk`). As of the analysis cutoff date (July 31, 2026), **0 out of 91 security vendors** have flagged this domain as malicious or suspicious. The overall assessment verdict is **UNDETECTED**, resulting in an overall threat severity score of **NONE**. 

A deep dive into associated infrastructure reveals legitimate web services hosting higher-education course content (such as CMI, ILM, OTHM, and QUALIFI certification programs), Learning Management Systems (LMS), and portal infrastructure across cloud hosting environments (primarily Google Cloud Platform). No active malicious payloads, phishing campaigns, command-and-control (C2) server infrastructure, or compromised subdomains were identified within the evaluated dataset. However, because educational web applications and student portals frequently serve as high-value targets for initial access brokers and credential harvesters, standard perimeter defensive controls and proactive telemetry monitoring remain strongly recommended.

---

## II. Threat Actors and Campaigns

Based on current VirusTotal/GTI telemetry, **no specific Threat Actors or active Cyber Campaigns** have been associated with **[sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/sbusinesslondon.ac.uk)** or its infrastructure.

### Strategic Threat Context
Although no active threat actor attribution exists for this specific domain in the available dataset, higher education domains containing online learning management systems—such as **[lms.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/lms.sbusinesslondon.ac.uk)** and **[moodlelms.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/moodlelms.sbusinesslondon.ac.uk)**—are frequently targeted by generic threat actor profiles, including:

1. **Initial Access Brokers (IABs):** Weaponizing unpatched web server vulnerabilities (e.g., in LMS platforms or WordPress plugins) to gain persistence and sell web-shell access on dark web marketplaces.
2. **Credential Harvesting Operations:** Setting up spear-phishing campaigns mimicking student logins such as **[portal.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/portal.sbusinesslondon.ac.uk)** to steal user credentials.
3. **SEO Poisoning / Malvertising Operators:** Hijacking subdomains or injecting outbound redirect links into legitimate course catalog pages (e.g., **[https://sbusinesslondon.ac.uk/courses/qualifi-level-4-diploma-in-cybersecurity/lecture/817](https://www.virustotal.com/gui/url/2b415d73f5de909c3d2091f53af240eabea95e15057ee56608980d4c541d4cce)**) to rank malicious domains higher in search engine results.

At present, telemetry indicates zero adversary activity or campaign indicators tied to this domain.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Continuous Portal & LMS Patching:** Ensure e-learning platforms mapped to subdomains like **[moodlelms.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/moodlelms.sbusinesslondon.ac.uk)** and **[lms.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/lms.sbusinesslondon.ac.uk)** are routinely patched against known Remote Code Execution (RCE) and SQL Injection (SQLi) vulnerabilities.
2. **Multi-Factor Authentication (MFA):** Enforce robust MFA across portal access endpoints, including **[portal.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/portal.sbusinesslondon.ac.uk)** and staff/admin login routes.
3. **Web Application Firewall (WAF) Implementation:** Deploy a WAF in front of web services hosted across Google Cloud IP addresses (e.g., **[34.149.36.179](https://www.virustotal.com/gui/ip-address/34.149.36.179)** and **[35.227.194.51](https://www.virustotal.com/gui/ip-address/35.227.194.51)**) to filter suspicious POST payloads and directory traversal attempts.
4. **Subdomain Hygiene:** Regularly audit DNS zones for stale subdomains (such as **[lmstest.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/lmstest.sbusinesslondon.ac.uk)** or **[edmazter.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/edmazter.sbusinesslondon.ac.uk)**) to prevent subdomain hijacking vectors.

### Proactive Threat Hunting YARA Rule
Although no malicious files were identified in the telemetry, the following proactive YARA rule can be deployed within SIEM/EDR or web application inspection engines to detect common PHP web shell artifacts typically used to compromise PHP-based educational systems:

```yara
rule Hunt_Generic_LMS_Webshell_Exploit {
    meta:
        description = "Proactive rule to detect common web shell injection patterns in educational web applications"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        target_domain = "sbusinesslondon.ac.uk"
    strings:
        $php_tag = "<?php" ascii lower
        $func1 = "passthru(" ascii wide
        $func2 = "shell_exec(" ascii wide
        $func3 = "system(" ascii wide
        $func4 = "eval(base64_decode(" ascii wide
        $func5 = "proc_open(" ascii wide
    condition:
        $php_tag at 0 and 2 of ($func*)
}
```

### Network Blocklist Candidates
*Note: None of the IP addresses or domains in the dataset are currently classified as malicious by security vendors. They represent legitimate educational infrastructure and Google Cloud hosting endpoints. Blocking these addresses is **not recommended** under normal operational conditions unless specific anomalous traffic is observed internally.*

- Target Domain: **[sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/sbusinesslondon.ac.uk)**
- Monitor/Inspect IP Addresses (Cloud Hosting Infrastructure):
  - **[34.149.36.179](https://www.virustotal.com/gui/ip-address/34.149.36.179)**
  - **[35.227.194.51](https://www.virustotal.com/gui/ip-address/35.227.194.51)**
  - **[34.160.17.71](https://www.virustotal.com/gui/ip-address/34.160.17.71)**
  - **[35.244.153.44](https://www.virustotal.com/gui/ip-address/35.244.153.44)**
  - **[34.120.190.48](https://www.virustotal.com/gui/ip-address/34.120.190.48)**
  - **[34.160.81.203](https://www.virustotal.com/gui/ip-address/34.160.81.203)**
  - **[35.190.31.54](https://www.virustotal.com/gui/ip-address/35.190.31.54)**
  - **[34.149.120.3](https://www.virustotal.com/gui/ip-address/34.149.120.3)**
  - **[35.214.98.74](https://www.virustotal.com/gui/ip-address/35.214.98.74)**
  - **[77.104.175.177](https://www.virustotal.com/gui/ip-address/77.104.175.177)**
  - **[77.72.4.194](https://www.virustotal.com/gui/ip-address/77.72.4.194)**

---

## IV. Key Threats Identified

A detailed breakdown of file-based threat vectors associated with the aggregated telemetry reveals **zero malicious file hashes**. 

### Severity Categorization Analysis:

- **Critical Severity (0 Identified):** No critical malicious binaries, ransomware components, or active rootkits were identified associated with the analyzed domain or URLs.
- **High Severity (0 Identified):** No high-severity stealers, trojans, web shells, or initial access payloads were observed.
- **Medium Severity (0 Identified):** No adware, potentially unwanted applications (PUAs), or suspicious script injectors were detected.
- **Low Severity (0 Identified):** No low-risk benign tools, test artifacts, or policy-violating utilities were observed.

All binary and document telemetry related to **[sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/sbusinesslondon.ac.uk)** demonstrates a completely clean posture across vendor scanning engines.

---

## V. Undetected / Benign Observations

The aggregated data comprises an extensive list of benign web endpoints, subdomains, and hosting IP addresses associated with **[sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/sbusinesslondon.ac.uk)**.

### 1. Web Endpoints & Course Telemetry
All submitted URLs demonstrate a **0/92 to 0/98 vendor detection score**, confirming that the web server is serving legitimate academic content without malicious script injection:

- Root & Web Portals:
  - **[https://sbusinesslondon.ac.uk/](https://www.virustotal.com/gui/url/0b5835c062b7a2ea9727288ef584e38db809899091fb50c31cdc2b2bda103671)** (0/94 vendors)
  - **[https://www.sbusinesslondon.ac.uk/](https://www.virustotal.com/gui/url/b8bef0278538c0a2a6440bfcb29e9e4afe8da0a73c40d96b9c7c8a421ffc4355)** (0/94 vendors)
  - **[http://www.sbusinesslondon.ac.uk/](https://www.virustotal.com/gui/url/981dc60f302985f1bef05bd129ad1cc836856878f1c6affc1924f22b40ee4703)** (0/92 vendors)
- Academic Program Pages & Specific Lecture Endpoints:
  - **[https://sbusinesslondon.ac.uk/courses/cbit-associate-award-in-leadership-and-management-level-5](https://www.virustotal.com/gui/url/a84e8affe0140dc2328969810958a21a4a2f4548f4136807751d49da37716370)** (0/92 vendors)
  - **[https://sbusinesslondon.ac.uk/courses/cbit-foundation-diploma-in-business-management-level-3](https://www.virustotal.com/gui/url/74502ff921bdea82c9d410145d724254bb78af19f8465cf0d3e8407ff23c8554)** (0/92 vendors)
  - **[https://sbusinesslondon.ac.uk/courses/ilm-level-7-diploma-in-strategic-leadership-and-management](https://www.virustotal.com/gui/url/570ef022c4e0e2a817822e4b0f00455e135c00be745b8c35ac4155b2884bad76)** (0/92 vendors)
  - **[https://sbusinesslondon.ac.uk/courses/ilm-level-5-certificate-in-leadership-and-management](https://www.virustotal.com/gui/url/5897d21a1cb52b9690da6e7f1fa1b04e097e2276187de21e059f19b70ed187b5)** (0/92 vendors)
  - **[https://sbusinesslondon.ac.uk/courses/ilm-level-3-certificate-in-leadership-and-management](https://www.virustotal.com/gui/url/9c956351a1a7c112c4edba10fffefa30f57cd23faa266abaae2358cddbda9947)** (0/92 vendors)
  - **[https://sbusinesslondon.ac.uk/courses/othm-level-5-extended-diploma-in-health-and-social-care-management](https://www.virustotal.com/gui/url/6f763f2fcce252e519c8e478f828e42e76246f29ffcc0ff0c2af9d52989c83e0)** (0/92 vendors)
  - **[https://sbusinesslondon.ac.uk/courses/othm-level-7-diploma-in-immersive-software-engineering](https://www.virustotal.com/gui/url/c18afca3cb8995977eee28697b81d3274537206a15f74145d55b960bb500756e)** (0/92 vendors)
  - **[https://sbusinesslondon.ac.uk/courses/othm-level-7-diploma-in-public-administration](https://www.virustotal.com/gui/url/a036f4a2131e8f3565281e2cc0fd663fa84f0cd5739ff299d00041bdac28747e)** (0/92 vendors)
  - **[https://sbusinesslondon.ac.uk/courses/cmi-level-4-certificate-in-management-and-leadership](https://www.virustotal.com/gui/url/a8e94c5a7b3efe7a101bc39dfb054d5789edcbe88d6e277ceeae050959d74612)** (0/92 vendors)
  - **[https://sbusinesslondon.ac.uk/courses/qualifi-level-4-diploma-in-cybersecurity/lecture/817](https://www.virustotal.com/gui/url/2b415d73f5de909c3d2091f53af240eabea95e15057ee56608980d4c541d4cce)** (0/98 vendors)
  - **[https://sbusinesslondon.ac.uk/topics/accounting-and-finance-courses](https://www.virustotal.com/gui/url/fde6d6d2f13cb18c4ca0c5faadd92a60b15b00788bd28d63b40eabaa44918971)** (0/98 vendors)
  - **[https://sbusinesslondon.ac.uk/topics/business-management-courses](https://www.virustotal.com/gui/url/ea19310e2efc40f42788002e5e8ab4bc6aebd333356977b344d3f1e029dcbfec)** (0/98 vendors)

### 2. Subdomain Infrastructure
The target utilizes standard subdomains for organizational modules including learning platforms, region-specific instances, and administrative portals:
- **[sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/sbusinesslondon.ac.uk)**
- **[www.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/www.sbusinesslondon.ac.uk)**
- **[portal.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/portal.sbusinesslondon.ac.uk)**
- **[course.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/course.sbusinesslondon.ac.uk)**
- **[hub.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/hub.sbusinesslondon.ac.uk)**
- **[in.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/in.sbusinesslondon.ac.uk)**
- **[edmazter.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/edmazter.sbusinesslondon.ac.uk)**
- **[uae.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/uae.sbusinesslondon.ac.uk)**
- **[teachify.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/teachify.sbusinesslondon.ac.uk)**
- **[ascentsml.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/ascentsml.sbusinesslondon.ac.uk)**
- **[blog.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/blog.sbusinesslondon.ac.uk)**
- **[lmstest.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/lmstest.sbusinesslondon.ac.uk)**
- **[moodlelms.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/moodlelms.sbusinesslondon.ac.uk)**
- **[lms.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/lms.sbusinesslondon.ac.uk)**

### 3. Historical IP Resolutions
Historical DNS resolution telemetry reflects hosting migrations over time, shifting from legacy web hosting providers to modern cloud infrastructure (Google Cloud Platform):
- **GCP Hosting Infrastructure (2023–2024):**
  - **[34.149.36.179](https://www.virustotal.com/gui/ip-address/34.149.36.179)** (Resolved: 2024-07-05)
  - **[35.227.194.51](https://www.virustotal.com/gui/ip-address/35.227.194.51)** (Resolved: 2024-07-05)
  - **[34.160.17.71](https://www.virustotal.com/gui/ip-address/34.160.17.71)** (Resolved: 2024-06-18)
  - **[35.244.153.44](https://www.virustotal.com/gui/ip-address/35.244.153.44)** (Resolved: 2024-05-31)
  - **[34.120.190.48](https://www.virustotal.com/gui/ip-address/34.120.190.48)** (Resolved: 2024-05-07)
  - **[34.160.81.203](https://www.virustotal.com/gui/ip-address/34.160.81.203)** (Resolved: 2024-03-25)
  - **[35.190.31.54](https://www.virustotal.com/gui/ip-address/35.190.31.54)** (Resolved: 2024-01-21)
  - **[34.149.120.3](https://www.virustotal.com/gui/ip-address/34.149.120.3)** (Resolved: 2023-12-24)
  - **[35.214.98.74](https://www.virustotal.com/gui/ip-address/35.214.98.74)** (Resolved: 2020-06-13)
- **Legacy Server Hostings (2018–2019):**
  - **[77.104.175.177](https://www.virustotal.com/gui/ip-address/77.104.175.177)** (Resolved: 2019-09-08)
  - **[77.72.4.194](https://www.virustotal.com/gui/ip-address/77.72.4.194)** (Resolved: 2018-09-08)

All IP addresses show clean security reputations. No further defensive action is required against these benign infrastructure components at this time.

---

## Target (DOMAIN): [sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/sbusinesslondon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sbusinesslondon.ac.uk/courses/cbit-associate-award-in-leadership-and-management-level-5](https://www.virustotal.com/gui/url/a84e8affe0140dc2328969810958a21a4a2f4548f4136807751d49da37716370) *(Verdict: 0/92 malicious)*
  - [https://sbusinesslondon.ac.uk/courses/cbit-foundation-diploma-in-business-management-level-3](https://www.virustotal.com/gui/url/74502ff921bdea82c9d410145d724254bb78af19f8465cf0d3e8407ff23c8554) *(Verdict: 0/92 malicious)*
  - [https://sbusinesslondon.ac.uk/courses/ilm-level-7-diploma-in-strategic-leadership-and-management](https://www.virustotal.com/gui/url/570ef022c4e0e2a817822e4b0f00455e135c00be745b8c35ac4155b2884bad76) *(Verdict: 0/92 malicious)*
  - [https://sbusinesslondon.ac.uk/courses/ilm-level-5-certificate-in-leadership-and-management](https://www.virustotal.com/gui/url/5897d21a1cb52b9690da6e7f1fa1b04e097e2276187de21e059f19b70ed187b5) *(Verdict: 0/92 malicious)*
  - [https://sbusinesslondon.ac.uk/courses/ilm-level-3-certificate-in-leadership-and-management](https://www.virustotal.com/gui/url/9c956351a1a7c112c4edba10fffefa30f57cd23faa266abaae2358cddbda9947) *(Verdict: 0/92 malicious)*
  - [https://sbusinesslondon.ac.uk/courses/othm-level-5-extended-diploma-in-health-and-social-care-management](https://www.virustotal.com/gui/url/6f763f2fcce252e519c8e478f828e42e76246f29ffcc0ff0c2af9d52989c83e0) *(Verdict: 0/92 malicious)*
  - [https://sbusinesslondon.ac.uk/courses/othm-level-7-diploma-in-immersive-software-engineering](https://www.virustotal.com/gui/url/c18afca3cb8995977eee28697b81d3274537206a15f74145d55b960bb500756e) *(Verdict: 0/92 malicious)*
  - [https://sbusinesslondon.ac.uk/courses/othm-level-7-diploma-in-public-administration](https://www.virustotal.com/gui/url/a036f4a2131e8f3565281e2cc0fd663fa84f0cd5739ff299d00041bdac28747e) *(Verdict: 0/92 malicious)*
  - [https://sbusinesslondon.ac.uk/courses/cmi-level-4-certificate-in-management-and-leadership](https://www.virustotal.com/gui/url/a8e94c5a7b3efe7a101bc39dfb054d5789edcbe88d6e277ceeae050959d74612) *(Verdict: 0/92 malicious)*
  - [http://www.sbusinesslondon.ac.uk/](https://www.virustotal.com/gui/url/981dc60f302985f1bef05bd129ad1cc836856878f1c6affc1924f22b40ee4703) *(Verdict: 0/92 malicious)*
  - [https://sbusinesslondon.ac.uk/](https://www.virustotal.com/gui/url/0b5835c062b7a2ea9727288ef584e38db809899091fb50c31cdc2b2bda103671) *(Verdict: 0/94 malicious)*
  - [https://www.sbusinesslondon.ac.uk/](https://www.virustotal.com/gui/url/b8bef0278538c0a2a6440bfcb29e9e4afe8da0a73c40d96b9c7c8a421ffc4355) *(Verdict: 0/94 malicious)*
  - [https://sbusinesslondon.ac.uk/courses/qualifi-level-4-diploma-in-cybersecurity/lecture/817](https://www.virustotal.com/gui/url/2b415d73f5de909c3d2091f53af240eabea95e15057ee56608980d4c541d4cce) *(Verdict: 0/98 malicious)*
  - [https://sbusinesslondon.ac.uk/topics/accounting-and-finance-courses](https://www.virustotal.com/gui/url/fde6d6d2f13cb18c4ca0c5faadd92a60b15b00788bd28d63b40eabaa44918971) *(Verdict: 0/98 malicious)*
  - [https://sbusinesslondon.ac.uk/topics/business-management-courses](https://www.virustotal.com/gui/url/ea19310e2efc40f42788002e5e8ab4bc6aebd333356977b344d3f1e029dcbfec) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [34.149.36.179](https://www.virustotal.com/gui/ip-address/34.149.36.179) *(Date: 2024-07-05)*
  - [35.227.194.51](https://www.virustotal.com/gui/ip-address/35.227.194.51) *(Date: 2024-07-05)*
  - [34.160.17.71](https://www.virustotal.com/gui/ip-address/34.160.17.71) *(Date: 2024-06-18)*
  - [35.244.153.44](https://www.virustotal.com/gui/ip-address/35.244.153.44) *(Date: 2024-05-31)*
  - [34.120.190.48](https://www.virustotal.com/gui/ip-address/34.120.190.48) *(Date: 2024-05-07)*
  - [34.160.81.203](https://www.virustotal.com/gui/ip-address/34.160.81.203) *(Date: 2024-03-25)*
  - [35.190.31.54](https://www.virustotal.com/gui/ip-address/35.190.31.54) *(Date: 2024-01-21)*
  - [34.149.120.3](https://www.virustotal.com/gui/ip-address/34.149.120.3) *(Date: 2023-12-24)*
  - [35.214.98.74](https://www.virustotal.com/gui/ip-address/35.214.98.74) *(Date: 2020-06-13)*
  - [77.104.175.177](https://www.virustotal.com/gui/ip-address/77.104.175.177) *(Date: 2019-09-08)*
  - [77.72.4.194](https://www.virustotal.com/gui/ip-address/77.72.4.194) *(Date: 2018-09-08)*
- **Subdomains**:
  - [sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/sbusinesslondon.ac.uk)
  - [portal.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/portal.sbusinesslondon.ac.uk)
  - [course.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/course.sbusinesslondon.ac.uk)
  - [hub.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/hub.sbusinesslondon.ac.uk)
  - [in.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/in.sbusinesslondon.ac.uk)
  - [edmazter.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/edmazter.sbusinesslondon.ac.uk)
  - [uae.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/uae.sbusinesslondon.ac.uk)
  - [teachify.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/teachify.sbusinesslondon.ac.uk)
  - [ascentsml.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/ascentsml.sbusinesslondon.ac.uk)
  - [blog.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/blog.sbusinesslondon.ac.uk)
  - [lmstest.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/lmstest.sbusinesslondon.ac.uk)
  - [moodlelms.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/moodlelms.sbusinesslondon.ac.uk)
  - [lms.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/lms.sbusinesslondon.ac.uk)
  - [www.sbusinesslondon.ac.uk](https://www.virustotal.com/gui/domain/www.sbusinesslondon.ac.uk)
---