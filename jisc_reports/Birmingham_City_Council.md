# GTI Analysis Report
Generated on: 2026-07-31 12:50:43


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence evaluation based on Google Threat Intelligence (GTI) and VirusTotal telemetry generated on **2026-07-31**. The analysis focused on three primary domain targets associated with UK educational services: [baes.ac.uk](https://www.virustotal.com/gui/domain/baes.ac.uk), [brasshouse.ac.uk](https://www.virustotal.com/gui/domain/brasshouse.ac.uk), and [learnbaes.ac.uk](https://www.virustotal.com/gui/domain/learnbaes.ac.uk).

Across all evaluated infrastructure elements—including primary domains, associated subdomains, communicating HTTP/HTTPS URLs, and historical IP resolutions—the overall threat security assessment verdict is **UNDETECTED** with a **NONE** severity rating. Out of 91 global security vendors, zero flagged any of the primary domains as malicious.

Despite the absence of active malicious indicators, the infrastructure analysis reveals a broad external surface consisting of remote access endpoints, web application interfaces, and shared hosting infrastructure. Key findings include:
* Shared hosting infrastructure between [brasshouse.ac.uk](https://www.virustotal.com/gui/domain/brasshouse.ac.uk) and [learnbaes.ac.uk](https://www.virustotal.com/gui/domain/learnbaes.ac.uk) resolving to IP [159.60.135.99](https://www.virustotal.com/gui/ip-address/159.60.135.99).
* Exposure of sensitive administrative subdomains such as [vpn.baes.ac.uk](https://www.virustotal.com/gui/domain/vpn.baes.ac.uk), [helpdesk.baes.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.baes.ac.uk), and internal portals like [staffzone.learnbaes.ac.uk](https://www.virustotal.com/gui/domain/staffzone.learnbaes.ac.uk).
* Active exposure of WordPress API functionality at [http://learnbaes.ac.uk/xmlrpc.php](https://www.virustotal.com/gui/url/434b37167da346db5b70777f907b1a14882a6008479375962650ff6a99096e7d), which presents a potential operational risk for amplification and brute-force attacks if unmanaged.

---

## II. Threat Actors and Campaigns

In the telemetry analyzed for this report, **no specific Threat Actors or active Cyber Threat Campaigns** were explicitly identified or linked to [baes.ac.uk](https://www.virustotal.com/gui/domain/baes.ac.uk), [brasshouse.ac.uk](https://www.virustotal.com/gui/domain/brasshouse.ac.uk), or [learnbaes.ac.uk](https://www.virustotal.com/gui/domain/learnbaes.ac.uk). 

### Threat Environment Analysis
While no targeted campaigns were observed in current vendor engine scans, educational institution domains under the `.ac.uk` Top-Level Domain (TLD) remain high-value targets for regional and opportunistic threat actors. Key attack vectors traditionally targeting such environments include:
1. **Credential Access via Remote Access Portals**: Subdomains like [vpn.baes.ac.uk](https://www.virustotal.com/gui/domain/vpn.baes.ac.uk) and learning platforms like [moodle.learnbaes.ac.uk](https://www.virustotal.com/gui/domain/moodle.learnbaes.ac.uk) represent critical targets for initial access brokers (IABs) seeking user credentials to facilitate network intrusion.
2. **Web Application Exploitation**: Administrative interfaces such as [prosolweb.baes.ac.uk](https://www.virustotal.com/gui/domain/prosolweb.baes.ac.uk) and content management system (CMS) endpoints like [http://learnbaes.ac.uk/xmlrpc.php](https://www.virustotal.com/gui/url/434b37167da346db5b70777f907b1a14882a6008479375962650ff6a99096e7d) are routinely scanned by automated exploit scanners for known software vulnerabilities.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps
1. **Restrict or Disable WordPress XML-RPC**:
   - Limit access to or disable [http://learnbaes.ac.uk/xmlrpc.php](https://www.virustotal.com/gui/url/434b37167da346db5b70777f907b1a14882a6008479375962650ff6a99096e7d) via web application firewall (WAF) or `.htaccess` configuration to prevent brute-force authentication attacks and XML-RPC pingback misuse.
2. **Secure Remote Access & Administrative Portals**:
   - Enforce mandatory Multi-Factor Authentication (MFA) and IP whitelisting across remote access and internal management subdomains, specifically [vpn.baes.ac.uk](https://www.virustotal.com/gui/domain/vpn.baes.ac.uk), [helpdesk.baes.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.baes.ac.uk), [staffzone.learnbaes.ac.uk](https://www.virustotal.com/gui/domain/staffzone.learnbaes.ac.uk), and [datazone.learnbaes.ac.uk](https://www.virustotal.com/gui/domain/datazone.learnbaes.ac.uk).
3. **Infrastructure Monitoring & Auditing**:
   - Perform periodic security baseline scans of shared server IP addresses, including [159.60.135.99](https://www.virustotal.com/gui/ip-address/159.60.135.99), [107.162.170.35](https://www.virustotal.com/gui/ip-address/107.162.170.35), [176.32.230.42](https://www.virustotal.com/gui/ip-address/176.32.230.42), [107.162.230.25](https://www.virustotal.com/gui/ip-address/107.162.230.25), and [79.170.40.234](https://www.virustotal.com/gui/ip-address/79.170.40.234), to ensure co-tenancy and configuration integrity.

### Proactive Detection Engineering (YARA Rule Syntax)
Although zero malicious binary files were detected within the target dataset, baseline rule monitoring should be established for web application environments to detect unauthorized server-side script uploads (e.g., PHP web shells) targeting endpoints such as [http://learnbaes.ac.uk/xmlrpc.php](https://www.virustotal.com/gui/url/434b37167da346db5b70777f907b1a14882a6008479375962650ff6a99096e7d).

```yara
rule Proactive_WebShell_PHP_Detection {
    meta:
        description = "Proactive detection rule for malicious PHP web shells on educational web portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $php_tag = "<?php" ascii
        $func_eval = "eval(" ascii lower
        $func_base64 = "base64_decode(" ascii lower
        $func_system = "system(" ascii lower
        $func_passthru = "passthru(" ascii lower
        $func_exec = "shell_exec(" ascii lower
        $func_proc = "proc_open(" ascii lower
    condition:
        $php_tag at 0 and 2 of ($func_*)
}
```

### Network Blocklist Candidates
* **Malicious IPs**: None currently flagged. All infrastructure IP addresses ([159.60.135.99](https://www.virustotal.com/gui/ip-address/159.60.135.99), [107.162.170.35](https://www.virustotal.com/gui/ip-address/107.162.170.35), [176.32.230.42](https://www.virustotal.com/gui/ip-address/176.32.230.42), [107.162.230.25](https://www.virustotal.com/gui/ip-address/107.162.230.25), [79.170.40.234](https://www.virustotal.com/gui/ip-address/79.170.40.234)) are clean and represent active legitimate web hosting; blocking is **not recommended** at this time.
* **Malicious Domains**: None currently flagged.

---

## IV. Key Threats Identified

The telemetry dataset was rigorously analyzed across file and infrastructure vectors. Threats have been categorized according to operational severity:

### Critical & High Severity Threats
* **None Identified**: No malicious files, malware binaries, command-and-control (C2) domains, or compromised links were identified in the telemetry.

### Medium & Low Operational Risk Indicators
* **Exposed Management Interfaces & APIs**:
  - **WordPress XML-RPC API Endpoint**: Identified at [http://learnbaes.ac.uk/xmlrpc.php](https://www.virustotal.com/gui/url/434b37167da346db5b70777f907b1a14882a6008479375962650ff6a99096e7d) (0/91 malicious verdict). XML-RPC endpoints are frequently targeted for brute-force credential stuffing and distributed denial-of-service (DDoS) reflection attacks if not explicitly restricted.
  - **Remote Access & Gateway Subdomains**: Subdomains [vpn.baes.ac.uk](https://www.virustotal.com/gui/domain/vpn.baes.ac.uk) and [sip.baes.ac.uk](https://www.virustotal.com/gui/domain/sip.baes.ac.uk) expose boundary entry points that require continuous monitoring against unpatched vulnerabilities.

---

## V. Undetected/Benign Observations

Detailed analysis of benign entities and undetected infrastructure confirms normal operational standing across all evaluated assets:

### 1. Primary Target: [baes.ac.uk](https://www.virustotal.com/gui/domain/baes.ac.uk)
* **Detection Verdict**: 0/91 security vendors (UNDETECTED / NONE severity).
* **Communicating URLs**:
  - [http://baes.ac.uk/](https://www.virustotal.com/gui/url/df4451b797245797e338814b6c3484466dafdcfa8fa5e3adb1526cc7fe5e44c8) (0/95 malicious)
  - [http://vle.baes.ac.uk/](https://www.virustotal.com/gui/url/8f3123cafd99c8730040cdb9958dc0360dd9f578edca1abc0f6ab1ff897031f3) (0/98 malicious)
* **Associated Subdomains**:
  - [learnerportal.baes.ac.uk](https://www.virustotal.com/gui/domain/learnerportal.baes.ac.uk) (Learner management portal)
  - [helpdesk.baes.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.baes.ac.uk) (IT helpdesk interface)
  - [enterpriseenrollment.baes.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.baes.ac.uk) (Enrollment services)
  - [sip.baes.ac.uk](https://www.virustotal.com/gui/domain/sip.baes.ac.uk) (SIP telephony infrastructure)
  - [prosolweb.baes.ac.uk](https://www.virustotal.com/gui/domain/prosolweb.baes.ac.uk) (Web application platform)
  - [etrackr.baes.ac.uk](https://www.virustotal.com/gui/domain/etrackr.baes.ac.uk) (Student progress tracking)
  - [ep.baes.ac.uk](https://www.virustotal.com/gui/domain/ep.baes.ac.uk) (E-portfolio platform)
  - [vle.baes.ac.uk](https://www.virustotal.com/gui/domain/vle.baes.ac.uk) (Virtual Learning Environment)
  - [vpn.baes.ac.uk](https://www.virustotal.com/gui/domain/vpn.baes.ac.uk) (Virtual Private Network gateway)

### 2. Primary Target: [brasshouse.ac.uk](https://www.virustotal.com/gui/domain/brasshouse.ac.uk)
* **Detection Verdict**: 0/91 security vendors (UNDETECTED / NONE severity).
* **Associated Subdomains**: [www.brasshouse.ac.uk](https://www.virustotal.com/gui/domain/www.brasshouse.ac.uk)
* **Communicating URLs**:
  - [https://brasshouse.ac.uk/term-dates](https://www.virustotal.com/gui/url/a483aba76a556113738adb3316e8e9638aeae165778bc204f45c9f4f4ab70b4a) (0/98 malicious)
  - [https://brasshouse.ac.uk/9-translation-interpreting-services](https://www.virustotal.com/gui/url/7011310cc53cd131761f2c15edf27655df55f169c35b70d33e60010410b5cafe) (0/90 malicious)
  - [https://brasshouse.ac.uk/contact-tis](https://www.virustotal.com/gui/url/ba3a80602db87cea6e9ad206a43e735ec55006997843827a415ea1279fad9ec8) (0/90 malicious)
  - [http://brasshouse.ac.uk/](https://www.virustotal.com/gui/url/a996e236d0099c134fefbcaa6bcda9fc4eb93869d7ee601bf5c3ce37a8ddbbaf) (0/88 malicious)
  - [http://brasshouse.ac.uk/mfl-courses/find-the-right-level](https://www.virustotal.com/gui/url/76b7d17a287594a6e8867f5255dd5d0f08346b0ac514f8e91f43f6cce084391a) (0/88 malicious)
  - [http://brasshouse.ac.uk/tis](https://www.virustotal.com/gui/url/00784e85468c31c9f7ced6441e97d8a19765d820cad82e8da46c0e9d250d331f) (0/93 malicious)
* **IP Resolutions**:
  - [159.60.135.99](https://www.virustotal.com/gui/ip-address/159.60.135.99) (Resolved: 2025-11-06)
  - [107.162.170.35](https://www.virustotal.com/gui/ip-address/107.162.170.35) (Resolved: 2021-12-19)
  - [176.32.230.42](https://www.virustotal.com/gui/ip-address/176.32.230.42) (Resolved: 2019-09-28)

### 3. Primary Target: [learnbaes.ac.uk](https://www.virustotal.com/gui/domain/learnbaes.ac.uk)
* **Detection Verdict**: 0/91 security vendors (UNDETECTED / NONE severity).
* **Associated Subdomains**:
  - [learnbaes.ac.uk](https://www.virustotal.com/gui/domain/learnbaes.ac.uk)
  - [www.learnbaes.ac.uk](https://www.virustotal.com/gui/domain/www.learnbaes.ac.uk)
  - [datazone.learnbaes.ac.uk](https://www.virustotal.com/gui/domain/datazone.learnbaes.ac.uk) (Internal data platform)
  - [moodle.learnbaes.ac.uk](https://www.virustotal.com/gui/domain/moodle.learnbaes.ac.uk) (Moodle LMS instance)
  - [staffzone.learnbaes.ac.uk](https://www.virustotal.com/gui/domain/staffzone.learnbaes.ac.uk) (Staff intranet portal)
  - [tutorzone.learnbaes.ac.uk](https://www.virustotal.com/gui/domain/tutorzone.learnbaes.ac.uk) (Tutor management interface)
  - [learnerzone.learnbaes.ac.uk](https://www.virustotal.com/gui/domain/learnerzone.learnbaes.ac.uk) (Student learning portal)
* **Communicating URLs**:
  - [https://www.learnbaes.ac.uk/](https://www.virustotal.com/gui/url/8295843865d2e4f4c36fb600320dbf9a5cdc5a4165d7afcae053bd8dbf5ad84e) (0/94 malicious)
  - [https://learnbaes.ac.uk/course-brochure](https://www.virustotal.com/gui/url/d352ed05c6d4128b53b5f392527fd8280ad72088038fb0817a1a089663f81448) (0/96 malicious)
  - [http://learnbaes.ac.uk/](https://www.virustotal.com/gui/url/0c88ddc6a1f844ac326d4295a4bd75d4821aac8ff39fa24ae12ee818d694787a) (0/96 malicious)
  - [https://learnbaes.ac.uk/about-us/who-we-are](https://www.virustotal.com/gui/url/c0f300664ca774746516ace48ed368d5cc782f26c8e319f92fe20e3e2f6b29aa) (0/96 malicious)
  - [https://learnbaes.ac.uk/about-us/term-dates](https://www.virustotal.com/gui/url/f73ff13289db72997e0502e4b25cbc6aaa7df31362036c3291622067ff49c321) (0/95 malicious)
  - [http://learnbaes.ac.uk/xmlrpc.php](https://www.virustotal.com/gui/url/434b37167da346db5b70777f907b1a14882a6008479375962650ff6a99096e7d) (0/91 malicious)
  - [https://learnbaes.ac.uk/where-to-find-a-course](https://www.virustotal.com/gui/url/9ca71169e71f07af93989c6f6c3adbbf4182f91bd5a1e025cc5926a76fe47667) (0/90 malicious)
  - [https://learnbaes.ac.uk/learner-services/information-advice](https://www.virustotal.com/gui/url/6a137a89029c5c2fc87107fb8a4880182b6e1419a8aa279692a932289cdee4bc) (0/88 malicious)
* **IP Resolutions**:
  - [159.60.135.99](https://www.virustotal.com/gui/ip-address/159.60.135.99) (Resolved: 2025-12-30)
  - [107.162.230.25](https://www.virustotal.com/gui/ip-address/107.162.230.25) (Resolved: 2021-10-21)
  - [79.170.40.234](https://www.virustotal.com/gui/ip-address/79.170.40.234) (Resolved: 2021-02-08)

---

## Target (DOMAIN): [baes.ac.uk](https://www.virustotal.com/gui/domain/baes.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://baes.ac.uk/](https://www.virustotal.com/gui/url/df4451b797245797e338814b6c3484466dafdcfa8fa5e3adb1526cc7fe5e44c8) *(Verdict: 0/95 malicious)*
  - [http://vle.baes.ac.uk/](https://www.virustotal.com/gui/url/8f3123cafd99c8730040cdb9958dc0360dd9f578edca1abc0f6ab1ff897031f3) *(Verdict: 0/98 malicious)*
- **Subdomains**:
  - [learnerportal.baes.ac.uk](https://www.virustotal.com/gui/domain/learnerportal.baes.ac.uk)
  - [helpdesk.baes.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.baes.ac.uk)
  - [enterpriseenrollment.baes.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.baes.ac.uk)
  - [sip.baes.ac.uk](https://www.virustotal.com/gui/domain/sip.baes.ac.uk)
  - [prosolweb.baes.ac.uk](https://www.virustotal.com/gui/domain/prosolweb.baes.ac.uk)
  - [etrackr.baes.ac.uk](https://www.virustotal.com/gui/domain/etrackr.baes.ac.uk)
  - [ep.baes.ac.uk](https://www.virustotal.com/gui/domain/ep.baes.ac.uk)
  - [vle.baes.ac.uk](https://www.virustotal.com/gui/domain/vle.baes.ac.uk)
  - [vpn.baes.ac.uk](https://www.virustotal.com/gui/domain/vpn.baes.ac.uk)
---
## Target (DOMAIN): [brasshouse.ac.uk](https://www.virustotal.com/gui/domain/brasshouse.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://brasshouse.ac.uk/term-dates](https://www.virustotal.com/gui/url/a483aba76a556113738adb3316e8e9638aeae165778bc204f45c9f4f4ab70b4a) *(Verdict: 0/98 malicious)*
  - [https://brasshouse.ac.uk/9-translation-interpreting-services](https://www.virustotal.com/gui/url/7011310cc53cd131761f2c15edf27655df55f169c35b70d33e60010410b5cafe) *(Verdict: 0/90 malicious)*
  - [https://brasshouse.ac.uk/contact-tis](https://www.virustotal.com/gui/url/ba3a80602db87cea6e9ad206a43e735ec55006997843827a415ea1279fad9ec8) *(Verdict: 0/90 malicious)*
  - [http://brasshouse.ac.uk/](https://www.virustotal.com/gui/url/a996e236d0099c134fefbcaa6bcda9fc4eb93869d7ee601bf5c3ce37a8ddbbaf) *(Verdict: 0/88 malicious)*
  - [http://brasshouse.ac.uk/mfl-courses/find-the-right-level](https://www.virustotal.com/gui/url/76b7d17a287594a6e8867f5255dd5d0f08346b0ac514f8e91f43f6cce084391a) *(Verdict: 0/88 malicious)*
  - [http://brasshouse.ac.uk/tis](https://www.virustotal.com/gui/url/00784e85468c31c9f7ced6441e97d8a19765d820cad82e8da46c0e9d250d331f) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [159.60.135.99](https://www.virustotal.com/gui/ip-address/159.60.135.99) *(Date: 2025-11-06)*
  - [107.162.170.35](https://www.virustotal.com/gui/ip-address/107.162.170.35) *(Date: 2021-12-19)*
  - [176.32.230.42](https://www.virustotal.com/gui/ip-address/176.32.230.42) *(Date: 2019-09-28)*
- **Subdomains**:
  - [www.brasshouse.ac.uk](https://www.virustotal.com/gui/domain/www.brasshouse.ac.uk)
---
## Target (DOMAIN): [learnbaes.ac.uk](https://www.virustotal.com/gui/domain/learnbaes.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.learnbaes.ac.uk/](https://www.virustotal.com/gui/url/8295843865d2e4f4c36fb600320dbf9a5cdc5a4165d7afcae053bd8dbf5ad84e) *(Verdict: 0/94 malicious)*
  - [https://learnbaes.ac.uk/course-brochure](https://www.virustotal.com/gui/url/d352ed05c6d4128b53b5f392527fd8280ad72088038fb0817a1a089663f81448) *(Verdict: 0/96 malicious)*
  - [http://learnbaes.ac.uk/](https://www.virustotal.com/gui/url/0c88ddc6a1f844ac326d4295a4bd75d4821aac8ff39fa24ae12ee818d694787a) *(Verdict: 0/96 malicious)*
  - [https://learnbaes.ac.uk/about-us/who-we-are](https://www.virustotal.com/gui/url/c0f300664ca774746516ace48ed368d5cc782f26c8e319f92fe20e3e2f6b29aa) *(Verdict: 0/96 malicious)*
  - [https://learnbaes.ac.uk/about-us/term-dates](https://www.virustotal.com/gui/url/f73ff13289db72997e0502e4b25cbc6aaa7df31362036c3291622067ff49c321) *(Verdict: 0/95 malicious)*
  - [http://learnbaes.ac.uk/xmlrpc.php](https://www.virustotal.com/gui/url/434b37167da346db5b70777f907b1a14882a6008479375962650ff6a99096e7d) *(Verdict: 0/91 malicious)*
  - [https://learnbaes.ac.uk/where-to-find-a-course](https://www.virustotal.com/gui/url/9ca71169e71f07af93989c6f6c3adbbf4182f91bd5a1e025cc5926a76fe47667) *(Verdict: 0/90 malicious)*
  - [https://learnbaes.ac.uk/learner-services/information-advice](https://www.virustotal.com/gui/url/6a137a89029c5c2fc87107fb8a4880182b6e1419a8aa279692a932289cdee4bc) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [159.60.135.99](https://www.virustotal.com/gui/ip-address/159.60.135.99) *(Date: 2025-12-30)*
  - [107.162.230.25](https://www.virustotal.com/gui/ip-address/107.162.230.25) *(Date: 2021-10-21)*
  - [79.170.40.234](https://www.virustotal.com/gui/ip-address/79.170.40.234) *(Date: 2021-02-08)*
- **Subdomains**:
  - [learnbaes.ac.uk](https://www.virustotal.com/gui/domain/learnbaes.ac.uk)
  - [datazone.learnbaes.ac.uk](https://www.virustotal.com/gui/domain/datazone.learnbaes.ac.uk)
  - [moodle.learnbaes.ac.uk](https://www.virustotal.com/gui/domain/moodle.learnbaes.ac.uk)
  - [staffzone.learnbaes.ac.uk](https://www.virustotal.com/gui/domain/staffzone.learnbaes.ac.uk)
  - [tutorzone.learnbaes.ac.uk](https://www.virustotal.com/gui/domain/tutorzone.learnbaes.ac.uk)
  - [learnerzone.learnbaes.ac.uk](https://www.virustotal.com/gui/domain/learnerzone.learnbaes.ac.uk)
  - [www.learnbaes.ac.uk](https://www.virustotal.com/gui/domain/www.learnbaes.ac.uk)
---