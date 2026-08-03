# GTI Analysis Report
Generated on: 2026-07-31 12:24:49


## Executive AI Risk Report (Gemini)
# Executive Threat Intelligence & Risk Report

**Target Subject:** Domain Infrastructure Analysis for [alsalam.ac.uk](https://www.virustotal.com/gui/domain/alsalam.ac.uk)  
**Date of Assessment:** 2026-07-31  
**Overall Threat Verdict:** UNDETECTED / CLEAN (0/91 Security Vendor Detections)  
**Assessed Risk Level:** NONE (Baseline Operational Security Monitoring Recommended)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain infrastructure of [alsalam.ac.uk](https://www.virustotal.com/gui/domain/alsalam.ac.uk). Based on aggregated multi-engine security vendor telemetry from VirusTotal/GTI, the domain exhibits a clean operational footprint with **0 out of 91 vendors** marking it as suspicious or malicious, resulting in an overall verdict of **UNDETECTED** and a severity rating of **NONE**.

The domain functions as an academic/educational web platform hosting online courses, scholarly publications, student portals, and administrative web endpoints. Historical infrastructure analysis shows stable resolution across multiple web hosting IP addresses between 2016 and 2024, including [162.0.235.206](https://www.virustotal.com/gui/ip-address/162.0.235.206) (most recent active resolution) and previous IP bindings such as [104.248.160.88](https://www.virustotal.com/gui/ip-address/104.248.160.88) and [185.119.173.195](https://www.virustotal.com/gui/ip-address/185.119.173.195). 

While current intelligence indicates no active compromise, malware deployment, or command-and-control (C2) hosting, academic domains with active subdomains (such as authentication and payment portals) present an attractive target for credential harvesting, SEO poisoning, and web application exploitation if left unmonitored.

---

## II. Threat Actors and Campaigns

**Threat Actor Analysis:**  
No specific Threat Actors (APTs, eCrime syndicates, or hacktivists) are currently associated with [alsalam.ac.uk](https://www.virustotal.com/gui/domain/alsalam.ac.uk) within the analyzed dataset.

**Campaign Analysis:**  
There are no recorded active cyber campaigns leveraging this domain, its subdomains, or associated historical IP addresses. 

*Strategic Context:* Higher education institutions frequently face opportunistic attack campaigns involving web-shell uploads (targeting CMS vulnerabilities like WordPress/Drupal) or credential phishing targeting login interfaces such as [portal.alsalam.ac.uk](https://www.virustotal.com/gui/domain/portal.alsalam.ac.uk). Though no ongoing campaigns match this infrastructure, proactive monitoring of public-facing endpoints remains critical.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations

1. **Subdomain Security Auditing:**  
   Conduct periodic vulnerability scanning across all subdomains—specifically sensitive endpoints like [pay.alsalam.ac.uk](https://www.virustotal.com/gui/domain/pay.alsalam.ac.uk), [portal.alsalam.ac.uk](https://www.virustotal.com/gui/domain/portal.alsalam.ac.uk), and test environments such as [sandbox.alsalam.ac.uk](https://www.virustotal.com/gui/domain/sandbox.alsalam.ac.uk).
2. **Web Application Firewall (WAF) Hardening:**  
   Implement aggressive WAF filtering on CMS endpoints (e.g., test directories like [https://alsalam.ac.uk/akramtest/](https://www.virustotal.com/gui/url/1efe5fbca7775ef2bae52bba52b26c7602a53cceb95818da800fa466cd6aeb69) and unencrypted HTTP endpoints like [http://alsalam.ac.uk/eg.htm](https://www.virustotal.com/gui/url/e1dcf7081932c7fb04db5fb77eb22b43d36d47f76ec57d2d7b94ca3711e4451f)) to prevent unauthenticated file uploads or script executions.
3. **HTTP to HTTPS Enforcement:**  
   Enforce strict HTTP Strict Transport Security (HSTS) across all endpoints, ensuring legacy unencrypted endpoints like [http://alsalam.ac.uk/](https://www.virustotal.com/gui/url/164ed1677d720ca782e2d5fc97e9918bdf1780a6f8a405c0b80648c44e01cb84) redirect automatically to encrypted channels.

### Proactive Threat Hunting YARA Rule

Since no active malicious binary artifacts were identified during this assessment, the following draft YARA rule is provided as a proactive operational control to detect potential PHP web shells or backdoor uploads on academic CMS infrastructure:

```yara
rule Web_Academic_Generic_PHP_Webshell {
    meta:
        description = "Detects generic PHP web shells and remote code execution stubs on web server directories"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
    strings:
        $php_tag = "<?php" ascii
        $s1 = "eval(base64_decode(" ascii wide
        $s2 = "system($_GET[" ascii wide
        $s3 = "passthru($_POST[" ascii wide
        $s4 = "shell_exec($_REQUEST[" ascii wide
        $s5 = "cmd.exe" ascii wide case_insensitive
        $s6 = "/bin/sh" ascii wide
    condition:
        $php_tag at 0 and (2 of ($s1, $s2, $s3, $s4) or ($s5 and $s6))
}
```

### Network Blocklist Candidates

Because the subject domain and historical IPs are currently benign, **blocking these addresses at the perimeter firewall is NOT recommended**, as it would disrupt legitimate academic access. However, these IPs should be retained in Security Information and Event Management (SIEM) telemetry logs for passive auditing:

* **Active IP Binding:**
  * [162.0.235.206](https://www.virustotal.com/gui/ip-address/162.0.235.206) (Resolved 2024-05-31)
* **Historical Infrastructure Resolutions:**
  * [104.248.160.88](https://www.virustotal.com/gui/ip-address/104.248.160.88) (Resolved 2019-10-23)
  * [185.119.173.195](https://www.virustotal.com/gui/ip-address/185.119.173.195) (Resolved 2019-07-31)
  * [85.233.161.130](https://www.virustotal.com/gui/ip-address/85.233.161.130) (Resolved 2018-10-11)
  * [85.233.160.145](https://www.virustotal.com/gui/ip-address/85.233.160.145) (Resolved 2016-07-08)

---

## IV. Key Threats Identified

A granular categorization of identified threats based on payload severity:

### Critical & High Severity Threats
* **None Identified.** No malicious file samples, ransomware payloads, operational exploits, or active C2 communications were detected in association with [alsalam.ac.uk](https://www.virustotal.com/gui/domain/alsalam.ac.uk).

### Medium & Low Severity Risk Vectors
* **Staging/Testing Attack Surface exposure:**  
  The presence of subdomains such as [sandbox.alsalam.ac.uk](https://www.virustotal.com/gui/domain/sandbox.alsalam.ac.uk) and directories like [https://alsalam.ac.uk/akramtest/](https://www.virustotal.com/gui/url/1efe5fbca7775ef2bae52bba52b26c7602a53cceb95818da800fa466cd6aeb69) present a structural attack surface risk. Test environments often lack standard enterprise production security controls and can be targeted for opportunistic footholds.
* **Sensitive Transaction Subdomains:**  
  The subdomains [pay.alsalam.ac.uk](https://www.virustotal.com/gui/domain/pay.alsalam.ac.uk) and [store.alsalam.ac.uk](https://www.virustotal.com/gui/domain/store.alsalam.ac.uk) represent critical asset targets for web skimmers (e.g., Magecart) or credential harvesting attacks.

---

## V. Undetected/Benign Observations

All 15 distinct URLs associated with [alsalam.ac.uk](https://www.virustotal.com/gui/domain/alsalam.ac.uk) evaluated across security vendors returned standard benign verdicts (0 detections across vendor engines).

### Analyzed Associated URLs
The analyzed URLs primarily serve educational content, course management, and administrative pages:
* [https://alsalam.ac.uk/the-muqaddimah-of-ibn-khaldun](https://www.virustotal.com/gui/url/91105b8e1b49b74f5750dfaee2fb022f9e89a7618a3c404e81d96513a41e5855) *(0/92 malicious)*
* [https://alsalam.ac.uk/akramtest/](https://www.virustotal.com/gui/url/1efe5fbca7775ef2bae52bba52b26c7602a53cceb95818da800fa466cd6aeb69) *(0/92 malicious)*
* [https://portal.alsalam.ac.uk/](https://www.virustotal.com/gui/url/06f22afcf8efafa525da096d253a0459c6f73dc9034bd4c7960c4b40edc7221f) *(0/92 malicious)*
* [https://alsalam.ac.uk/death-and-funeral-practices-in-islamic-tradition/](https://www.virustotal.com/gui/url/0553fe43c18d17ed2fcda46a75ad08dd82ec05ce3206faf80d0ec6bc555a5920) *(0/92 malicious)*
* [https://www.alsalam.ac.uk/](https://www.virustotal.com/gui/url/c91138622b81af29f25b298d798d092b53778420486e99960410b7bf17f5a6a1) *(0/94 malicious)*
* [https://alsalam.ac.uk/islamic-heritage-tours/bosnia/confirmation/](https://www.virustotal.com/gui/url/2aca3db205b7169f3fd79e09e29126fb336cc10927d10be7361a87e887e364e0) *(0/94 malicious)*
* [https://alsalam.ac.uk/bukhari/](https://www.virustotal.com/gui/url/31bd7e338dac0ea777227e885d7bbff74a8e1b3a3a7f4359edede116c248586d) *(0/98 malicious)*
* [https://alsalam.ac.uk/admissions/islamic-scholarship-programmes/alimiyyah-programme/](https://www.virustotal.com/gui/url/2cabdbab87857ae66d09ece12bd3ea3cb28a9d95b4f9b31badd3ad265f055fa0) *(0/97 malicious)*
* [https://alsalam.ac.uk/possessed-by-evil-jinn/](https://www.virustotal.com/gui/url/d8e395d615a45acbf21fa2419386e8c6d86c6a40bcf5362c0bb78f28827fb668) *(0/96 malicious)*
* [http://alsalam.ac.uk/](https://www.virustotal.com/gui/url/164ed1677d720ca782e2d5fc97e9918bdf1780a6f8a405c0b80648c44e01cb84) *(0/96 malicious)*
* [http://alsalam.ac.uk/eg.htm](https://www.virustotal.com/gui/url/e1dcf7081932c7fb04db5fb77eb22b43d36d47f76ec57d2d7b94ca3711e4451f) *(0/96 malicious)*
* [https://alsalam.ac.uk/foundation-year-2023/](https://www.virustotal.com/gui/url/f9605013524b252358c3d3316f2dfcc99396971f945f4f6d1e68152038306445) *(0/96 malicious)*
* [https://alsalam.ac.uk/admissions/islamic-scholarship-programmes/foundation-year/](https://www.virustotal.com/gui/url/2b2c53f8e4751c12426968b214952a90b47ee428540ab098d405f1702b552a00) *(0/95 malicious)*
* [https://alsalam.ac.uk/admissions/islamic-scholarship-programmes/quran-study-programme/](https://www.virustotal.com/gui/url/c71381965459d767ac359cb3927a75948ed3c36b92a84dc4d189fcd83e27ca56) *(0/90 malicious)*
* [https://alsalam.ac.uk/what-is-balaghah/](https://www.virustotal.com/gui/url/c39b0246d1cde04be0bc5fa3e36ce8da3a4253c17db96184d1542a05a8694807) *(0/90 malicious)*

### Mapped Subdomain Infrastructure
The subdomains mapped to [alsalam.ac.uk](https://www.virustotal.com/gui/domain/alsalam.ac.uk) illustrate standard organizational web architecture:
* Primary Web Interfaces: [www.alsalam.ac.uk](https://www.virustotal.com/gui/domain/www.alsalam.ac.uk), [alsalam.ac.uk](https://www.virustotal.com/gui/domain/alsalam.ac.uk)
* Portals & Learning Management: [portal.alsalam.ac.uk](https://www.virustotal.com/gui/domain/portal.alsalam.ac.uk), [portal2.alsalam.ac.uk](https://www.virustotal.com/gui/domain/portal2.alsalam.ac.uk), [courses.alsalam.ac.uk](https://www.virustotal.com/gui/domain/courses.alsalam.ac.uk), [ondemand.alsalam.ac.uk](https://www.virustotal.com/gui/domain/ondemand.alsalam.ac.uk), [videos.alsalam.ac.uk](https://www.virustotal.com/gui/domain/videos.alsalam.ac.uk), [research.alsalam.ac.uk](https://www.virustotal.com/gui/domain/research.alsalam.ac.uk)
* E-Commerce & Financial Endpoints: [pay.alsalam.ac.uk](https://www.virustotal.com/gui/domain/pay.alsalam.ac.uk), [store.alsalam.ac.uk](https://www.virustotal.com/gui/domain/store.alsalam.ac.uk)
* Development/Testing Instance: [sandbox.alsalam.ac.uk](https://www.virustotal.com/gui/domain/sandbox.alsalam.ac.uk)

**Conclusion:** The infrastructure appears well-maintained with no indications of compromised host health, active threat actor residency, or suspicious file distributions. Regular defensive auditing and DNS monitoring are recommended to maintain this security posture.

---

## Target (DOMAIN): [alsalam.ac.uk](https://www.virustotal.com/gui/domain/alsalam.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://alsalam.ac.uk/the-muqaddimah-of-ibn-khaldun](https://www.virustotal.com/gui/url/91105b8e1b49b74f5750dfaee2fb022f9e89a7618a3c404e81d96513a41e5855) *(Verdict: 0/92 malicious)*
  - [https://alsalam.ac.uk/akramtest/](https://www.virustotal.com/gui/url/1efe5fbca7775ef2bae52bba52b26c7602a53cceb95818da800fa466cd6aeb69) *(Verdict: 0/92 malicious)*
  - [https://portal.alsalam.ac.uk/](https://www.virustotal.com/gui/url/06f22afcf8efafa525da096d253a0459c6f73dc9034bd4c7960c4b40edc7221f) *(Verdict: 0/92 malicious)*
  - [https://alsalam.ac.uk/death-and-funeral-practices-in-islamic-tradition/](https://www.virustotal.com/gui/url/0553fe43c18d17ed2fcda46a75ad08dd82ec05ce3206faf80d0ec6bc555a5920) *(Verdict: 0/92 malicious)*
  - [https://www.alsalam.ac.uk/](https://www.virustotal.com/gui/url/c91138622b81af29f25b298d798d092b53778420486e99960410b7bf17f5a6a1) *(Verdict: 0/94 malicious)*
  - [https://alsalam.ac.uk/islamic-heritage-tours/bosnia/confirmation/](https://www.virustotal.com/gui/url/2aca3db205b7169f3fd79e09e29126fb336cc10927d10be7361a87e887e364e0) *(Verdict: 0/94 malicious)*
  - [https://alsalam.ac.uk/bukhari/](https://www.virustotal.com/gui/url/31bd7e338dac0ea777227e885d7bbff74a8e1b3a3a7f4359edede116c248586d) *(Verdict: 0/98 malicious)*
  - [https://alsalam.ac.uk/admissions/islamic-scholarship-programmes/alimiyyah-programme/](https://www.virustotal.com/gui/url/2cabdbab87857ae66d09ece12bd3ea3cb28a9d95b4f9b31badd3ad265f055fa0) *(Verdict: 0/97 malicious)*
  - [https://alsalam.ac.uk/possessed-by-evil-jinn/](https://www.virustotal.com/gui/url/d8e395d615a45acbf21fa2419386e8c6d86c6a40bcf5362c0bb78f28827fb668) *(Verdict: 0/96 malicious)*
  - [http://alsalam.ac.uk/](https://www.virustotal.com/gui/url/164ed1677d720ca782e2d5fc97e9918bdf1780a6f8a405c0b80648c44e01cb84) *(Verdict: 0/96 malicious)*
  - [http://alsalam.ac.uk/eg.htm](https://www.virustotal.com/gui/url/e1dcf7081932c7fb04db5fb77eb22b43d36d47f76ec57d2d7b94ca3711e4451f) *(Verdict: 0/96 malicious)*
  - [https://alsalam.ac.uk/foundation-year-2023/](https://www.virustotal.com/gui/url/f9605013524b252358c3d3316f2dfcc99396971f945f4f6d1e68152038306445) *(Verdict: 0/96 malicious)*
  - [https://alsalam.ac.uk/admissions/islamic-scholarship-programmes/foundation-year/](https://www.virustotal.com/gui/url/2b2c53f8e4751c12426968b214952a90b47ee428540ab098d405f1702b552a00) *(Verdict: 0/95 malicious)*
  - [https://alsalam.ac.uk/admissions/islamic-scholarship-programmes/quran-study-programme/](https://www.virustotal.com/gui/url/c71381965459d767ac359cb3927a75948ed3c36b92a84dc4d189fcd83e27ca56) *(Verdict: 0/90 malicious)*
  - [https://alsalam.ac.uk/what-is-balaghah/](https://www.virustotal.com/gui/url/c39b0246d1cde04be0bc5fa3e36ce8da3a4253c17db96184d1542a05a8694807) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [162.0.235.206](https://www.virustotal.com/gui/ip-address/162.0.235.206) *(Date: 2024-05-31)*
  - [104.248.160.88](https://www.virustotal.com/gui/ip-address/104.248.160.88) *(Date: 2019-10-23)*
  - [185.119.173.195](https://www.virustotal.com/gui/ip-address/185.119.173.195) *(Date: 2019-07-31)*
  - [85.233.161.130](https://www.virustotal.com/gui/ip-address/85.233.161.130) *(Date: 2018-10-11)*
  - [85.233.160.145](https://www.virustotal.com/gui/ip-address/85.233.160.145) *(Date: 2016-07-08)*
- **Subdomains**:
  - [pay.alsalam.ac.uk](https://www.virustotal.com/gui/domain/pay.alsalam.ac.uk)
  - [videos.alsalam.ac.uk](https://www.virustotal.com/gui/domain/videos.alsalam.ac.uk)
  - [research.alsalam.ac.uk](https://www.virustotal.com/gui/domain/research.alsalam.ac.uk)
  - [sandbox.alsalam.ac.uk](https://www.virustotal.com/gui/domain/sandbox.alsalam.ac.uk)
  - [alsalam.ac.uk](https://www.virustotal.com/gui/domain/alsalam.ac.uk)
  - [portal2.alsalam.ac.uk](https://www.virustotal.com/gui/domain/portal2.alsalam.ac.uk)
  - [store.alsalam.ac.uk](https://www.virustotal.com/gui/domain/store.alsalam.ac.uk)
  - [portal.alsalam.ac.uk](https://www.virustotal.com/gui/domain/portal.alsalam.ac.uk)
  - [www.alsalam.ac.uk](https://www.virustotal.com/gui/domain/www.alsalam.ac.uk)
  - [ondemand.alsalam.ac.uk](https://www.virustotal.com/gui/domain/ondemand.alsalam.ac.uk)
  - [courses.alsalam.ac.uk](https://www.virustotal.com/gui/domain/courses.alsalam.ac.uk)
---