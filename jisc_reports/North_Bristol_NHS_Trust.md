# GTI Analysis Report
Generated on: 2026-07-31 13:24:03


## Executive AI Risk Report (Gemini)
# Cyber Threat Intelligence Executive Risk Report

**Target Domain:** [bui.ac.uk](https://www.virustotal.com/gui/domain/bui.ac.uk)  
**Report Date:** 2026-07-31  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on the domain [bui.ac.uk](https://www.virustotal.com/gui/domain/bui.ac.uk), an educational domain (`.ac.uk`). Based on aggregated telemetry from VirusTotal and Global Threat Intelligence (GTI), the overall risk score for the root domain is currently classified as **UNDETECTED** with **0/91 security vendors** flagging the core domain structure as malicious, resulting in an overall severity rating of **NONE**.

However, deeper forensic analysis of associated network communications and sub-resource paths reveals localized flags:
* Two specific hosted resource paths—[http://bui.ac.uk/Tutorials/adrenals/sld020.htm](https://www.virustotal.com/gui/url/5ab81793efd8b8df0fe19b41731a540e71d4bf31791753b7a9c0d7e612f0981c) and [http://bui.ac.uk/Tutorials/neuropathic.html](https://www.virustotal.com/gui/url/314fe9716b6f815ebbd1f0b7cb599c5499dfe96cdd90701bd23dc534f69abfdc)—were each flagged as **malicious** by 1 security vendor (**1/67**).
* The underlying hosting infrastructure shows extensive historic migration spanning six distinct IP addresses between 2013 and 2020, including [109.74.199.90](https://www.virustotal.com/gui/ip-address/109.74.199.90) and [139.162.227.7](https://www.virustotal.com/gui/ip-address/139.162.227.7).

While the global domain infrastructure appears largely benign, the presence of isolated vendor detections on specific web resources suggests either legacy compromised web pages (e.g., cross-site scripting, rogue redirects, or embedded SEO spam common in higher education web environments) or low-confidence false positives. Immediate verification of these sub-paths and mail infrastructure configuration is recommended to preserve domain health.

---

## II. Threat Actors and Campaigns

### Dataset Analysis
A thorough review of the provided VirusTotal and GTI dataset yielded **no explicit attribution** to named Advanced Persistent Threat (APT) groups, financial cybercrime actors, or structured campaigns. 

### Contextual Threat Assessment
Academic domains (`.ac.uk`, `.edu`) are frequently targeted by opportunistic threat actors for several specific strategic objectives:
1. **Domain Reputation Hijacking / SEO Spam:** Malicious actors leverage high-authority academic domains to host unauthorized content, obfuscated redirects, or phishing portals designed to inherit the trust score of the parent organization.
2. **Legacy Content Exposure:** Older academic subdirectories (such as static HTML slide exports like `Tutorials/adrenals/sld020.htm`) often lack active security management, making them vulnerable to web shell insertion or unauthorized modification.

Although no formal adversary group (e.g., APT28, TA505) is directly linked to [bui.ac.uk](https://www.virustotal.com/gui/domain/bui.ac.uk) within this specific telemetry, the pattern of single-engine URL detections aligns with automated opportunistic exploitation rather than an targeted, state-sponsored intrusion campaign.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Directory Integrity Audit:** Inspect the web server host hosting [bui.ac.uk](https://www.virustotal.com/gui/domain/bui.ac.uk) to locate and analyze the files at paths `/Tutorials/adrenals/sld020.htm` and `/Tutorials/neuropathic.html`. Verify whether unauthorized modifications, malicious JavaScript redirects, or web shells are present.
2. **Mail Infrastructure Securing:** Conduct a security posture review on dedicated email infrastructure subdomains [smtp.bui.ac.uk](https://www.virustotal.com/gui/domain/smtp.bui.ac.uk) and [smtp2.bui.ac.uk](https://www.virustotal.com/gui/domain/smtp2.bui.ac.uk). Ensure standard mail authentication protocols (SPF, DKIM, DMARC) are strictly enforced to prevent email spoofing.
3. **Infrastructure Monitoring:** Monitor network connections to historical IP addresses, particularly those associated with VPS hosting providers (e.g., Linode/Akamai IP [139.162.227.7](https://www.virustotal.com/gui/ip-address/139.162.227.7) and IP [109.74.199.90](https://www.virustotal.com/gui/ip-address/109.74.199.90)).

### YARA Detection Rule
The following YARA rule is designed to inspect web root files for malicious obfuscation patterns, unauthorized scripts, or compromised static content structures matching the impacted tutorial subpaths.

```yara
rule Suspicious_Academic_Web_Artifact {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects obfuscated script injection or suspicious content within targeted academic tutorial paths"
        date = "2026-07-31"
        severity = "Medium"

    strings:
        $path_marker1 = "Tutorials/adrenals/" ascii wide
        $path_marker2 = "Tutorials/neuropathic" ascii wide
        $obf_script1 = "eval(function(p,a,c,k,e,r)" ascii wide
        $obf_script2 = "unescape("%" ascii wide case_insensitive
        $susp_iframe = "<iframe" ascii wide case_insensitive

    condition:
        (any of ($path_marker*)) and (any of ($obf_script*) or $susp_iframe)
}
```

### Network Blocklist Candidates
#### Domains and URLs
* [bui.ac.uk](https://www.virustotal.com/gui/domain/bui.ac.uk) *(Monitor / Internal Audit Target)*
* [www.bui.ac.uk](https://www.virustotal.com/gui/domain/www.bui.ac.uk)
* [smtp.bui.ac.uk](https://www.virustotal.com/gui/domain/smtp.bui.ac.uk)
* [smtp2.bui.ac.uk](https://www.virustotal.com/gui/domain/smtp2.bui.ac.uk)
* [http://bui.ac.uk/Tutorials/adrenals/sld020.htm](https://www.virustotal.com/gui/url/5ab81793efd8b8df0fe19b41731a540e71d4bf31791753b7a9c0d7e612f0981c)
* [http://bui.ac.uk/Tutorials/neuropathic.html](https://www.virustotal.com/gui/url/314fe9716b6f815ebbd1f0b7cb599c5499dfe96cdd90701bd23dc534f69abfdc)

#### IP Address Candidates (Historical Resolutions)
* [109.74.199.90](https://www.virustotal.com/gui/ip-address/109.74.199.90) *(Resolved: 2020-10-17)*
* [139.162.227.7](https://www.virustotal.com/gui/ip-address/139.162.227.7) *(Resolved: 2020-08-29)*
* [109.108.150.123](https://www.virustotal.com/gui/ip-address/109.108.150.123) *(Resolved: 2019-09-30)*
* [159.253.211.183](https://www.virustotal.com/gui/ip-address/159.253.211.183) *(Resolved: 2015-08-01)*
* [176.32.230.9](https://www.virustotal.com/gui/ip-address/176.32.230.9) *(Resolved: 2013-05-26)*
* [217.8.240.61](https://www.virustotal.com/gui/ip-address/217.8.240.61) *(Resolved: 2013-04-01)*

---

## IV. Key Threats Identified

The threats identified are isolated to sub-resource URLs under the main infrastructure domain. No standalone high-severity malicious executables or payloads were directly served directly from the root domain at the time of scan generation.

### Low Severity Threats

#### 1. [http://bui.ac.uk/Tutorials/adrenals/sld020.htm](https://www.virustotal.com/gui/url/5ab81793efd8b8df0fe19b41731a540e71d4bf31791753b7a9c0d7e612f0981c)
* **Detection Ratio:** 1/67 Security Vendors
* **Assessment:** Low Risk / Potential Unwanted Content or Legacy Script Flag
* **Description:** This URL targets a static presentation slide (`sld020.htm`) located within an online medical/biology tutorial directory. Single-vendor detections on HTML pages often stem from legacy JavaScript elements (such as old slide navigation scripts) that resemble generic malicious obfuscation patterns, or embedded third-party external calls that have since expired or turned malicious.

#### 2. [http://bui.ac.uk/Tutorials/neuropathic.html](https://www.virustotal.com/gui/url/314fe9716b6f815ebbd1f0b7cb599c5499dfe96cdd90701bd23dc534f69abfdc)
* **Detection Ratio:** 1/67 Security Vendors
* **Assessment:** Low Risk / Suspicious Web Artifact
* **Description:** Similar to the adrenal tutorial slide, this resource resides within the `/Tutorials/` root subfolder. Detections at this level suggest that this specific branch of the web hierarchy may contain unpatched components or injected code strings triggering vendor heuristics.

---

## V. Undetected/Benign Observations

The vast majority of the infrastructure linked to [bui.ac.uk](https://www.virustotal.com/gui/domain/bui.ac.uk) is categorized as benign and clean by security vendors.

### Core Domain & Web Endpoints
* **Target Domain:** [bui.ac.uk](https://www.virustotal.com/gui/domain/bui.ac.uk) is fully clear (**0/91 security vendors**), confirming that the apex domain itself has not been blacklisted globally or categorized as a command-and-control (C2) node.
* **HTTPS Portal:** [https://bui.ac.uk/](https://www.virustotal.com/gui/url/443ca73be74e29b24ba3bd5d24da097f7d4f83d5de747621014d2cf346ad9308) returned **0/93 vendor detections**, demonstrating that secure web communications directly to the root endpoint remain clean.
* **HTTP Portal:** [http://bui.ac.uk/](https://www.virustotal.com/gui/url/de7010933e9bff63c68e287f579a25beec063dc802947164df32365a9a4e093c) similarly yielded **0/93 vendor flags**.

### Subdomain Infrastructure
The subdomains associated with [bui.ac.uk](https://www.virustotal.com/gui/domain/bui.ac.uk) represent standard organizational web and email functions:
* [www.bui.ac.uk](https://www.virustotal.com/gui/domain/www.bui.ac.uk) - Primary web host.
* [smtp.bui.ac.uk](https://www.virustotal.com/gui/domain/smtp.bui.ac.uk) - Primary Simple Mail Transfer Protocol gateway.
* [smtp2.bui.ac.uk](https://www.virustotal.com/gui/domain/smtp2.bui.ac.uk) - Secondary/backup mail routing node.

### Historic IP Infrastructure Analysis
The domain has transitioned across several hosting environments over time:
* **2020:** Shifted to [109.74.199.90](https://www.virustotal.com/gui/ip-address/109.74.199.90) (October) and [139.162.227.7](https://www.virustotal.com/gui/ip-address/139.162.227.7) (August).
* **2019:** Resolved to [109.108.150.123](https://www.virustotal.com/gui/ip-address/109.108.150.123).
* **2013 – 2015:** Associated with legacy network ranges [159.253.211.183](https://www.virustotal.com/gui/ip-address/159.253.211.183), [176.32.230.9](https://www.virustotal.com/gui/ip-address/176.32.230.9), and [217.8.240.61](https://www.virustotal.com/gui/ip-address/217.8.240.61).

None of these resolution changes display high-frequency fast-flux behavior characteristic of active malware campaign infrastructure. The pattern is consistent with standard organizational hosting migrations over an extended multi-year operational timeframe.

---

## Target (DOMAIN): [bui.ac.uk](https://www.virustotal.com/gui/domain/bui.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://bui.ac.uk/Tutorials/adrenals/sld020.htm](https://www.virustotal.com/gui/url/5ab81793efd8b8df0fe19b41731a540e71d4bf31791753b7a9c0d7e612f0981c) *(Verdict: 1/67 malicious)*
  - [http://bui.ac.uk/Tutorials/neuropathic.html](https://www.virustotal.com/gui/url/314fe9716b6f815ebbd1f0b7cb599c5499dfe96cdd90701bd23dc534f69abfdc) *(Verdict: 1/67 malicious)*
  - [https://bui.ac.uk/](https://www.virustotal.com/gui/url/443ca73be74e29b24ba3bd5d24da097f7d4f83d5de747621014d2cf346ad9308) *(Verdict: 0/93 malicious)*
  - [http://bui.ac.uk/](https://www.virustotal.com/gui/url/de7010933e9bff63c68e287f579a25beec063dc802947164df32365a9a4e093c) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [109.74.199.90](https://www.virustotal.com/gui/ip-address/109.74.199.90) *(Date: 2020-10-17)*
  - [139.162.227.7](https://www.virustotal.com/gui/ip-address/139.162.227.7) *(Date: 2020-08-29)*
  - [109.108.150.123](https://www.virustotal.com/gui/ip-address/109.108.150.123) *(Date: 2019-09-30)*
  - [159.253.211.183](https://www.virustotal.com/gui/ip-address/159.253.211.183) *(Date: 2015-08-01)*
  - [176.32.230.9](https://www.virustotal.com/gui/ip-address/176.32.230.9) *(Date: 2013-05-26)*
  - [217.8.240.61](https://www.virustotal.com/gui/ip-address/217.8.240.61) *(Date: 2013-04-01)*
- **Subdomains**:
  - [bui.ac.uk](https://www.virustotal.com/gui/domain/bui.ac.uk)
  - [smtp.bui.ac.uk](https://www.virustotal.com/gui/domain/smtp.bui.ac.uk)
  - [smtp2.bui.ac.uk](https://www.virustotal.com/gui/domain/smtp2.bui.ac.uk)
  - [www.bui.ac.uk](https://www.virustotal.com/gui/domain/www.bui.ac.uk)
---