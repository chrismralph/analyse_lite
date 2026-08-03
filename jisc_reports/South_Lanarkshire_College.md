# GTI Analysis Report
Generated on: 2026-07-31 13:35:14


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted using global telemetry data from VirusTotal/GTI for two primary academic domain infrastructure assets: [slc.ac.uk](https://www.virustotal.com/gui/domain/slc.ac.uk) and [south-lanarkshire-college.ac.uk](https://www.virustotal.com/gui/domain/south-lanarkshire-college.ac.uk). Both root domains currently hold an assessment verdict of **UNDETECTED** with **0 out of 91 security vendors** flagging them as malicious, resulting in an overall severity rating of **NONE**.

The domain infrastructure represents South Lanarkshire College's online presence, encompassing learning management platforms, administrative portals, payment integrations, and student services. Network resolutions indicate recent primary hosting on Microsoft Azure infrastructure via IP addresses [51.140.210.103](https://www.virustotal.com/gui/ip-address/51.140.210.103) (resolved in June 2025) and [51.140.210.96](https://www.virustotal.com/gui/ip-address/51.140.210.96) (resolved in March 2024), alongside legacy hosting IP addresses including [134.213.157.146](https://www.virustotal.com/gui/ip-address/134.213.157.146) and [37.128.190.74](https://www.virustotal.com/gui/ip-address/37.128.190.74).

While no immediate malicious indicators or malware files were identified across active telemetry, the institution presents an expanded attack surface. Specific subdomains—such as development instances ([moodledev.slc.ac.uk](https://www.virustotal.com/gui/domain/moodledev.slc.ac.uk)), legacy access points ([old-portal.slc.ac.uk](https://www.virustotal.com/gui/domain/old-portal.slc.ac.uk)), print servers ([papercut.slc.ac.uk](https://www.virustotal.com/gui/domain/papercut.slc.ac.uk)), and payment portals ([payments.slc.ac.uk](https://www.virustotal.com/gui/domain/payments.slc.ac.uk))—warrant strict oversight to prevent potential credential harvesting, unpatched vulnerability exploitation, or unauthorized access.

---

## II. Threat Actors and Campaigns

Based strictly on the aggregated telemetry dataset, **no specific Threat Actors or active Threat Campaigns** are currently associated with or actively targeting [slc.ac.uk](https://www.virustotal.com/gui/domain/slc.ac.uk) or [south-lanarkshire-college.ac.uk](https://www.virustotal.com/gui/domain/south-lanarkshire-college.ac.uk).

### Strategic Threat Landscape & Risk Context
Despite the absence of direct malicious attribution in current intelligence feeds:
1. **Higher Education Vulnerability**: Academic institutions are high-value targets for opportunistic threat actors engaging in ransomware deployment, credential harvesting, and student/staff PII exfiltration.
2. **Attack Vectors of Interest**: Subdomains exposing legacy login portals like [https://old-portal.slc.ac.uk/](https://www.virustotal.com/gui/url/ac790c484e4f55888bd7f6c188bac0245e2e7fee3e23131018a6f22aaa6a6408) and mail/cloud authentication services like [office.slc.ac.uk](https://www.virustotal.com/gui/domain/office.slc.ac.uk) are potential focal points for spear-phishing and brute-force campaigns.
3. **Third-Party & Print Management Risks**: Subdomains such as [papercut.slc.ac.uk](https://www.virustotal.com/gui/domain/papercut.slc.ac.uk) rely on software frameworks (e.g., PaperCut) that have historically experienced critical remote code execution (RCE) vulnerabilities exploited by threat actors across the education sector.

---

## III. Actionable Summary

### Prioritized Remediation & Security Controls
1. **Audit and Decommission Legacy Assets**: Audit and deprecate public access to legacy portals such as [old-portal.slc.ac.uk](https://www.virustotal.com/gui/domain/old-portal.slc.ac.uk) and [moodledev.slc.ac.uk](https://www.virustotal.com/gui/domain/moodledev.slc.ac.uk) if they are no longer required for active operations.
2. **Harden External Administrative Endpoints**: Implement Multi-Factor Authentication (MFA) and strict IP whitelisting across administrative and service endpoints including [helpdesk.slc.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.slc.ac.uk), [payments.slc.ac.uk](https://www.virustotal.com/gui/domain/payments.slc.ac.uk), and [office.slc.ac.uk](https://www.virustotal.com/gui/domain/office.slc.ac.uk).
3. **Patch Management**: Verify that print server services hosted under [papercut.slc.ac.uk](https://www.virustotal.com/gui/domain/papercut.slc.ac.uk) and core LMS services under [https://moodle.slc.ac.uk/](https://www.virustotal.com/gui/url/ceafc25e25f0cb81f1e86fd2c02a322ff5521c146c26cc8f1589b3d632311df8) are updated to the latest secure software builds.

### Proactive YARA Rules
As no malicious binaries were present in the target telemetry, the following proactive hunting rules are provided to detect potential phishing pages or webshell insertions mimicking institutional assets:

```yara
rule Hunt_Academic_Phishing_LandingPage {
    meta:
        description = "Proactively detects spoofed phishing pages targeting South Lanarkshire College login portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $org_name = "South Lanarkshire College" ascii wide nocase
        $domain_ref = "slc.ac.uk" ascii wide nocase
        $form_pass = "type=\"password\"" ascii wide nocase
        $form_user = "type=\"text\"" ascii wide nocase
        $login_kw = "login" ascii wide nocase
    condition:
        all of ($org_name, $domain_ref) and ($form_pass or $form_user) and $login_kw
}
```

```yara
rule Hunt_Suspicious_Webshell_Academic_Keywords {
    meta:
        description = "Detects web shell upload indicators containing institutional portal context"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $php_tag = "<?php" ascii
        $cmd_exec = "passthru(" ascii
        $shell_exec = "shell_exec(" ascii
        $system_exec = "system(" ascii
        $context = "slc.ac.uk" ascii wide nocase
    condition:
        $php_tag and 1 of ($cmd_exec, $shell_exec, $system_exec) and $context
}
```

### Network Monitoring Candidates
While all associated infrastructure is currently classified as clean/undetected, SOC teams should maintain audit logging for traffic associated with the following IP addresses and root domains:

*   **Primary Active IP Addresses**:
    *   [51.140.210.103](https://www.virustotal.com/gui/ip-address/51.140.210.103)
    *   [51.140.210.96](https://www.virustotal.com/gui/ip-address/51.140.210.96)
*   **Historical Infrastructure IPs**:
    *   [134.213.157.146](https://www.virustotal.com/gui/ip-address/134.213.157.146)
    *   [37.128.190.74](https://www.virustotal.com/gui/ip-address/37.128.190.74)
*   **Monitored Core Domains**:
    *   [slc.ac.uk](https://www.virustotal.com/gui/domain/slc.ac.uk)
    *   [south-lanarkshire-college.ac.uk](https://www.virustotal.com/gui/domain/south-lanarkshire-college.ac.uk)

---

## IV. Key Threats Identified

A granular assessment of the provided data reveals **zero malicious payload files, trojans, or compromised binaries**. The threats identified are limited to structural exposure risks evaluated by severity:

| Severity Level | Threat / Asset Category | Description & Analysis |
| :--- | :--- | :--- |
| **CRITICAL** | None Identified | No malicious hashes or active infections detected in dataset. |
| **HIGH** | None Identified | No C2 infrastructure or malicious URLs detected in dataset. |
| **MEDIUM** | Exposure Risk: Legacy Portals | [old-portal.slc.ac.uk](https://www.virustotal.com/gui/domain/old-portal.slc.ac.uk) and corresponding URL [https://old-portal.slc.ac.uk/](https://www.virustotal.com/gui/url/ac790c484e4f55888bd7f6c188bac0245e2e7fee3e23131018a6f22aaa6a6408) represent potential attack paths if running unmaintained framework versions. |
| **MEDIUM** | Exposure Risk: Development Systems | [moodledev.slc.ac.uk](https://www.virustotal.com/gui/domain/moodledev.slc.ac.uk) represents non-production environments that may lack full production security controls. |
| **LOW** | Enterprise & Service Endpoints | Active exposure of service endpoints such as [papercut.slc.ac.uk](https://www.virustotal.com/gui/domain/papercut.slc.ac.uk), [payments.slc.ac.uk](https://www.virustotal.com/gui/domain/payments.slc.ac.uk), [imap.slc.ac.uk](https://www.virustotal.com/gui/domain/imap.slc.ac.uk), and [helpdesk.slc.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.slc.ac.uk). |

---

## V. Undetected/Benign Observations

All observed domains, URLs, and IP addresses in the dataset returned clean scores across vendor security engines. Below is an analytical review of these undetected assets:

### 1. Target Root Domains
*   [slc.ac.uk](https://www.virustotal.com/gui/domain/slc.ac.uk): Clean verdict (0/91 vendors). Serves as the main institutional domain.
*   [south-lanarkshire-college.ac.uk](https://www.virustotal.com/gui/domain/south-lanarkshire-college.ac.uk): Clean verdict (0/91 vendors). Alternative/full-name root domain mapping.

### 2. Contacted / Associated URLs
All evaluated web links show standard benign scores across all vendors:
*   [https://www.slc.ac.uk/](https://www.virustotal.com/gui/url/7d3fe9f4557268b128bfca2040106e88c9bce92c290d2d49b8ef75ff3a28e7f4) *(0/95 vendors)* - Primary HTTPS Web Portal.
*   [http://www.slc.ac.uk/](https://www.virustotal.com/gui/url/3b03da3ade0780026d111ec629f5ccfcd556a9656743d5b06fe87ac0de2bb161) *(0/94 vendors)* - HTTP Portal.
*   [http://slc.ac.uk/](https://www.virustotal.com/gui/url/4dde1478264d9168476de9cee82eac40c38b87fc732b1005fe0d9b9265e0952b) *(0/96 vendors)* - Naked Domain HTTP Endpoint.
*   [https://homepage.slc.ac.uk/](https://www.virustotal.com/gui/url/fceb4e0ec1038c90680aa27b7c25f9609c6ddd10e182256aa10629c768ada67c) *(0/97 vendors)* - Institutional Homepage Host.
*   [https://moodle.slc.ac.uk/](https://www.virustotal.com/gui/url/ceafc25e25f0cb81f1e86fd2c02a322ff5521c146c26cc8f1589b3d632311df8) *(0/98 vendors)* - Production Moodle LMS Endpoint.
*   [https://app.slc.ac.uk/](https://www.virustotal.com/gui/url/62c7b1ca75e511a0f5098422a8e6f31cde8b6e5c9a3538e5fcce8ce01ebf0da9) *(0/97 vendors)* - Web Application Host.
*   [https://old-portal.slc.ac.uk/](https://www.virustotal.com/gui/url/ac790c484e4f55888bd7f6c188bac0245e2e7fee3e23131018a6f22aaa6a6408) *(0/94 vendors)* - Legacy Web Portal Host.
*   [https://south-lanarkshire-college.ac.uk/](https://www.virustotal.com/gui/url/e9cefdbd2cfdf038bd11bba0730601f80a817ba6006e8cc96d7fb97d19314df8) *(0/92 vendors)* - Secondary Institutional HTTPS Portal.
*   [http://south-lanarkshire-college.ac.uk/](https://www.virustotal.com/gui/url/e2879a6559eed7007e1db7de1177c959843b3dd247a19120a686a17eb4bf1608) *(0/92 vendors)* - Secondary Institutional HTTP Endpoint.

### 3. Enumerated Subdomains
The subdomains reflect standard educational operational functions:
*   **LMS & Academics**: [moodledev.slc.ac.uk](https://www.virustotal.com/gui/domain/moodledev.slc.ac.uk), [course-app.slc.ac.uk](https://www.virustotal.com/gui/domain/course-app.slc.ac.uk), [attendance-app.slc.ac.uk](https://www.virustotal.com/gui/domain/attendance-app.slc.ac.uk).
*   **Administration & Identity**: [enterpriseenrollment.slc.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.slc.ac.uk), [office.slc.ac.uk](https://www.virustotal.com/gui/domain/office.slc.ac.uk), [helpdesk.slc.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.slc.ac.uk), [services.slc.ac.uk](https://www.virustotal.com/gui/domain/services.slc.ac.uk).
*   **Infrastructure & Operations**: [papercut.slc.ac.uk](https://www.virustotal.com/gui/domain/papercut.slc.ac.uk), [payments.slc.ac.uk](https://www.virustotal.com/gui/domain/payments.slc.ac.uk), [imap.slc.ac.uk](https://www.virustotal.com/gui/domain/imap.slc.ac.uk), [cloud.slc.ac.uk](https://www.virustotal.com/gui/domain/cloud.slc.ac.uk), [slcshare.slc.ac.uk](https://www.virustotal.com/gui/domain/slcshare.slc.ac.uk), [app.slc.ac.uk](https://www.virustotal.com/gui/domain/app.slc.ac.uk), [mobile.slc.ac.uk](https://www.virustotal.com/gui/domain/mobile.slc.ac.uk), [old-portal.slc.ac.uk](https://www.virustotal.com/gui/domain/old-portal.slc.ac.uk), [www.south-lanarkshire-college.ac.uk](https://www.virustotal.com/gui/domain/www.south-lanarkshire-college.ac.uk), [south-lanarkshire-college.ac.uk](https://www.virustotal.com/gui/domain/south-lanarkshire-college.ac.uk).

### 4. IP Address Resolution Telemetry
*   [51.140.210.103](https://www.virustotal.com/gui/ip-address/51.140.210.103): Active resolution for [slc.ac.uk](https://www.virustotal.com/gui/domain/slc.ac.uk) (Recorded 2025-06-05).
*   [51.140.210.96](https://www.virustotal.com/gui/ip-address/51.140.210.96): Active resolution shared by [slc.ac.uk](https://www.virustotal.com/gui/domain/slc.ac.uk) (2024-03-05) and [south-lanarkshire-college.ac.uk](https://www.virustotal.com/gui/domain/south-lanarkshire-college.ac.uk) (2023-09-12).
*   [134.213.157.146](https://www.virustotal.com/gui/ip-address/134.213.157.146): Historical host resolution (Recorded 2018-12-09 / 2018-12-27).
*   [37.128.190.74](https://www.virustotal.com/gui/ip-address/37.128.190.74): Historical host resolution (Recorded 2015-02-15).

---

## Target (DOMAIN): [slc.ac.uk](https://www.virustotal.com/gui/domain/slc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.slc.ac.uk/](https://www.virustotal.com/gui/url/7d3fe9f4557268b128bfca2040106e88c9bce92c290d2d49b8ef75ff3a28e7f4) *(Verdict: 0/95 malicious)*
  - [http://www.slc.ac.uk/](https://www.virustotal.com/gui/url/3b03da3ade0780026d111ec629f5ccfcd556a9656743d5b06fe87ac0de2bb161) *(Verdict: 0/94 malicious)*
  - [https://old-portal.slc.ac.uk/](https://www.virustotal.com/gui/url/ac790c484e4f55888bd7f6c188bac0245e2e7fee3e23131018a6f22aaa6a6408) *(Verdict: 0/94 malicious)*
  - [https://moodle.slc.ac.uk/](https://www.virustotal.com/gui/url/ceafc25e25f0cb81f1e86fd2c02a322ff5521c146c26cc8f1589b3d632311df8) *(Verdict: 0/98 malicious)*
  - [https://app.slc.ac.uk/](https://www.virustotal.com/gui/url/62c7b1ca75e511a0f5098422a8e6f31cde8b6e5c9a3538e5fcce8ce01ebf0da9) *(Verdict: 0/97 malicious)*
  - [https://homepage.slc.ac.uk/](https://www.virustotal.com/gui/url/fceb4e0ec1038c90680aa27b7c25f9609c6ddd10e182256aa10629c768ada67c) *(Verdict: 0/97 malicious)*
  - [http://slc.ac.uk/](https://www.virustotal.com/gui/url/4dde1478264d9168476de9cee82eac40c38b87fc732b1005fe0d9b9265e0952b) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [51.140.210.103](https://www.virustotal.com/gui/ip-address/51.140.210.103) *(Date: 2025-06-05)*
  - [51.140.210.96](https://www.virustotal.com/gui/ip-address/51.140.210.96) *(Date: 2024-03-05)*
  - [134.213.157.146](https://www.virustotal.com/gui/ip-address/134.213.157.146) *(Date: 2018-12-09)*
  - [37.128.190.74](https://www.virustotal.com/gui/ip-address/37.128.190.74) *(Date: 2015-02-15)*
- **Subdomains**:
  - [papercut.slc.ac.uk](https://www.virustotal.com/gui/domain/papercut.slc.ac.uk)
  - [old-portal.slc.ac.uk](https://www.virustotal.com/gui/domain/old-portal.slc.ac.uk)
  - [attendance-app.slc.ac.uk](https://www.virustotal.com/gui/domain/attendance-app.slc.ac.uk)
  - [payments.slc.ac.uk](https://www.virustotal.com/gui/domain/payments.slc.ac.uk)
  - [app.slc.ac.uk](https://www.virustotal.com/gui/domain/app.slc.ac.uk)
  - [helpdesk.slc.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.slc.ac.uk)
  - [slcshare.slc.ac.uk](https://www.virustotal.com/gui/domain/slcshare.slc.ac.uk)
  - [moodledev.slc.ac.uk](https://www.virustotal.com/gui/domain/moodledev.slc.ac.uk)
  - [course-app.slc.ac.uk](https://www.virustotal.com/gui/domain/course-app.slc.ac.uk)
  - [mobile.slc.ac.uk](https://www.virustotal.com/gui/domain/mobile.slc.ac.uk)
  - [enterpriseenrollment.slc.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.slc.ac.uk)
  - [services.slc.ac.uk](https://www.virustotal.com/gui/domain/services.slc.ac.uk)
  - [imap.slc.ac.uk](https://www.virustotal.com/gui/domain/imap.slc.ac.uk)
  - [office.slc.ac.uk](https://www.virustotal.com/gui/domain/office.slc.ac.uk)
  - [cloud.slc.ac.uk](https://www.virustotal.com/gui/domain/cloud.slc.ac.uk)
---
## Target (DOMAIN): [south-lanarkshire-college.ac.uk](https://www.virustotal.com/gui/domain/south-lanarkshire-college.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://south-lanarkshire-college.ac.uk/](https://www.virustotal.com/gui/url/e9cefdbd2cfdf038bd11bba0730601f80a817ba6006e8cc96d7fb97d19314df8) *(Verdict: 0/92 malicious)*
  - [http://south-lanarkshire-college.ac.uk/](https://www.virustotal.com/gui/url/e2879a6559eed7007e1db7de1177c959843b3dd247a19120a686a17eb4bf1608) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [51.140.210.96](https://www.virustotal.com/gui/ip-address/51.140.210.96) *(Date: 2023-09-12)*
  - [134.213.157.146](https://www.virustotal.com/gui/ip-address/134.213.157.146) *(Date: 2018-12-27)*
- **Subdomains**:
  - [south-lanarkshire-college.ac.uk](https://www.virustotal.com/gui/domain/south-lanarkshire-college.ac.uk)
  - [www.south-lanarkshire-college.ac.uk](https://www.virustotal.com/gui/domain/www.south-lanarkshire-college.ac.uk)
---