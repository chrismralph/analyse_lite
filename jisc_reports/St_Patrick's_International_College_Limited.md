# GTI Analysis Report
Generated on: 2026-07-31 13:36:41


## Executive AI Risk Report (Gemini)
# Executive Threat Intelligence Risk Report

**Target Domain:** [st-patricks.ac.uk](https://www.virustotal.com/gui/domain/st-patricks.ac.uk)  
**Report Date:** July 31, 2026  
**Assessment Verdict:** UNDETECTED (0/91 Security Vendor Detections)  
**Overall Threat Severity:** NONE / INFORMATIONAL  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on the academic domain [st-patricks.ac.uk](https://www.virustotal.com/gui/domain/st-patricks.ac.uk). Based on aggregated telemetry from VirusTotal and Global Threat Intelligence (GTI), the target domain maintains an untainted reputation with **0 out of 91 security vendors** flagging it as malicious or suspicious.

Key findings from the structural and behavioral evaluation include:
* **Infrastructure Host**: The primary domain and its HTTP/HTTPS endpoints leverage Amazon Web Services (AWS) CloudFront Content Delivery Network (CDN) infrastructure, indicated by historical and current IP resolutions across Amazon IP ranges.
* **Associated Endpoints**: Analyzed URLs including [https://www.st-patricks.ac.uk/](https://www.virustotal.com/gui/url/2120620422fd8e1bd74982bdd628620c2fbe732e6f15936d8bbea72243040279), [http://st-patricks.ac.uk/](https://www.virustotal.com/gui/url/46febf2a519a656a89917f9f224bcb039a473d7083bf1965649e3103114167bb), and [https://st-patricks.ac.uk/](https://www.virustotal.com/gui/url/fedb143b9f3016db2efd2d2d3951518bbdfbd81024af8ba1f54d766f46eb3b1d) have zero detection hits across all security vendors (0/90 and 0/95 vendor consensus).
* **Attack Surface Overview**: Ten subdomains were identified, spanning critical operational capabilities such as authentication portals ([mypage.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/mypage.st-patricks.ac.uk)), communication systems ([mail.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/mail.st-patricks.ac.uk), [meet.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/meet.st-patricks.ac.uk), [lyncdiscover.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.st-patricks.ac.uk)), file transfer protocols ([ftp.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/ftp.st-patricks.ac.uk)), and specialized web applications.

At this time, there is no evidence of domain compromise, hosting of malicious payloads, or active abuse by external threat actors.

---

## II. Threat Actors and Campaigns

Deep forensic analysis of the telemetry data for [st-patricks.ac.uk](https://www.virustotal.com/gui/domain/st-patricks.ac.uk) yielded **no observable attribution to known Threat Actors or organized Advanced Persistent Threat (APT) Groups**.

Furthermore, no active cyber espionage, phishing campaigns, or malware distribution efforts are linked to this infrastructure. The domain's resolution patterns display normal CDN behaviors typical of educational institutions utilizing AWS cloud hosting. Continuous monitoring is recommended to ensure legacy protocols (e.g., FTP, Skype/Lync endpoints) do not become target vectors for opportunistic actors.

---

## III. Actionable Summary

### Recommended Remediation & Security Controls
1. **Maintain Continuous DNS and Subdomain Governance**: Audit inactive or legacy subdomains such as [lyncdiscover.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.st-patricks.ac.uk) and [ftp.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/ftp.st-patricks.ac.uk) to prevent subdomain hijacking (CNAME dangling risks).
2. **Implement Strict Authentication for Perimeter Portals**: Ensure web endpoints like [mypage.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/mypage.st-patricks.ac.uk) and [mail.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/mail.st-patricks.ac.uk) are protected with multi-factor authentication (MFA) and conditional access controls.
3. **HTTP Encrypted Transport Enforcement**: Ensure legacy HTTP requests to [http://st-patricks.ac.uk/](https://www.virustotal.com/gui/url/46febf2a519a656a89917f9f224bcb039a473d7083bf1965649e3103114167bb) immediately redirect to HTTPS via strict HSTS policies.

### Draft Detection Rules (YARA)
Because no malicious payloads were identified within the target dataset, the following proactive YARA hunting rule is designed to detect prospective brand impersonation or phishing artifacts referencing the institutional domain within enterprise file monitoring pipelines.

```yara
rule Hunt_StPatricks_Domain_Impersonation {
    meta:
        description = "Detects files containing references to st-patricks.ac.uk infrastructure for brand monitoring and phishing kit detection"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        target_domain = "st-patricks.ac.uk"

    strings:
        $domain_exact = "st-patricks.ac.uk" ascii wide nocase
        $url_https = "https://st-patricks.ac.uk" ascii wide nocase
        $sub_mail = "mail.st-patricks.ac.uk" ascii wide nocase
        $sub_mypage = "mypage.st-patricks.ac.uk" ascii wide nocase

    condition:
        any of ($domain_exact, $url_https, $sub_mail, $sub_mypage)
}
```

### Network Blocklist Candidates
* **Malicious Blocklist Additions**: **0 Candidates.** No malicious IP addresses or C2 endpoints were identified. Blocking legitimate hosting infrastructure (AWS CloudFront IPs) would disrupt legitimate access to the institution's services.
* **Monitoring List (Legitimate Cloud Infrastructure)**:
  * [18.155.1.123](https://www.virustotal.com/gui/ip-address/18.155.1.123)
  * [13.226.209.10](https://www.virustotal.com/gui/ip-address/13.226.209.10)
  * [13.226.209.126](https://www.virustotal.com/gui/ip-address/13.226.209.126)
  * [13.226.209.51](https://www.virustotal.com/gui/ip-address/13.226.209.51)
  * [13.226.209.91](https://www.virustotal.com/gui/ip-address/13.226.209.91)

---

## IV. Key Threats Identified

The telemetry analysis is structured across severity tiers to evaluate potential operational risk:

### 🔴 Critical Severity Threats
* **None Identified**: Zero malicious files, ransomware vectors, or remote code execution vulnerabilities were found associated with [st-patricks.ac.uk](https://www.virustotal.com/gui/domain/st-patricks.ac.uk).

### 🟠 High Severity Threats
* **None Identified**: No hosting of active malware payloads, C2 callbacks, or exploitation attempts recorded.

### 🟡 Medium Severity Threats
* **None Identified**: No elevated phishing or credential harvesting activities natively identified in this dataset.

### 🔵 Low / Informational Vulnerability Surface Analysis
While no malicious threats exist, the public availability of key subdomains presents an extended external attack surface that warrants defensive hygiene:

1. **Legacy Administrative & Service Endpoints**:
   * **FTP Service**: [ftp.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/ftp.st-patricks.ac.uk) exposed to public DNS queries. Plaintext FTP implementation poses credential exposure risks if unencrypted.
   * **Legacy VoIP / Collaboration**: [lyncdiscover.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.st-patricks.ac.uk) and [meet.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/meet.st-patricks.ac.uk) represent legacy Microsoft Lync/Skype for Business endpoints.
2. **User & Identity Portals**:
   * **Authentication Interfaces**: [mypage.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/mypage.st-patricks.ac.uk) and [mail.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/mail.st-patricks.ac.uk) act as high-value targets for external brute-force or password-spraying attacks.

---

## V. Undetected/Benign Observations

All observed domains, URLs, and infrastructure resolutions are verified as benign and operational.

### Analyzed Associated Web Resources
All monitored URLs returned clean verdicts across vendor scanning suites:
* [https://www.st-patricks.ac.uk/](https://www.virustotal.com/gui/url/2120620422fd8e1bd74982bdd628620c2fbe732e6f15936d8bbea72243040279) (0/95 security vendors flagged)
* [http://st-patricks.ac.uk/](https://www.virustotal.com/gui/url/46febf2a519a656a89917f9f224bcb039a473d7083bf1965649e3103114167bb) (0/90 security vendors flagged)
* [https://st-patricks.ac.uk/](https://www.virustotal.com/gui/url/fedb143b9f3016db2efd2d2d3951518bbdfbd81024af8ba1f54d766f46eb3b1d) (0/90 security vendors flagged)

### Infrastructure Resolutions (AWS CloudFront IPs)
Historical resolution records indicate standard AWS distribution IP transitions for content hosting:
* **June 2026**: [18.155.1.123](https://www.virustotal.com/gui/ip-address/18.155.1.123)
* **May 2026 Cluster**: [13.226.209.10](https://www.virustotal.com/gui/ip-address/13.226.209.10), [13.226.209.126](https://www.virustotal.com/gui/ip-address/13.226.209.126), [13.226.209.51](https://www.virustotal.com/gui/ip-address/13.226.209.51), [13.226.209.91](https://www.virustotal.com/gui/ip-address/13.226.209.91)
* **February 2026 Cluster**: [18.160.249.3](https://www.virustotal.com/gui/ip-address/18.160.249.3), [18.160.249.35](https://www.virustotal.com/gui/ip-address/18.160.249.35), [18.160.249.115](https://www.virustotal.com/gui/ip-address/18.160.249.115), [18.160.249.12](https://www.virustotal.com/gui/ip-address/18.160.249.12)
* **August 2024 Historical**: [18.238.176.119](https://www.virustotal.com/gui/ip-address/18.238.176.119), [18.238.176.45](https://www.virustotal.com/gui/ip-address/18.238.176.45), [18.238.176.122](https://www.virustotal.com/gui/ip-address/18.238.176.122), [18.238.176.28](https://www.virustotal.com/gui/ip-address/18.238.176.28)
* **January 2023 Historical**: [13.249.85.119](https://www.virustotal.com/gui/ip-address/13.249.85.119), [13.249.85.56](https://www.virustotal.com/gui/ip-address/13.249.85.56)

### Discovered Subdomain Infrastructure
The following subdomains are associated with [st-patricks.ac.uk](https://www.virustotal.com/gui/domain/st-patricks.ac.uk):
* Main Web: [www.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/www.st-patricks.ac.uk)
* User & Portal Services: [mypage.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/mypage.st-patricks.ac.uk), [housing.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/housing.st-patricks.ac.uk), [loyalty.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/loyalty.st-patricks.ac.uk)
* Landing Pages & Unified Platforms: [lp.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/lp.st-patricks.ac.uk), [ulp.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/ulp.st-patricks.ac.uk)
* Mail & Collaboration: [mail.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/mail.st-patricks.ac.uk), [meet.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/meet.st-patricks.ac.uk), [lyncdiscover.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.st-patricks.ac.uk)
* Legacy File Transfer: [ftp.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/ftp.st-patricks.ac.uk)

**Conclusion:** The domain ecosystem around [st-patricks.ac.uk](https://www.virustotal.com/gui/domain/st-patricks.ac.uk) is benign, fully operational, and currently poses zero high-level threat indicators to enterprise environments. Standard Attack Surface Management practices remain the sole operational requirement.

---

## Target (DOMAIN): [st-patricks.ac.uk](https://www.virustotal.com/gui/domain/st-patricks.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.st-patricks.ac.uk/](https://www.virustotal.com/gui/url/2120620422fd8e1bd74982bdd628620c2fbe732e6f15936d8bbea72243040279) *(Verdict: 0/95 malicious)*
  - [http://st-patricks.ac.uk/](https://www.virustotal.com/gui/url/46febf2a519a656a89917f9f224bcb039a473d7083bf1965649e3103114167bb) *(Verdict: 0/90 malicious)*
  - [https://st-patricks.ac.uk/](https://www.virustotal.com/gui/url/fedb143b9f3016db2efd2d2d3951518bbdfbd81024af8ba1f54d766f46eb3b1d) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [18.155.1.123](https://www.virustotal.com/gui/ip-address/18.155.1.123) *(Date: 2026-06-12)*
  - [13.226.209.10](https://www.virustotal.com/gui/ip-address/13.226.209.10) *(Date: 2026-05-16)*
  - [13.226.209.126](https://www.virustotal.com/gui/ip-address/13.226.209.126) *(Date: 2026-05-16)*
  - [13.226.209.51](https://www.virustotal.com/gui/ip-address/13.226.209.51) *(Date: 2026-05-16)*
  - [13.226.209.91](https://www.virustotal.com/gui/ip-address/13.226.209.91) *(Date: 2026-05-16)*
  - [18.160.249.3](https://www.virustotal.com/gui/ip-address/18.160.249.3) *(Date: 2026-02-15)*
  - [18.160.249.35](https://www.virustotal.com/gui/ip-address/18.160.249.35) *(Date: 2026-02-15)*
  - [18.160.249.115](https://www.virustotal.com/gui/ip-address/18.160.249.115) *(Date: 2026-02-15)*
  - [18.160.249.12](https://www.virustotal.com/gui/ip-address/18.160.249.12) *(Date: 2026-02-15)*
  - [18.238.176.119](https://www.virustotal.com/gui/ip-address/18.238.176.119) *(Date: 2024-08-19)*
  - [18.238.176.45](https://www.virustotal.com/gui/ip-address/18.238.176.45) *(Date: 2024-08-19)*
  - [18.238.176.122](https://www.virustotal.com/gui/ip-address/18.238.176.122) *(Date: 2024-08-19)*
  - [18.238.176.28](https://www.virustotal.com/gui/ip-address/18.238.176.28) *(Date: 2024-08-19)*
  - [13.249.85.119](https://www.virustotal.com/gui/ip-address/13.249.85.119) *(Date: 2023-01-15)*
  - [13.249.85.56](https://www.virustotal.com/gui/ip-address/13.249.85.56) *(Date: 2023-01-15)*
- **Subdomains**:
  - [housing.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/housing.st-patricks.ac.uk)
  - [mail.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/mail.st-patricks.ac.uk)
  - [ftp.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/ftp.st-patricks.ac.uk)
  - [loyalty.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/loyalty.st-patricks.ac.uk)
  - [lp.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/lp.st-patricks.ac.uk)
  - [lyncdiscover.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.st-patricks.ac.uk)
  - [mypage.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/mypage.st-patricks.ac.uk)
  - [ulp.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/ulp.st-patricks.ac.uk)
  - [meet.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/meet.st-patricks.ac.uk)
  - [www.st-patricks.ac.uk](https://www.virustotal.com/gui/domain/www.st-patricks.ac.uk)
---