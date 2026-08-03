# GTI Analysis Report
Generated on: 2026-07-31 13:15:55


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Analysis of UK Academic Domain Infrastructure

**Date of Analysis:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Source Telemetry:** Global Threat Intelligence (GTI) / VirusTotal Aggregated Dataset  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted across twelve primary domain assets registered under the UK higher education domain namespace (`.ac.uk`). The evaluated dataset comprises academic, research, and institutional web infrastructure associated with higher education and business management organizations (including infrastructure related to London Business School).

Across all 12 target domain roots, associated subdomains, and related HTTP/HTTPS URLs, vendor consensus across over 90 security providers is **0% malicious detection rate (0/91 to 0/95 vendor detections)**. Consequently, the overall risk assessment verdict across all target infrastructure is **UNDETECTED / BENIGN**, carrying a overall threat severity rating of **NONE**.

Key findings from the aggregated telemetry include:
1. **Clean Reputation Baseline:** No active domain, subdomain, or referenced URL currently exhibits signs of malicious behavior, malware delivery, active phishing, command-and-control (C2) hosting, or drive-by compromise.
2. **Infrastructure Footprint:** Telemetry reveals operational subdomains supporting essential academic enterprise functions, including web services, remote user portals (`portal.lbs.ac.uk`), interactive learning systems (`interact.lbs.ac.uk`), mail servers (`mail.lbs.ac.uk`), library catalog systems (`webcat.lbs.ac.uk`), and file exchange services (`ftp.lbs.ac.uk`).
3. **Strategic Risk Outlook:** Although the assets are currently benign, public-facing higher education infrastructure remains a high-value target for credential harvesting, spear-phishing campaigns, and unauthorized access to intellectual property. Continuous domain monitoring and proactive defensive posture maintenance are strongly recommended.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based strictly on the aggregated threat intelligence telemetry provided, **no known threat actors** (e.g., APT groups, ransomware affiliates, or cybercrime syndicates) have been observed actively targeting, compromising, or co-opting the evaluated domain infrastructure. 

### Campaign Analysis
There are **no active or historical malicious campaigns** associated with the assessed infrastructure within the analyzed dataset. 

*Strategic Context:* While no campaigns were detected in this dataset, academic domains (`.ac.uk`) are historically targeted by threat actors (such as Cobalt Dickens / Silent Librarian) seeking to steal academic credentials, bypass institutional single sign-on (SSO) gateways, and access research data. Continued vigilance is required to prevent typosquatting, domain spoofing, or unauthorized sub-domain hijacking.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Continuous Domain and Subdomain Monitoring:** Implement automated monitoring for unauthorized DNS modifications, zone additions, or passive DNS anomalies on critical nodes such as [lbs.ac.uk](https://www.virustotal.com/gui/domain/lbs.ac.uk) and its subdomains.
2. **Implement/Enforce E-mail Security Controls:** Ensure rigorous SPF, DKIM, and DMARC (`p=reject`) policies are enforced across email-handling domains like [lbs.ac.uk](https://www.virustotal.com/gui/domain/lbs.ac.uk) (referencing [mail.lbs.ac.uk](https://www.virustotal.com/gui/domain/mail.lbs.ac.uk)) to prevent domain spoofing.
3. **Multi-Factor Authentication (MFA) Enforcement:** Ensure FIDO2/WebAuthn phishing-resistant MFA is strictly required on all user-facing access gateways, specifically [portal.lbs.ac.uk](https://www.virustotal.com/gui/domain/portal.lbs.ac.uk) and [interact.lbs.ac.uk](https://www.virustotal.com/gui/domain/interact.lbs.ac.uk).
4. **Deprecated Protocol Hardening:** Audit public-facing file transfer nodes like [ftp.lbs.ac.uk](https://www.virustotal.com/gui/domain/ftp.lbs.ac.uk) to ensure unencrypted FTP services are disabled in favor of secure alternatives (SFTP/HTTPS with TLS 1.3).

### Draft YARA Rules

Because no malicious files were detected in the dataset, the following proactive threat-hunting YARA rule is drafted to detect credential phishing templates attempting to spoof login interfaces associated with these academic entities.

```yara
rule Academic_Phishing_Page_Detection {
    meta:
        description = "Detects potential credential harvesting HTML pages spoofing UK academic portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
        threat_type = "Phishing / Credential Harvesting"
    strings:
        $s1 = "London Business School" ascii wide nocase
        $s2 = "login" ascii wide nocase
        $s3 = "type=\"password\"" ascii wide nocase
        $s4 = "Sign In" ascii wide nocase
        $p1 = "lbs.ac.uk" ascii wide nocase
        $p2 = "londonbusinessschool.ac.uk" ascii wide nocase
    condition:
        uint16(0) == 0x3C21 or uint16(0) == 0x6874 // "<!" or "ht" (HTML format)
        and ($s1 or $p1 or $p2)
        and $s2
        and $s3
        and $s4
}
```

### Network Blocklist Candidates

* **Malicious IPs:** None identified in current telemetry.
* **Malicious Domains:** None identified in current telemetry. *(All domains evaluated are clean; blocking target domains is NOT recommended as it would interrupt legitimate academic business functions).*

---

## IV. Key Threats Identified

A rigorous analysis of all submitted entities confirms that **no malicious files or infrastructure** were present in the provided dataset.

| Severity Level | Threat Count | Description |
| :--- | :--- | :--- |
| **CRITICAL** | 0 | No critical vulnerabilities or active C2 channels identified. |
| **HIGH** | 0 | No high-severity malicious files or active payloads observed. |
| **MEDIUM** | 0 | No suspicious staging or unauthorized redirects detected. |
| **LOW** | 0 | No minor policy violations or greyware detected. |
| **NONE / BENIGN**| 12 Targets | All evaluated domain assets returned 0 vendor flags. |

---

## V. Undetected/Benign Observations

All 12 primary domains and their associated subdomains/URLs returned clean verdicts (0 positive vendor flags out of 91–95 security engines). Below is an exhaustive structural breakdown of the verified benign infrastructure.

### Detailed Asset Inventory & Status

1. **[edtech.ac.uk](https://www.virustotal.com/gui/domain/edtech.ac.uk)**
   * **Verdict:** UNDETECTED (0/91 vendors)
   * **Severity:** NONE
   * **Context:** Educational Technology domain reserve.

2. **[future-media.ac.uk](https://www.virustotal.com/gui/domain/future-media.ac.uk)**
   * **Verdict:** UNDETECTED (0/91 vendors)
   * **Severity:** NONE
   * **Communicating Infrastructure:** Subdomain [www.future-media.ac.uk](https://www.virustotal.com/gui/domain/www.future-media.ac.uk) (0/91 vendors).

3. **[futuremedia.ac.uk](https://www.virustotal.com/gui/domain/futuremedia.ac.uk)**
   * **Verdict:** UNDETECTED (0/91 vendors)
   * **Severity:** NONE
   * **Communicating Infrastructure:** Subdomain [www.futuremedia.ac.uk](https://www.virustotal.com/gui/domain/www.futuremedia.ac.uk) (0/91 vendors).

4. **[i-lab.ac.uk](https://www.virustotal.com/gui/domain/i-lab.ac.uk)**
   * **Verdict:** UNDETECTED (0/91 vendors)
   * **Severity:** NONE
   * **Communicating Infrastructure:** 
     * Subdomain: [www.i-lab.ac.uk](https://www.virustotal.com/gui/domain/www.i-lab.ac.uk)
     * Contacted URL: [http://www.i-lab.ac.uk/](https://www.virustotal.com/gui/url/8109f54d4d63b846e20002ba000e296ef187a550ad131eb5e67261a510fb1a96) (Verdict: 0/94 malicious)

5. **[iexchange.ac.uk](https://www.virustotal.com/gui/domain/iexchange.ac.uk)**
   * **Verdict:** UNDETECTED (0/91 vendors)
   * **Severity:** NONE
   * **Communicating Infrastructure:** Subdomain [www.iexchange.ac.uk](https://www.virustotal.com/gui/domain/www.iexchange.ac.uk) (0/91 vendors).

6. **[ilab.ac.uk](https://www.virustotal.com/gui/domain/ilab.ac.uk)**
   * **Verdict:** UNDETECTED (0/91 vendors)
   * **Severity:** NONE
   * **Communicating Infrastructure:** Subdomain [www.ilab.ac.uk](https://www.virustotal.com/gui/domain/www.ilab.ac.uk) (0/91 vendors).

7. **[innovation-exchange.ac.uk](https://www.virustotal.com/gui/domain/innovation-exchange.ac.uk)**
   * **Verdict:** UNDETECTED (0/91 vendors)
   * **Severity:** NONE
   * **Communicating Infrastructure:** Subdomain [www.innovation-exchange.ac.uk](https://www.virustotal.com/gui/domain/www.innovation-exchange.ac.uk) (0/91 vendors).

8. **[innovation.ac.uk](https://www.virustotal.com/gui/domain/innovation.ac.uk)**
   * **Verdict:** UNDETECTED (0/91 vendors)
   * **Severity:** NONE
   * **Communicating Infrastructure:** Subdomain [www.innovation.ac.uk](https://www.virustotal.com/gui/domain/www.innovation.ac.uk) (0/91 vendors).

9. **[lbs.ac.uk](https://www.virustotal.com/gui/domain/lbs.ac.uk)**
   * **Verdict:** UNDETECTED (0/91 vendors)
   * **Severity:** NONE
   * **Communicating Infrastructure Subdomains:**
     * [mail.lbs.ac.uk](https://www.virustotal.com/gui/domain/mail.lbs.ac.uk) — Institutional Mail Exchange service node.
     * [ftp.lbs.ac.uk](https://www.virustotal.com/gui/domain/ftp.lbs.ac.uk) — Legacy/Operational file exchange endpoint.
     * [webcat.lbs.ac.uk](https://www.virustotal.com/gui/domain/webcat.lbs.ac.uk) — Web catalog service for institutional library services.
     * [www.lbs.ac.uk](https://www.virustotal.com/gui/domain/www.lbs.ac.uk) — Primary public web server.
     * [interact.lbs.ac.uk](https://www.virustotal.com/gui/domain/interact.lbs.ac.uk) — Academic portal / interactive student learning platform.
     * [portal.lbs.ac.uk](https://www.virustotal.com/gui/domain/portal.lbs.ac.uk) — Enterprise single-sign-on / access gateway.

10. **[londonbusinessschool.ac.uk](https://www.virustotal.com/gui/domain/londonbusinessschool.ac.uk)**
    * **Verdict:** UNDETECTED (0/91 vendors)
    * **Severity:** NONE
    * **Communicating Infrastructure:** Subdomain [www.londonbusinessschool.ac.uk](https://www.virustotal.com/gui/domain/www.londonbusinessschool.ac.uk) (0/91 vendors).

11. **[score.ac.uk](https://www.virustotal.com/gui/domain/score.ac.uk)**
    * **Verdict:** UNDETECTED (0/91 vendors)
    * **Severity:** NONE
    * **Communicating Infrastructure:**
      * Subdomain: [www.score.ac.uk](https://www.virustotal.com/gui/domain/www.score.ac.uk)
      * Associated URL: [http://score.ac.uk/collections.asp](https://www.virustotal.com/gui/url/c9788bcbe91745956e9518188b1a458310ba9c153e62be21570625ea385bf0f9) (Verdict: 0/95 malicious)

12. **[sloan.ac.uk](https://www.virustotal.com/gui/domain/sloan.ac.uk)**
    * **Verdict:** UNDETECTED (0/91 vendors)
    * **Severity:** NONE
    * **Context:** Specialized academic domain registration.

### Summary Assessment
All evaluated hostnames, subdomains, and resource URLs represent normal academic enterprise infrastructure. No security vendor flags, malicious artifacts, or risk indicators were identified across the telemetry dataset.

---

## Target (DOMAIN): [edtech.ac.uk](https://www.virustotal.com/gui/domain/edtech.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [future-media.ac.uk](https://www.virustotal.com/gui/domain/future-media.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.future-media.ac.uk](https://www.virustotal.com/gui/domain/www.future-media.ac.uk)
---
## Target (DOMAIN): [futuremedia.ac.uk](https://www.virustotal.com/gui/domain/futuremedia.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.futuremedia.ac.uk](https://www.virustotal.com/gui/domain/www.futuremedia.ac.uk)
---
## Target (DOMAIN): [i-lab.ac.uk](https://www.virustotal.com/gui/domain/i-lab.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.i-lab.ac.uk/](https://www.virustotal.com/gui/url/8109f54d4d63b846e20002ba000e296ef187a550ad131eb5e67261a510fb1a96) *(Verdict: 0/94 malicious)*
- **Subdomains**:
  - [www.i-lab.ac.uk](https://www.virustotal.com/gui/domain/www.i-lab.ac.uk)
---
## Target (DOMAIN): [iexchange.ac.uk](https://www.virustotal.com/gui/domain/iexchange.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.iexchange.ac.uk](https://www.virustotal.com/gui/domain/www.iexchange.ac.uk)
---
## Target (DOMAIN): [ilab.ac.uk](https://www.virustotal.com/gui/domain/ilab.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.ilab.ac.uk](https://www.virustotal.com/gui/domain/www.ilab.ac.uk)
---
## Target (DOMAIN): [innovation-exchange.ac.uk](https://www.virustotal.com/gui/domain/innovation-exchange.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.innovation-exchange.ac.uk](https://www.virustotal.com/gui/domain/www.innovation-exchange.ac.uk)
---
## Target (DOMAIN): [innovation.ac.uk](https://www.virustotal.com/gui/domain/innovation.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.innovation.ac.uk](https://www.virustotal.com/gui/domain/www.innovation.ac.uk)
---
## Target (DOMAIN): [lbs.ac.uk](https://www.virustotal.com/gui/domain/lbs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [mail.lbs.ac.uk](https://www.virustotal.com/gui/domain/mail.lbs.ac.uk)
  - [ftp.lbs.ac.uk](https://www.virustotal.com/gui/domain/ftp.lbs.ac.uk)
  - [webcat.lbs.ac.uk](https://www.virustotal.com/gui/domain/webcat.lbs.ac.uk)
  - [www.lbs.ac.uk](https://www.virustotal.com/gui/domain/www.lbs.ac.uk)
  - [interact.lbs.ac.uk](https://www.virustotal.com/gui/domain/interact.lbs.ac.uk)
  - [portal.lbs.ac.uk](https://www.virustotal.com/gui/domain/portal.lbs.ac.uk)
---
## Target (DOMAIN): [londonbusinessschool.ac.uk](https://www.virustotal.com/gui/domain/londonbusinessschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.londonbusinessschool.ac.uk](https://www.virustotal.com/gui/domain/www.londonbusinessschool.ac.uk)
---
## Target (DOMAIN): [score.ac.uk](https://www.virustotal.com/gui/domain/score.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://score.ac.uk/collections.asp](https://www.virustotal.com/gui/url/c9788bcbe91745956e9518188b1a458310ba9c153e62be21570625ea385bf0f9) *(Verdict: 0/95 malicious)*
- **Subdomains**:
  - [www.score.ac.uk](https://www.virustotal.com/gui/domain/www.score.ac.uk)
---
## Target (DOMAIN): [sloan.ac.uk](https://www.virustotal.com/gui/domain/sloan.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---