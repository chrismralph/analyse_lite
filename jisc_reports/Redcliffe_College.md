# GTI Analysis Report
Generated on: 2026-07-31 13:29:07


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Analysis of `redcliffe.ac.uk`

**Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Target Assessed:** Domain [redcliffe.ac.uk](https://www.virustotal.com/gui/domain/redcliffe.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on the higher education domain [redcliffe.ac.uk](https://www.virustotal.com/gui/domain/redcliffe.ac.uk). Intelligence compiled from global threat feeds and VirusTotal/GTI indicates an overall verdict of **UNDETECTED** with a **0/91 security vendor threat rating** and a threat severity classification of **NONE**. 

Key findings from the analysis reveal:
* **Clean Security Posture:** Neither the root domain [redcliffe.ac.uk](https://www.virustotal.com/gui/domain/redcliffe.ac.uk) nor its observed communication endpoints, such as [https://emj.redcliffe.ac.uk/](https://www.virustotal.com/gui/url/fe246f27061aeb046da7ef620e7a1f27ef8002b72c09f1ba7f209d4ff07ad78f) (0/97) and [http://redcliffe.ac.uk/](https://www.virustotal.com/gui/url/f0fad5244c74302b6a9a80fee7e45535e37ff94d093656b5df9f9a9b1affc518) (0/71), show active signs of malicious hosting, malware distribution, or command-and-control (C2) activity.
* **Infrastructure History:** The domain resolves to modern UK-centric network infrastructure, most recently observed on IP [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) (October 2024), transitioning from historical hostings such as [51.89.237.161](https://www.virustotal.com/gui/ip-address/51.89.237.161) (November 2021), [51.254.86.193](https://www.virustotal.com/gui/ip-address/51.254.86.193) (August 2019), and [79.174.170.34](https://www.virustotal.com/gui/ip-address/79.174.170.34) (May 2016).
* **Attack Surface Overview:** A total of 15 subdomains were cataloged, representing web mail, learning management systems (LMS), enrollment portals, and development/staging environments typical of an educational institution.

While no active malicious activity is associated with the domain, academic domains remain frequent targets for credential harvesting, phishing campaigns, and subdomain hijacking.

---

## II. Threat Actors and Campaigns

Based on the dataset provided, **no explicit Threat Actors or active cyber espionage/cybercrime Campaigns** are currently linked to [redcliffe.ac.uk](https://www.virustotal.com/gui/domain/redcliffe.ac.uk).

### Exposure & Attack Surface Risks
Although no threat actor attribution exists, institutional infrastructure containing public-facing administrative endpoints presents strategic value to threat actors:
1. **Phishing & Credential Harvesting:** Subdomains like [webmail.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/webmail.redcliffe.ac.uk), [mail.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/mail.redcliffe.ac.uk), and [enterpriseenrollment.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.redcliffe.ac.uk) represent high-value targets for threat actors seeking academic credentials (e.g., for accessing research database repositories or utilizing institutional email for secondary phishing attacks).
2. **Subdomain Hijacking / Staging Environments:** Exposed staging environments such as [staging.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/staging.redcliffe.ac.uk) often lack full production security controls, posing risk if CNAME records or DNS configurations are left unmaintained.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Subdomain Audit & Hardening:** Audit DNS entries for non-production domains like [staging.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/staging.redcliffe.ac.uk) to prevent dangling DNS entries and subdomain takeover vulnerability.
2. **Email Security Alignment:** Implement stringent SPF, DKIM, and DMARC (`p=reject`) policies across all mail infrastructure, specifically covering [smtp.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/smtp.redcliffe.ac.uk), [mail.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/mail.redcliffe.ac.uk), and [mailserver.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/mailserver.redcliffe.ac.uk).
3. **Authentication Hardening:** Mandate Multi-Factor Authentication (MFA) across all remote access and web portals, particularly [webmail.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/webmail.redcliffe.ac.uk), [online.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/online.redcliffe.ac.uk), and [learn.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/learn.redcliffe.ac.uk).

### Draft YARA Detection Rules
The following YARA rule is drafted for enterprise email gateways and endpoint monitoring to detect suspicious references to critical subdomains or spoofing attempts targeting this academic infrastructure:

```yara
rule Suspicious_Academic_Domain_Reference {
    meta:
        description = "Detects references to redcliffe.ac.uk key endpoints in suspicious emails or payloads"
        author = "Threat Intelligence Team"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $dom_root = "redcliffe.ac.uk" ascii wide nocase
        $sub_webmail = "webmail.redcliffe.ac.uk" ascii wide nocase
        $sub_enroll = "enterpriseenrollment.redcliffe.ac.uk" ascii wide nocase
        $sub_staging = "staging.redcliffe.ac.uk" ascii wide nocase
    condition:
        any of them
}
```

### Network Monitoring & Blocklist Candidates
*Note: The following IPs represent historical and current DNS resolutions for the target domain. They are clean benign nodes at this time; however, SOC teams should log and monitor connections involving these IPs for anomalous behavior.*

* **IP Resolutions to Monitor:**
  * [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) *(Active since 2024-10-23)*
  * [51.89.237.161](https://www.virustotal.com/gui/ip-address/51.89.237.161) *(Historical: 2021-11-25)*
  * [51.254.86.193](https://www.virustotal.com/gui/ip-address/51.254.86.193) *(Historical: 2019-08-22)*
  * [79.174.170.34](https://www.virustotal.com/gui/ip-address/79.174.170.34) *(Historical: 2016-05-17)*

---

## IV. Key Threats Identified

No malicious files, payloads, or binary execution chains were identified within the target dataset. 

| Categorization | Malicious File Hash | Severity | Threat Description |
| :--- | :--- | :--- | :--- |
| **Critical** | None | N/A | No critical threats observed. |
| **High** | None | N/A | No high-severity threats observed. |
| **Medium** | None | N/A | No medium-severity threats observed. |
| **Low / Info** | None | N/A | All observed elements are currently benign/undetected. |

---

## V. Undetected/Benign Observations

All observed domains, URLs, and underlying hosting infrastructure analyzed in this report were marked as benign/undetected by standard threat intelligence engine collections.

### 1. Root & Communication URLs
* **[redcliffe.ac.uk](https://www.virustotal.com/gui/domain/redcliffe.ac.uk)**: The main target domain evaluated. Verdict is clean (0/91 vendors).
* **[https://emj.redcliffe.ac.uk/](https://www.virustotal.com/gui/url/fe246f27061aeb046da7ef620e7a1f27ef8002b72c09f1ba7f209d4ff07ad78f)**: Evaluated standard URL endpoint returning a 0/97 vendor malicious rating.
* **[http://redcliffe.ac.uk/](https://www.virustotal.com/gui/url/f0fad5244c74302b6a9a80fee7e45535e37ff94d093656b5df9f9a9b1affc518)**: Evaluated standard HTTP domain root returning a 0/71 vendor malicious rating.

### 2. Historical IP Infrastructure
The domain's resolution mapping exhibits standard hosting lifecycle migration patterns:
* **[88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9)**: Active primary IP address mapping observed on October 23, 2024.
* **[51.89.237.161](https://www.virustotal.com/gui/ip-address/51.89.237.161)**: Historical host resolution from November 25, 2021.
* **[51.254.86.193](https://www.virustotal.com/gui/ip-address/51.254.86.193)**: Historical host resolution from August 22, 2019.
* **[79.174.170.34](https://www.virustotal.com/gui/ip-address/79.174.170.34)**: Historical host resolution from May 17, 2016.

### 3. Enumerated Subdomains
The following 15 subdomains represent benign functional resources belonging to the institution:
* **Web & Academic Services:** [www.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/www.redcliffe.ac.uk), [library.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/library.redcliffe.ac.uk), [podcast.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/podcast.redcliffe.ac.uk)
* **Learning & Online Portals:** [learn.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/learn.redcliffe.ac.uk), [online.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/online.redcliffe.ac.uk), [keeplearning.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/keeplearning.redcliffe.ac.uk), [bibleandmission.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/bibleandmission.redcliffe.ac.uk), [europeanmission.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/europeanmission.redcliffe.ac.uk)
* **Enterprise & Authentication Services:** [webmail.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/webmail.redcliffe.ac.uk), [enterpriseenrollment.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.redcliffe.ac.uk), [sip.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/sip.redcliffe.ac.uk)
* **Mail Infrastructure:** [mail.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/mail.redcliffe.ac.uk), [smtp.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/smtp.redcliffe.ac.uk), [mailserver.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/mailserver.redcliffe.ac.uk)
* **Development:** [staging.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/staging.redcliffe.ac.uk)

---

## Target (DOMAIN): [redcliffe.ac.uk](https://www.virustotal.com/gui/domain/redcliffe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://emj.redcliffe.ac.uk/](https://www.virustotal.com/gui/url/fe246f27061aeb046da7ef620e7a1f27ef8002b72c09f1ba7f209d4ff07ad78f) *(Verdict: 0/97 malicious)*
  - [http://redcliffe.ac.uk/](https://www.virustotal.com/gui/url/f0fad5244c74302b6a9a80fee7e45535e37ff94d093656b5df9f9a9b1affc518) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) *(Date: 2024-10-23)*
  - [51.89.237.161](https://www.virustotal.com/gui/ip-address/51.89.237.161) *(Date: 2021-11-25)*
  - [51.254.86.193](https://www.virustotal.com/gui/ip-address/51.254.86.193) *(Date: 2019-08-22)*
  - [79.174.170.34](https://www.virustotal.com/gui/ip-address/79.174.170.34) *(Date: 2016-05-17)*
- **Subdomains**:
  - [webmail.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/webmail.redcliffe.ac.uk)
  - [sip.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/sip.redcliffe.ac.uk)
  - [smtp.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/smtp.redcliffe.ac.uk)
  - [enterpriseenrollment.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.redcliffe.ac.uk)
  - [staging.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/staging.redcliffe.ac.uk)
  - [mail.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/mail.redcliffe.ac.uk)
  - [library.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/library.redcliffe.ac.uk)
  - [bibleandmission.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/bibleandmission.redcliffe.ac.uk)
  - [keeplearning.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/keeplearning.redcliffe.ac.uk)
  - [mailserver.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/mailserver.redcliffe.ac.uk)
  - [online.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/online.redcliffe.ac.uk)
  - [www.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/www.redcliffe.ac.uk)
  - [learn.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/learn.redcliffe.ac.uk)
  - [podcast.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/podcast.redcliffe.ac.uk)
  - [europeanmission.redcliffe.ac.uk](https://www.virustotal.com/gui/domain/europeanmission.redcliffe.ac.uk)
---