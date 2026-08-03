# GTI Analysis Report
Generated on: 2026-07-31 12:57:08


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of target domain

**Date of Analysis:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Target Assessed:** [caepr.ac.uk](https://www.virustotal.com/gui/domain/caepr.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [caepr.ac.uk](https://www.virustotal.com/gui/domain/caepr.ac.uk), an academic organizational domain affiliated with UK research infrastructure. Current multi-engine telemetry across 91 threat detection engines yields a overall verdict of **UNDETECTED / BENIGN** with a threat severity rating of **NONE**. 

A review of associated web endpoints—including [https://caepr.ac.uk/policy/](https://www.virustotal.com/gui/url/e0b0a0df8bd6ba7a040f5ff2636be4784070862bb012e48ab68944251a80f483) and [http://caepr.ac.uk/](https://www.virustotal.com/gui/url/483ff97d41c1fcccacf4204cd3de5285d2071348bddb029bcc31dca54a42be73)—reveals no current hosting of malicious payloads, drive-by downloads, or phishing activity (0/96 and 0/93 vendor detections respectively). 

However, external passive DNS and subdomain enumeration highlights a standard academic infrastructure footprint, including dedicated subdomains for email and file transfer services ([webmail.caepr.ac.uk](https://www.virustotal.com/gui/domain/webmail.caepr.ac.uk), [mailserver.caepr.ac.uk](https://www.virustotal.com/gui/domain/mailserver.caepr.ac.uk), and [ftp.caepr.ac.uk](https://www.virustotal.com/gui/domain/ftp.caepr.ac.uk)). While no active compromise is detected, exposure of legacy protocol services (FTP) and webmail portals represents a potential external attack surface that requires continuous monitoring and strict security controls.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
No direct attribution to specific Advanced Persistent Threat (APT) groups or cybercrime threat actors was identified within the current telemetry dataset for [caepr.ac.uk](https://www.virustotal.com/gui/domain/caepr.ac.uk).

### Threat Context & Historical Threat Vectors
While no active campaigns are observed:
* **Academic & Research Sector Targeting:** Threat actors historically targeting academic `.ac.uk` infrastructure typically focus on credential harvesting (e.g., via spear-phishing pointing to fake login portals impersonating services like [webmail.caepr.ac.uk](https://www.virustotal.com/gui/domain/webmail.caepr.ac.uk)) and intellectual property theft.
* **Infrastructure Shifts:** Historical IP resolutions indicate shifts between hosting providers, including resolutions to [194.110.243.196](https://www.virustotal.com/gui/ip-address/194.110.243.196) (January 2021) and [88.208.252.226](https://www.virustotal.com/gui/ip-address/88.208.252.226) (August 2019). Discontinued IP addresses can occasionally be reallocated to untrusted third parties, creating sub-domain takeover risks if legacy DNS CNAME/A records are not properly maintained.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Enforce Multi-Factor Authentication (MFA):** Mandate phishing-resistant MFA across all authentication portals associated with [webmail.caepr.ac.uk](https://www.virustotal.com/gui/domain/webmail.caepr.ac.uk) and [mailserver.caepr.ac.uk](https://www.virustotal.com/gui/domain/mailserver.caepr.ac.uk).
2. **Secure Legacy Protocols:** Evaluate the necessity of public exposure for [ftp.caepr.ac.uk](https://www.virustotal.com/gui/domain/ftp.caepr.ac.uk). Enforce SFTP/FTPS or restrict access behind an enterprise VPN/Zero Trust Network Access (ZTNA) solution.
3. **DNS and Record Cleanup:** Audit historical IP bindings ([194.110.243.196](https://www.virustotal.com/gui/ip-address/194.110.243.196) and [88.208.252.226](https://www.virustotal.com/gui/ip-address/88.208.252.226)) to verify that dangling DNS records do not exist.
4. **Email Security Posture:** Verify implementation of strict SPF, DKIM, and DMARC policies (`p=reject`) on [caepr.ac.uk](https://www.virustotal.com/gui/domain/caepr.ac.uk) to prevent domain spoofing.

### Proactive YARA Detection Rule
To safeguard against localized credential phishing pages or rogue web shells attempting to spoof organizational infrastructure, deploy the following proactive detection rule:

```yara
rule Suspicious_Academic_Phishing_Or_Webshell {
    meta:
        description = "Detects potential credential phishing pages or web shells targeting caepr.ac.uk subdomains"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Threat Intelligence Assessment"

    strings:
        $domain = "caepr.ac.uk" ascii wide nocase
        $sub1 = "webmail.caepr.ac.uk" ascii wide nocase
        $sub2 = "mailserver.caepr.ac.uk" ascii wide nocase
        
        $login_field1 = "type=\"password\"" ascii wide nocase
        $login_field2 = "name=\"passwd\"" ascii wide nocase
        $login_field3 = "name=\"user\"" ascii wide nocase
        
        $suspicious_post = "method=\"POST\"" ascii wide nocase

    condition:
        uint16(0) == 0x213C or uint16(0) == 0x3C21 or uint16(0) == 0x3C3F // HTML/PHP file headers
        and filesize < 250KB
        and ($domain or $sub1 or $sub2)
        and $suspicious_post
        and 2 of ($login_field*)
}
```

### Network Monitoring & Blocklist Indicators
The following indicators are derived from the domain analysis. While currently assessed as benign/non-malicious, they should be cataloged in SIEM/DNS logs for context and anomalous connection tracking:

* **Monitored Domains:**
  * [caepr.ac.uk](https://www.virustotal.com/gui/domain/caepr.ac.uk)
  * [www.caepr.ac.uk](https://www.virustotal.com/gui/domain/www.caepr.ac.uk)
  * [webmail.caepr.ac.uk](https://www.virustotal.com/gui/domain/webmail.caepr.ac.uk)
  * [mailserver.caepr.ac.uk](https://www.virustotal.com/gui/domain/mailserver.caepr.ac.uk)
  * [ftp.caepr.ac.uk](https://www.virustotal.com/gui/domain/ftp.caepr.ac.uk)
* **Historical IP Addresses (Retrospective Threat Hunting):**
  * [194.110.243.196](https://www.virustotal.com/gui/ip-address/194.110.243.196) (Associated: 2021-01-28)
  * [88.208.252.226](https://www.virustotal.com/gui/ip-address/88.208.252.226) (Associated: 2019-08-25)

---

## IV. Key Threats Identified

### Malicious Files Analysis
* **Critical Severity:** None identified.
* **High Severity:** None identified.
* **Medium Severity:** None identified.

### Attack Surface Exposure Analysis (Low / Informational Risk)

| Indicator / Exposure | Service Type | Threat Vector / Risk Assessment |
| :--- | :--- | :--- |
| [webmail.caepr.ac.uk](https://www.virustotal.com/gui/domain/webmail.caepr.ac.uk) | Webmail Interface | Target for credential harvesting and password spraying attacks against staff/students. |
| [ftp.caepr.ac.uk](https://www.virustotal.com/gui/domain/ftp.caepr.ac.uk) | File Transfer | Cleartext credential exposure (if non-TLS FTP) or unauthorized file staging/data exfiltration target. |
| [mailserver.caepr.ac.uk](https://www.virustotal.com/gui/domain/mailserver.caepr.ac.uk) | Mail Transfer Agent | Risk of relay abuse or targeting via direct SMTP exploitation if unpatched. |

---

## V. Undetected/Benign Observations

All telemetry evaluations for the primary domain and associated resources returned zero vendor flags across global security providers:

1. **Main Domain Analysis:**
   * [caepr.ac.uk](https://www.virustotal.com/gui/domain/caepr.ac.uk) evaluated with **0/91 security vendors** marking it malicious. The domain maintains a clean reputation score across major threat feeds.

2. **Web Content & Communication Endpoints:**
   * [https://caepr.ac.uk/policy/](https://www.virustotal.com/gui/url/e0b0a0df8bd6ba7a040f5ff2636be4784070862bb012e48ab68944251a80f483) evaluated at **0/96 malicious detections**.
   * [http://caepr.ac.uk/](https://www.virustotal.com/gui/url/483ff97d41c1fcccacf4204cd3de5285d2071348bddb029bcc31dca54a42be73) evaluated at **0/93 malicious detections**.
   * Both URLs display expected benign behavior without malicious redirections, unauthorized script execution, or hosting of unwanted content.

3. **Infrastructure Resolutions:**
   * Resolution records confirm historical stability without evidence of fast-flux DNS activity or dynamic domain generation algorithms (DGA). The IP nodes [194.110.243.196](https://www.virustotal.com/gui/ip-address/194.110.243.196) and [88.208.252.226](https://www.virustotal.com/gui/ip-address/88.208.252.226) reflect standard hosting ISP infrastructure and do not correlate with active command-and-control (C2) servers.

---

## Target (DOMAIN): [caepr.ac.uk](https://www.virustotal.com/gui/domain/caepr.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://caepr.ac.uk/policy/](https://www.virustotal.com/gui/url/e0b0a0df8bd6ba7a040f5ff2636be4784070862bb012e48ab68944251a80f483) *(Verdict: 0/96 malicious)*
  - [http://caepr.ac.uk/](https://www.virustotal.com/gui/url/483ff97d41c1fcccacf4204cd3de5285d2071348bddb029bcc31dca54a42be73) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [194.110.243.196](https://www.virustotal.com/gui/ip-address/194.110.243.196) *(Date: 2021-01-28)*
  - [88.208.252.226](https://www.virustotal.com/gui/ip-address/88.208.252.226) *(Date: 2019-08-25)*
- **Subdomains**:
  - [webmail.caepr.ac.uk](https://www.virustotal.com/gui/domain/webmail.caepr.ac.uk)
  - [mailserver.caepr.ac.uk](https://www.virustotal.com/gui/domain/mailserver.caepr.ac.uk)
  - [ftp.caepr.ac.uk](https://www.virustotal.com/gui/domain/ftp.caepr.ac.uk)
  - [www.caepr.ac.uk](https://www.virustotal.com/gui/domain/www.caepr.ac.uk)
---