# GTI Analysis Report
Generated on: 2026-07-31 12:46:28


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

This report delivers a comprehensive threat intelligence evaluation based on Google Threat Intelligence (GTI) / VirusTotal telemetry for the domain **[aricd.ac.uk](https://www.virustotal.com/gui/domain/aricd.ac.uk)** (Association for Research in Infant and Child Development). 

As of the analysis timestamp (2026-07-31), the target domain **[aricd.ac.uk](https://www.virustotal.com/gui/domain/aricd.ac.uk)** exhibits an overall verdict of **0/91 security vendor detections**, yielding an assessment verdict of **UNDETECTED** and a severity score of **NONE**. Analysis of associated network infrastructure indicates stable operational hosting, resolving most recently to IP address **[35.214.63.201](https://www.virustotal.com/gui/ip-address/35.214.63.201)** (Google Cloud Platform, Europe) as of May 2026, with an older historical resolution pointing to **[84.18.203.62](https://www.virustotal.com/gui/ip-address/84.18.203.62)** (December 2019).

All evaluated endpoints, HTTP/HTTPS web endpoints, and subdomains maintain clean reputations across public security vendors. While no active malicious indicators or ongoing campaigns are linked to this domain, academic subdomains such as email portals (**[webmail.aricd.ac.uk](https://www.virustotal.com/gui/domain/webmail.aricd.ac.uk)**, **[mail.aricd.ac.uk](https://www.virustotal.com/gui/domain/mail.aricd.ac.uk)**) and learning management systems (**[elearning.aricd.ac.uk](https://www.virustotal.com/gui/domain/elearning.aricd.ac.uk)**, **[freelearning.aricd.ac.uk](https://www.virustotal.com/gui/domain/freelearning.aricd.ac.uk)**) represent traditional high-value targets for credential harvesting and phishing attacks. Routine defensive hygiene and continuous monitoring remain recommended.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on current threat intelligence telemetry, **no threat actors** are explicitly associated with **[aricd.ac.uk](https://www.virustotal.com/gui/domain/aricd.ac.uk)** or its infrastructure (**[35.214.63.201](https://www.virustotal.com/gui/ip-address/35.214.63.201)**, **[84.18.203.62](https://www.virustotal.com/gui/ip-address/84.18.203.62)**).

### Campaign Analysis
There are **no active or historical cyber campaigns** identified in the provided GTI repository leveraging this domain or its subdomains.

*Contextual Threat Assessment*: Although no APT groups or cybercrime threat actors are currently tied to this domain, academic `.ac.uk` domains are frequently targeted by threat actors specializing in credential phishing (e.g., threat groups targeting higher education and research sectors). Infrastructure components such as **[cpcalendars.aricd.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.aricd.ac.uk)** and **[webdisk.aricd.ac.uk](https://www.virustotal.com/gui/domain/webdisk.aricd.ac.uk)** indicate cPanel hosting services, which are occasionally targeted via automated brute-force or vulnerability exploitation campaigns when left unpatched.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Infrastructure Monitoring**: Establish continuous passive DNS and TLS certificate monitoring for **[aricd.ac.uk](https://www.virustotal.com/gui/domain/aricd.ac.uk)** and its subdomains to detect typosquatting or sub-domain takeover attempts.
2. **Access Control & Authentication Security**: Enforce Multi-Factor Authentication (MFA) across public-facing services, specifically targeting authentication portals hosted at **[webmail.aricd.ac.uk](https://www.virustotal.com/gui/domain/webmail.aricd.ac.uk)**, **[mail.aricd.ac.uk](https://www.virustotal.com/gui/domain/mail.aricd.ac.uk)**, and **[elearning.aricd.ac.uk](https://www.virustotal.com/gui/domain/elearning.aricd.ac.uk)**.
3. **Email Security Posture**: Validate and strictly enforce SPF, DKIM, and DMARC policies (`p=reject`) for **[aricd.ac.uk](https://www.virustotal.com/gui/domain/aricd.ac.uk)** to prevent domain spoofing.
4. **Endpoint & Web Shell Proactive Hunting**: Deploy file integrity monitoring (FIM) on web servers hosting cPanel services (**[webdisk.aricd.ac.uk](https://www.virustotal.com/gui/domain/webdisk.aricd.ac.uk)**) to catch unauthorized PHP scripts or web shell deployments.

### Proactive Detection Rules (YARA Syntax)

To mitigate risks associated with potential web shell deployments or credential harvesting scripts on educational portals, the following proactive YARA rule is provided:

```yara
rule Hunt_Academic_Credential_Phish_Or_Webshell {
    meta:
        description = "Proactive rule to detect unauthorized credential harvesting forms or common webshell artifacts on educational portals"
        author = "Threat Intelligence Team"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $p1 = "cPanel" ascii nocase
        $p2 = "webmail" ascii nocase
        $p3 = "login_post" ascii nocase
        $f1 = "<input type=\"password\"" ascii nocase
        $f2 = "action=\"http" ascii nocase
        $w1 = "eval(base64_decode(" ascii
        $w2 = "system($_GET[" ascii
    condition:
        uint16(0) == 0x3C3F or uint32(0) == 0x61706143 or (
            (all of ($p*) and any of ($f*)) or any of ($w*)
        )
}
```

### Network Blocklist Candidates
*Note: Current telemetry lists 0 malicious IPs/domains. The following assets are categorized as monitored candidates rather than malicious blocklist entries.*

* **Active Resolved IP (Monitor)**:
  * **[35.214.63.201](https://www.virustotal.com/gui/ip-address/35.214.63.201)**
* **Historical Resolved IP (Informational)**:
  * **[84.18.203.62](https://www.virustotal.com/gui/ip-address/84.18.203.62)**
* **Domains to Monitor for Unauthorized Changes**:
  * **[aricd.ac.uk](https://www.virustotal.com/gui/domain/aricd.ac.uk)**
  * **[www.aricd.ac.uk](https://www.virustotal.com/gui/domain/www.aricd.ac.uk)**

---

## IV. Key Threats Identified

### Critical / High / Medium Severity Threats
* **None Detected**: No malicious payloads, malicious file hashes, command-and-control (C2) servers, or high-severity vulnerabilities were identified in the GTI analysis of **[aricd.ac.uk](https://www.virustotal.com/gui/domain/aricd.ac.uk)**.

### Informational / Low Severity Exposure Risks
* **Exposed Administrative Subdomains**:
  * **[cpcalendars.aricd.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.aricd.ac.uk)**
  * **[webdisk.aricd.ac.uk](https://www.virustotal.com/gui/domain/webdisk.aricd.ac.uk)**
  
  *Risk Analysis*: These subdomains reveal the usage of cPanel web hosting infrastructure. Public exposure of cPanel administrative interfaces increases the attack surface for automated password-spraying and known cPanel vulnerability exploits.

---

## V. Undetected / Benign Observations

All infrastructure components evaluated in this dataset were classified as **UNDETECTED** / **BENIGN** by security vendors. Below is the detailed breakdown of these assets and their functional roles:

### Core Domain and Web URLs
* **[aricd.ac.uk](https://www.virustotal.com/gui/domain/aricd.ac.uk)**
  * *Verdict*: 0/91 Malicious (Undetected). Primary domain for the organization.
* **[http://www.aricd.ac.uk/](https://www.virustotal.com/gui/url/58cb8744dc26caa1c0b445048f164259e0ea3293204431dbb53c700370c643e0)**
  * *Verdict*: 0/92 Malicious. HTTP entry point for primary web application.
* **[https://www.aricd.ac.uk/](https://www.virustotal.com/gui/url/281bb8b2ab02a72877f9f6046d7ea527163a36898202a1059fe89d2eed5580d0)**
  * *Verdict*: 0/97 Malicious. Secure HTTPS portal for the main website.
* **[http://aricd.ac.uk/](https://www.virustotal.com/gui/url/72a3f8b7c3fa80bdb10643c9aaca0b12f91ad909aafe7956e0d415265eb15544)**
  * *Verdict*: 0/71 Malicious. Standard HTTP domain redirect endpoint.

### Resolving IP Infrastructure
* **[35.214.63.201](https://www.virustotal.com/gui/ip-address/35.214.63.201)**
  * *Resolution Date*: 2026-05-29. Google Cloud Platform hosted IP representing current operational server infrastructure.
* **[84.18.203.62](https://www.virustotal.com/gui/ip-address/84.18.203.62)**
  * *Resolution Date*: 2019-12-01. Legacy hosting IP address.

### Observed Subdomains
* **[www.aricd.ac.uk](https://www.virustotal.com/gui/domain/www.aricd.ac.uk)**: Main web endpoint.
* **[mail.aricd.ac.uk](https://www.virustotal.com/gui/domain/mail.aricd.ac.uk)**: Standard mail server interface (MX host).
* **[webmail.aricd.ac.uk](https://www.virustotal.com/gui/domain/webmail.aricd.ac.uk)**: User-facing webmail client portal.
* **[elearning.aricd.ac.uk](https://www.virustotal.com/gui/domain/elearning.aricd.ac.uk)**: Educational learning management system (LMS).
* **[freelearning.aricd.ac.uk](https://www.virustotal.com/gui/domain/freelearning.aricd.ac.uk)**: Open/free educational course platform.
* **[cpcalendars.aricd.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.aricd.ac.uk)**: cPanel calendar service integration.
* **[webdisk.aricd.ac.uk](https://www.virustotal.com/gui/domain/webdisk.aricd.ac.uk)**: cPanel WebDisk storage utility interface.

### Conclusion
The current security state of **[aricd.ac.uk](https://www.virustotal.com/gui/domain/aricd.ac.uk)** is **Clean**. Continuous threat surveillance and standard patch management are advised to preserve this security baseline.

---

## Target (DOMAIN): [aricd.ac.uk](https://www.virustotal.com/gui/domain/aricd.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.aricd.ac.uk/](https://www.virustotal.com/gui/url/58cb8744dc26caa1c0b445048f164259e0ea3293204431dbb53c700370c643e0) *(Verdict: 0/92 malicious)*
  - [https://www.aricd.ac.uk/](https://www.virustotal.com/gui/url/281bb8b2ab02a72877f9f6046d7ea527163a36898202a1059fe89d2eed5580d0) *(Verdict: 0/97 malicious)*
  - [http://aricd.ac.uk/](https://www.virustotal.com/gui/url/72a3f8b7c3fa80bdb10643c9aaca0b12f91ad909aafe7956e0d415265eb15544) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.63.201](https://www.virustotal.com/gui/ip-address/35.214.63.201) *(Date: 2026-05-29)*
  - [84.18.203.62](https://www.virustotal.com/gui/ip-address/84.18.203.62) *(Date: 2019-12-01)*
- **Subdomains**:
  - [webdisk.aricd.ac.uk](https://www.virustotal.com/gui/domain/webdisk.aricd.ac.uk)
  - [cpcalendars.aricd.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.aricd.ac.uk)
  - [mail.aricd.ac.uk](https://www.virustotal.com/gui/domain/mail.aricd.ac.uk)
  - [webmail.aricd.ac.uk](https://www.virustotal.com/gui/domain/webmail.aricd.ac.uk)
  - [www.aricd.ac.uk](https://www.virustotal.com/gui/domain/www.aricd.ac.uk)
  - [elearning.aricd.ac.uk](https://www.virustotal.com/gui/domain/elearning.aricd.ac.uk)
  - [freelearning.aricd.ac.uk](https://www.virustotal.com/gui/domain/freelearning.aricd.ac.uk)
---