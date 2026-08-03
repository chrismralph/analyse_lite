# GTI Analysis Report
Generated on: 2026-07-31 13:34:38


## Executive AI Risk Report (Gemini)
# EXECUTIVE RISK REPORT: UK ACADEMIC LIBRARY INFRASTRUCTURE ASSESSMENT

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive Cyber Threat Intelligence (CTI) assessment based on aggregated intelligence data evaluated on **July 31, 2026**. The assessment focused on four primary domain targets associated with the UK higher education and academic library sectors:

1. [academiclibrariesnorth.ac.uk](https://www.virustotal.com/gui/domain/academiclibrariesnorth.ac.uk)
2. [nationalacademiclibraries.ac.uk](https://www.virustotal.com/gui/domain/nationalacademiclibraries.ac.uk)
3. [nationalandacademiclibraries.ac.uk](https://www.virustotal.com/gui/domain/nationalandacademiclibraries.ac.uk)
4. [sconul.ac.uk](https://www.virustotal.com/gui/domain/sconul.ac.uk)

### Key Findings & Threat Trends
* **Threat Level Assessment**: **LOW / NONE**. Across all four target domains, **0 out of 91 security vendors** flagged any malicious indicator. All target domains currently carry an operational verdict of **UNDETECTED**.
* **Malicious File & Payload Telemetry**: No malicious payloads, weaponized files, or active command-and-control (C2) servers were identified in connection with these domains.
* **Infrastructure Overlap**: Historical DNS resolutions reveal shared web hosting infrastructure among academic organizations. For example, [5.79.6.244](https://www.virustotal.com/gui/ip-address/5.79.6.244) historically hosted both [academiclibrariesnorth.ac.uk](https://www.virustotal.com/gui/domain/academiclibrariesnorth.ac.uk) and [sconul.ac.uk](https://www.virustotal.com/gui/domain/sconul.ac.uk). Similarly, [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) served as a shared endpoint for [nationalacademiclibraries.ac.uk](https://www.virustotal.com/gui/domain/nationalacademiclibraries.ac.uk) and [nationalandacademiclibraries.ac.uk](https://www.virustotal.com/gui/domain/nationalandacademiclibraries.ac.uk).
* **Strategic Risk Exposure**: While current telemetry indicates benign state, academic portals and subdomains (such as remote email and administrative access points like `webmail.sconul.ac.uk` or `remote.sconul.ac.uk`) represent high-value targets for future credential harvesting, spear-phishing, and watering-hole operations.

---

## II. Threat Actors and Campaigns

### Deep Analysis of Threat Actors and Campaigns
Based on current threat intelligence telemetry provided by VirusTotal and Google Threat Intelligence (GTI):

* **Identified Threat Actors**: **None**. No threat actors (e.g., APT groups or cybercrime syndicates) were explicitly mapped to the target domains or associated IP infrastructure in the provided dataset.
* **Identified Active Campaigns**: **None**. There are no documented active malicious campaigns targeting or leveraging these specific domains.

### Sector-Specific Risk Analysis
Although no active adversary campaigns were identified in this dataset, the academic library consortium sector faces persistent inherent risks from strategic threat actors:
1. **Credential Harvesting & Account Takeover**: Subdomains such as `webmail.sconul.ac.uk`, `remote.sconul.ac.uk`, and `office.sconul.ac.uk` are entry points for administrative and institutional email access. Threat actors frequently clone such portals for phishing campaigns aimed at acquiring academic credentials.
2. **Watering Hole Vectors**: High-traffic community pages, such as conference portals like [https://academiclibrariesnorth.ac.uk/conference/aln-conference-2025/](https://www.virustotal.com/gui/url/aebc698c9bff21696a97db090419e3ad9ec74cd0e42db73e9bfd8e8dfe2706ac) or repository resources like [https://sconul.ac.uk/publications](https://www.virustotal.com/gui/url/e62edcf54d6df8f9f5d9f5603006183b36032be514b5adc8dd10af516a620640), represent potential watering-hole candidates if web application vulnerabilities remain unpatched.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Email Security & Identity Controls (High Priority)**
   * Enforce strict Sender Policy Framework (SPF), DomainKeys Identified Mail (DKIM), and Domain-based Message Authentication, Reporting, and Conformance (DMARC) policies across all academic domains, specifically securing addresses linked to [http://noreply@sconul.ac.uk/](https://www.virustotal.com/gui/url/4c948edcfe81ebd83e8ad7566b7ddc11cbe839f87144d8c078e6dd457fdd2848).
   * Require Multi-Factor Authentication (MFA) on all access management subdomains (`access.sconul.ac.uk`, `webmail.sconul.ac.uk`, `remote.sconul.ac.uk`, and `office.sconul.ac.uk`).

2. **Web Content Integrity & Resource Monitoring (Medium Priority)**
   * Implement automated file integrity monitoring (FIM) for static hosted files, PDFs, and assets (e.g., press release PDFs such as [https://sconul.ac.uk/sites/default/files/documents/SCONUL%20RLUK%20Press%20Release%20May%202023_0.pdf](https://www.virustotal.com/gui/url/09b89de5ba274cc10699d354f124aa9f078e930ad93bf188850e2ff815ee8e7f) and theme stylesheets such as [https://sconul.ac.uk/sites/all/themes/sconul/css/search-rtl.css](https://www.virustotal.com/gui/url/d23ce0a9b77feeca46c68e5e2ca97c1829f9cac3fdae13e97c8c3e4d56e1ae9f)).

3. **Infrastructure Traffic Logging (Informational/Defensive)**
   * Ingest historical and active web server resolution IPs into security information and event management (SIEM) telemetry for anomaly detection.

---

### Draft YARA Rules

The following YARA rules are designed for proactive endpoint and network gateway scanning to detect weaponized PDF documents or suspicious web shell injections targeting academic CMS platforms:

```yara
rule Precautionary_Academic_PDF_Weaponization_Detection {
    meta:
        description = "Detects active execution objects (JavaScript, OpenAction, Launch) embedded within academic PDF publications"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Academic Infrastructure Security Assessment"

    strings:
        $pdf_magic = { 25 50 44 46 }
        $action_open = "/OpenAction"
        $action_launch = "/Launch"
        $js_script = "/JavaScript"
        $js_short = "/JS"

    condition:
        $pdf_magic at 0 and (
            $action_open or 
            $action_launch or 
            ($js_script and $js_short)
        )
}
```

```yara
rule Suspicious_Academic_WebShell_PHP_Artifacts {
    meta:
        description = "Detects obfuscated PHP web shell signatures on academic CMS servers"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"

    strings:
        $php_tag = "<?php"
        $eval = "eval(base64_decode("
        $system = "system($_POST["
        $passthru = "passthru($_REQUEST["
        $exec = "shell_exec("

    condition:
        $php_tag at 0 and 1 of ($eval, $system, $passthru, $exec)
}
```

---

### Network Blocklist & Infrastructure Candidates

While all evaluated targets are currently clean (0 vendor flags), the following IP resolutions and domains should be cataloged in monitoring blocklists/watchlists for behavioral auditing:

#### Domain Candidates for SIEM Watchlists:
* [academiclibrariesnorth.ac.uk](https://www.virustotal.com/gui/domain/academiclibrariesnorth.ac.uk)
* [nationalacademiclibraries.ac.uk](https://www.virustotal.com/gui/domain/nationalacademiclibraries.ac.uk)
* [nationalandacademiclibraries.ac.uk](https://www.virustotal.com/gui/domain/nationalandacademiclibraries.ac.uk)
* [sconul.ac.uk](https://www.virustotal.com/gui/domain/sconul.ac.uk)

#### IP Resolution Watchlist Candidates:
* [13.41.123.111](https://www.virustotal.com/gui/ip-address/13.41.123.111) *(Resolved: 2025-11-16)*
* [35.179.34.192](https://www.virustotal.com/gui/ip-address/35.179.34.192) *(Resolved: 2024-04-09)*
* [198.244.230.21](https://www.virustotal.com/gui/ip-address/198.244.230.21) *(Resolved: 2024-04-03)*
* [5.79.6.244](https://www.virustotal.com/gui/ip-address/5.79.6.244) *(Resolved: 2021-04-26 / 2019-07-23 - Shared Multi-Domain IP)*
* [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Resolved: 2021-03-17 - Shared Multi-Domain IP)*

---

## IV. Key Threats Identified

### Malicious Files Analysis Categorized by Severity

#### 1. Critical Severity Threats
* **None Detected**. Zero files reached Critical severity thresholds in the dataset.

#### 2. High Severity Threats
* **None Detected**. Zero files reached High severity thresholds in the dataset.

#### 3. Medium / Low Severity Threats
* **None Detected**. No active malware hashes or malicious payloads were identified.

#### 4. Informational / Undetected Resource Hashes & URLs
The following specific URL resources and hash-formatted URL endpoints were evaluated and confirmed **UNDETECTED**:

* [d99d4345aee9ecca41ddaf986e6456a95b9fccdd2b8255e327c751c4c65ab4c8](https://www.virustotal.com/gui/url/d99d4345aee9ecca41ddaf986e6456a95b9fccdd2b8255e327c751c4c65ab4c8)
  * **Verdict**: Undetected / Clean
  * **Context**: Resource request endpoint within the SCONUL ecosystem.
* [900bb889232cd3e9bdfec5f2321563546923d3ba9d62615cd3c60e24ed3c3ab9](https://www.virustotal.com/gui/url/900bb889232cd3e9bdfec5f2321563546923d3ba9d62615cd3c60e24ed3c3ab9)
  * **Verdict**: Undetected / Clean
  * **Context**: Resource request endpoint associated with domain communications.

---

## V. Undetected/Benign Observations

This section details the complete breakdown of all target domains, subdomains, associated URLs, and IP resolution histories confirmed as **BENIGN / UNDETECTED**.

### 1. Domain Target: [academiclibrariesnorth.ac.uk](https://www.virustotal.com/gui/domain/academiclibrariesnorth.ac.uk)
* **Verdict**: 0/91 Security Vendors Flagged (UNDETECTED)
* **Severity**: NONE
* **Subdomains Identified**:
  * `academiclibrariesnorth.ac.uk`
  * `www.academiclibrariesnorth.ac.uk`
* **Contacted & Associated URLs**:
  * [http://academiclibrariesnorth.ac.uk/](https://www.virustotal.com/gui/url/83f7023ff52fdfb410762abe5eb171e8a207e3fc49abfa52fbdd14a96bee7835) *(0/95 malicious)*
  * [https://academiclibrariesnorth.ac.uk/](https://www.virustotal.com/gui/url/e31d70d39e684cd6037fd2d5f9f55f282436d5c3f16fd94f794f83737a4aefd0) *(0/95 malicious)*
  * [https://www.academiclibrariesnorth.ac.uk/](https://www.virustotal.com/gui/url/fbc9b60a14143d0ce94863bb9f1fa175cab7eb46aa37bb71aee2718a25728fb7) *(0/96 malicious)*
  * [https://academiclibrariesnorth.ac.uk/conference/aln-conference-2025/](https://www.virustotal.com/gui/url/aebc698c9bff21696a97db090419e3ad9ec74cd0e42db73e9bfd8e8dfe2706ac) *(0/95 malicious)*
  * [https://academiclibrariesnorth.ac.uk/critical-friends](https://www.virustotal.com/gui/url/8e992d5fc3e966af8a4e7f5ba71e4ffad3e60c315c875cc51141f0c077560703) *(0/90 malicious)*
* **Historical IP Resolutions**:
  * [13.41.123.111](https://www.virustotal.com/gui/ip-address/13.41.123.111) *(Resolved on 2025-11-16)*
  * [35.179.34.192](https://www.virustotal.com/gui/ip-address/35.179.34.192) *(Resolved on 2024-04-09)*
  * [5.79.6.244](https://www.virustotal.com/gui/ip-address/5.79.6.244) *(Resolved on 2021-04-26)*

---

### 2. Domain Target: [nationalacademiclibraries.ac.uk](https://www.virustotal.com/gui/domain/nationalacademiclibraries.ac.uk)
* **Verdict**: 0/91 Security Vendors Flagged (UNDETECTED)
* **Severity**: NONE
* **Subdomains Identified**:
  * `nationalacademiclibraries.ac.uk`
* **Contacted & Associated URLs**:
  * [http://nationalacademiclibraries.ac.uk/](https://www.virustotal.com/gui/url/a62863e76acfa14b970c5738d4a3a520189562a047780f1f99f22823a8e978d2) *(0/93 malicious)*
* **Historical IP Resolutions**:
  * [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Resolved on 2021-03-17)*

---

### 3. Domain Target: [nationalandacademiclibraries.ac.uk](https://www.virustotal.com/gui/domain/nationalandacademiclibraries.ac.uk)
* **Verdict**: 0/91 Security Vendors Flagged (UNDETECTED)
* **Severity**: NONE
* **Historical IP Resolutions**:
  * [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Resolved on 2021-03-17)*

---

### 4. Domain Target: [sconul.ac.uk](https://www.virustotal.com/gui/domain/sconul.ac.uk)
* **Verdict**: 0/91 Security Vendors Flagged (UNDETECTED)
* **Severity**: NONE
* **Subdomains Identified**:
  * `sconul.ac.uk`
  * `www.sconul.ac.uk`
  * `access.sconul.ac.uk`
  * `office.sconul.ac.uk`
  * `ws3.sconul.ac.uk`
  * `autodiscover.sconul.ac.uk`
  * `webmail.sconul.ac.uk`
  * `remote.sconul.ac.uk`
  * `server1.sconul.ac.uk`
* **Contacted & Associated URLs**:
  * [https://www.sconul.ac.uk/](https://www.virustotal.com/gui/url/85edde32b6b7c7a8ce1606e794973fec0e3267a94a05b9096a10d006116b2867) *(0/92 malicious)*
  * [https://sconul.ac.uk/](https://www.virustotal.com/gui/url/d44be073b5b56969ed5123bc515c500dcf30a9d25d016f499a2a69ae15b07e64) *(0/92 malicious)*
  * [http://sconul.ac.uk/](https://www.virustotal.com/gui/url/05ba624c47db3fbc16b066b9caf46dd22f5ca27b12cf66d6f8ff0aed00ca0652) *(0/92 malicious)*
  * [https://access.sconul.ac.uk/](https://www.virustotal.com/gui/url/558aacee16a6161ccc2b59005fd0a90a0b8ccbf80237be996b53fb743dfca6b2) *(0/92 malicious)*
  * [http://access.sconul.ac.uk/](https://www.virustotal.com/gui/url/cb0659b60082090cfb5e7a6581ec41913f1815c80ec32831cfbd3bcb40d871c3) *(0/92 malicious)*
  * [http://noreply@sconul.ac.uk/](https://www.virustotal.com/gui/url/4c948edcfe81ebd83e8ad7566b7ddc11cbe839f87144d8c078e6dd457fdd2848) *(0/96 malicious)*
  * [https://sconul.ac.uk/publications](https://www.virustotal.com/gui/url/e62edcf54d6df8f9f5d9f5603006183b36032be514b5adc8dd10af516a620640) *(0/96 malicious)*
  * [http://sconul.ac.uk/sconul-access](https://www.virustotal.com/gui/url/8ca37f7c3a2594f226bb30e263baaccc5d92c36f66e042caa2a7e2d218375e48) *(0/91 malicious)*
  * [https://sconul.ac.uk/sites/default/files/documents/SCONUL%20RLUK%20Press%20Release%20May%202023_0.pdf](https://www.virustotal.com/gui/url/09b89de5ba274cc10699d354f124aa9f078e930ad93bf188850e2ff815ee8e7f) *(0/95 malicious)*
  * [https://sconul.ac.uk/sites/all/themes/sconul/css/search-rtl.css](https://www.virustotal.com/gui/url/d23ce0a9b77feeca46c68e5e2ca97c1829f9cac3fdae13e97c8c3e4d56e1ae9f) *(0/93 malicious)*
  * [d99d4345aee9ecca41ddaf986e6456a95b9fccdd2b8255e327c751c4c65ab4c8](https://www.virustotal.com/gui/url/d99d4345aee9ecca41ddaf986e6456a95b9fccdd2b8255e327c751c4c65ab4c8) *(Undetected)*
  * [900bb889232cd3e9bdfec5f2321563546923d3ba9d62615cd3c60e24ed3c3ab9](https://www.virustotal.com/gui/url/900bb889232cd3e9bdfec5f2321563546923d3ba9d62615cd3c60e24ed3c3ab9) *(Undetected)*
* **Historical IP Resolutions**:
  * [198.244.230.21](https://www.virustotal.com/gui/ip-address/198.244.230.21) *(Resolved on 2024-04-03)*
  * [5.79.6.244](https://www.virustotal.com/gui/ip-address/5.79.6.244) *(Resolved on 2019-07-23)*

---
*Report compiled by Senior Cyber Threat Intelligence Analyst on 2026-07-31.*

---

## Target (DOMAIN): [academiclibrariesnorth.ac.uk](https://www.virustotal.com/gui/domain/academiclibrariesnorth.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://academiclibrariesnorth.ac.uk/](https://www.virustotal.com/gui/url/83f7023ff52fdfb410762abe5eb171e8a207e3fc49abfa52fbdd14a96bee7835) *(Verdict: 0/95 malicious)*
  - [https://academiclibrariesnorth.ac.uk/conference/aln-conference-2025/](https://www.virustotal.com/gui/url/aebc698c9bff21696a97db090419e3ad9ec74cd0e42db73e9bfd8e8dfe2706ac) *(Verdict: 0/95 malicious)*
  - [https://academiclibrariesnorth.ac.uk/](https://www.virustotal.com/gui/url/e31d70d39e684cd6037fd2d5f9f55f282436d5c3f16fd94f794f83737a4aefd0) *(Verdict: 0/95 malicious)*
  - [https://www.academiclibrariesnorth.ac.uk/](https://www.virustotal.com/gui/url/fbc9b60a14143d0ce94863bb9f1fa175cab7eb46aa37bb71aee2718a25728fb7) *(Verdict: 0/96 malicious)*
  - [https://academiclibrariesnorth.ac.uk/critical-friends](https://www.virustotal.com/gui/url/8e992d5fc3e966af8a4e7f5ba71e4ffad3e60c315c875cc51141f0c077560703) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [13.41.123.111](https://www.virustotal.com/gui/ip-address/13.41.123.111) *(Date: 2025-11-16)*
  - [35.179.34.192](https://www.virustotal.com/gui/ip-address/35.179.34.192) *(Date: 2024-04-09)*
  - [5.79.6.244](https://www.virustotal.com/gui/ip-address/5.79.6.244) *(Date: 2021-04-26)*
- **Subdomains**:
  - [academiclibrariesnorth.ac.uk](https://www.virustotal.com/gui/domain/academiclibrariesnorth.ac.uk)
  - [www.academiclibrariesnorth.ac.uk](https://www.virustotal.com/gui/domain/www.academiclibrariesnorth.ac.uk)
---
## Target (DOMAIN): [nationalacademiclibraries.ac.uk](https://www.virustotal.com/gui/domain/nationalacademiclibraries.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://nationalacademiclibraries.ac.uk/](https://www.virustotal.com/gui/url/a62863e76acfa14b970c5738d4a3a520189562a047780f1f99f22823a8e978d2) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Date: 2021-03-17)*
- **Subdomains**:
  - [nationalacademiclibraries.ac.uk](https://www.virustotal.com/gui/domain/nationalacademiclibraries.ac.uk)
---
## Target (DOMAIN): [nationalandacademiclibraries.ac.uk](https://www.virustotal.com/gui/domain/nationalandacademiclibraries.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Date: 2021-03-17)*
---
## Target (DOMAIN): [sconul.ac.uk](https://www.virustotal.com/gui/domain/sconul.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.sconul.ac.uk/](https://www.virustotal.com/gui/url/85edde32b6b7c7a8ce1606e794973fec0e3267a94a05b9096a10d006116b2867) *(Verdict: 0/92 malicious)*
  - [https://access.sconul.ac.uk/](https://www.virustotal.com/gui/url/558aacee16a6161ccc2b59005fd0a90a0b8ccbf80237be996b53fb743dfca6b2) *(Verdict: 0/92 malicious)*
  - [http://access.sconul.ac.uk/](https://www.virustotal.com/gui/url/cb0659b60082090cfb5e7a6581ec41913f1815c80ec32831cfbd3bcb40d871c3) *(Verdict: 0/92 malicious)*
  - [http://sconul.ac.uk/](https://www.virustotal.com/gui/url/05ba624c47db3fbc16b066b9caf46dd22f5ca27b12cf66d6f8ff0aed00ca0652) *(Verdict: 0/92 malicious)*
  - [https://sconul.ac.uk/](https://www.virustotal.com/gui/url/d44be073b5b56969ed5123bc515c500dcf30a9d25d016f499a2a69ae15b07e64) *(Verdict: 0/92 malicious)*
  - [http://noreply@sconul.ac.uk/](https://www.virustotal.com/gui/url/4c948edcfe81ebd83e8ad7566b7ddc11cbe839f87144d8c078e6dd457fdd2848) *(Verdict: 0/96 malicious)*
  - [https://sconul.ac.uk/publications](https://www.virustotal.com/gui/url/e62edcf54d6df8f9f5d9f5603006183b36032be514b5adc8dd10af516a620640) *(Verdict: 0/96 malicious)*
  - [https://sconul.ac.uk/sites/default/files/documents/SCONUL%20RLUK%20Press%20Release%20May%202023_0.pdf](https://www.virustotal.com/gui/url/09b89de5ba274cc10699d354f124aa9f078e930ad93bf188850e2ff815ee8e7f) *(Verdict: 0/95 malicious)*
  - [http://sconul.ac.uk/sconul-access](https://www.virustotal.com/gui/url/8ca37f7c3a2594f226bb30e263baaccc5d92c36f66e042caa2a7e2d218375e48) *(Verdict: 0/91 malicious)*
  - [d99d4345aee9ecca41ddaf986e6456a95b9fccdd2b8255e327c751c4c65ab4c8](https://www.virustotal.com/gui/url/d99d4345aee9ecca41ddaf986e6456a95b9fccdd2b8255e327c751c4c65ab4c8) *(Verdict: Undetected)*
  - [900bb889232cd3e9bdfec5f2321563546923d3ba9d62615cd3c60e24ed3c3ab9](https://www.virustotal.com/gui/url/900bb889232cd3e9bdfec5f2321563546923d3ba9d62615cd3c60e24ed3c3ab9) *(Verdict: Undetected)*
  - [https://sconul.ac.uk/sites/all/themes/sconul/css/search-rtl.css](https://www.virustotal.com/gui/url/d23ce0a9b77feeca46c68e5e2ca97c1829f9cac3fdae13e97c8c3e4d56e1ae9f) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [198.244.230.21](https://www.virustotal.com/gui/ip-address/198.244.230.21) *(Date: 2024-04-03)*
  - [5.79.6.244](https://www.virustotal.com/gui/ip-address/5.79.6.244) *(Date: 2019-07-23)*
- **Subdomains**:
  - [access.sconul.ac.uk](https://www.virustotal.com/gui/domain/access.sconul.ac.uk)
  - [office.sconul.ac.uk](https://www.virustotal.com/gui/domain/office.sconul.ac.uk)
  - [ws3.sconul.ac.uk](https://www.virustotal.com/gui/domain/ws3.sconul.ac.uk)
  - [autodiscover.sconul.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.sconul.ac.uk)
  - [webmail.sconul.ac.uk](https://www.virustotal.com/gui/domain/webmail.sconul.ac.uk)
  - [remote.sconul.ac.uk](https://www.virustotal.com/gui/domain/remote.sconul.ac.uk)
  - [server1.sconul.ac.uk](https://www.virustotal.com/gui/domain/server1.sconul.ac.uk)
  - [sconul.ac.uk](https://www.virustotal.com/gui/domain/sconul.ac.uk)
  - [www.sconul.ac.uk](https://www.virustotal.com/gui/domain/www.sconul.ac.uk)
---