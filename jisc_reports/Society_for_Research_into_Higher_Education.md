# GTI Analysis Report
Generated on: 2026-07-31 13:34:20


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for `srhe.ac.uk`

**Target Domain:** [srhe.ac.uk](https://www.virustotal.com/gui/domain/srhe.ac.uk)  
**Report Date:** 2026-07-31  
**Overall Assessment Verdict:** UNDETECTED / LOW RISK  
**Assessed Threat Severity:** NONE / MINIMAL  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the primary domain [srhe.ac.uk](https://www.virustotal.com/gui/domain/srhe.ac.uk), representing the Society for Research into Higher Education. Automated scanning across 91 security vendors confirms that the domain itself is currently evaluated as **UNDETECTED** with a overall threat severity rating of **NONE**.

A granular review of associated endpoint infrastructure reveals isolated, low-confidence vendor detections. Out of 15 analyzed URLs linked to the domain, two root endpoints—[http://srhe.ac.uk/](https://www.virustotal.com/gui/url/faa390517d136f2327329155eb7bd0b519294b664adc397ed4f62fbd188be792) and [https://srhe.ac.uk/](https://www.virustotal.com/gui/url/2ceb9a0508657e57af42e074a3d458fcb9877ad4de440d3cb5cb09445cbc2378)—triggered single-engine (1/92) security flags. These flags represent solitary vendor anomalies or legacy heuristic detections rather than active, high-impact compromise. 

The domain hosts a standard WordPress Content Management System (CMS) with integrated CiviCRM components and extensive open-access academic publications (PDFs). Analysis of subdomains—including administrative and mail gateways—indicates a controlled infrastructure footprint. Historical IP resolutions trace hosting migrations spanning from 2015 to the current active address at [78.141.242.30](https://www.virustotal.com/gui/ip-address/78.141.242.30) (as of late 2025). 

No active malicious payloads, operational command-and-control (C2) activity, or ongoing malware delivery campaigns were identified within the target dataset.

---

## II. Threat Actors and Campaigns

Based on the aggregated threat telemetry from VirusTotal and GTI analysis:

* **Identified Threat Actors:** **None Detected.** There are no explicit attribution links, threat actor tags, or Advanced Persistent Threat (APT) signatures associated with [srhe.ac.uk](https://www.virustotal.com/gui/domain/srhe.ac.uk) or its sub-components.
* **Identified Campaigns:** **None Detected.** Telemetry shows no association with coordinated cyber campaigns, phishing clusters, or active watering-hole operations targeting higher-education sector stakeholders through this infrastructure.

### Threat Context & Exposure Analysis
Although no active threat actors have been linked to [srhe.ac.uk](https://www.virustotal.com/gui/domain/srhe.ac.uk), academic and educational domains remain frequent targets for credential harvesting, spear-phishing, and CMS exploitation. Key potential attack vectors for this infrastructure profile include:
1. **Administrative Access Exploitation:** exposed management portals such as [admin.srhe.ac.uk](https://www.virustotal.com/gui/domain/admin.srhe.ac.uk) and mail endpoints like [mail.srhe.ac.uk](https://www.virustotal.com/gui/domain/mail.srhe.ac.uk) present elevated target profiles for brute-force and credential stuffing attacks.
2. **CMS/Plugin Vulnerabilities:** Host systems utilizing WordPress (`/wp-content/`) and CiviCRM (`/civicrm/`) require rigorous patching schedules to prevent arbitrary file upload vulnerabilities or cross-site scripting (XSS) redirection vectors.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Investigate Lone Vendor Detections (False Positive Verification):**
   * Review web server access logs for [http://srhe.ac.uk/](https://www.virustotal.com/gui/url/faa390517d136f2327329155eb7bd0b519294b664adc397ed4f62fbd188be792) and [https://srhe.ac.uk/](https://www.virustotal.com/gui/url/2ceb9a0508657e57af42e074a3d458fcb9877ad4de440d3cb5cb09445cbc2378) to ensure non-encrypted HTTP traffic automatically redirects to HTTPS via strict HTTP Strict Transport Security (HSTS) headers. Submit false-positive request overrides to security vendors flagging these URLs if no suspicious code is identified.

2. **Harden Subdomain Entry Points:**
   * Restrict public access to administrative portals such as [admin.srhe.ac.uk](https://www.virustotal.com/gui/domain/admin.srhe.ac.uk) behind Multi-Factor Authentication (MFA), IP whitelisting, or an internal VPN gateway.
   * Verify SPF, DKIM, and DMARC enforcement policies for [mail.srhe.ac.uk](https://www.virustotal.com/gui/domain/mail.srhe.ac.uk) to prevent domain spoofing.

3. **Audit CMS & Plugin Endpoints:**
   * Perform security audits on WordPress content uploads (`/wp-content/uploads/`) and CiviCRM mailing endpoints ([https://srhe.ac.uk/civicrm/mailing/url/](https://www.virustotal.com/gui/url/55abdf6b0d5b8709bacd51226396840180de2d3c9eefc036f3221b24600b5caa)) to prevent open-redirect vulnerabilities or unauthorized document modifications.

---

### Draft YARA Detection Rules

The following threat detection rules are drafted for security teams monitoring network traffic and file assets for potential malicious redirection or PDF exploitation linked to educational domains.

```yara
rule Suspicious_Academic_Redirect_Or_Payload {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects potential open-redirect patterns or web shells targeted at academic CMS platforms like CiviCRM/WordPress"
        date = "2026-07-31"
        severity = "Medium"

    strings:
        $wp_dir = "/wp-content/uploads/" ascii wide
        $civi_dir = "/civicrm/mailing/url/" ascii wide
        $susp_eval = "eval(base64_decode(" ascii wide
        $susp_redir = "header('Location:" ascii wide

    condition:
        uint16(0) == 0x3f3c or uint16(0) == 0x213c // Starts with '<?' or '<!'
        and any of ($wp_dir, $civi_dir)
        and 1 of ($susp_eval, $susp_redir)
}
```

---

### Network Blocklist Candidates

#### Suspicious / Flagged URLs (For Monitoring / Inspection)
* [http://srhe.ac.uk/](https://www.virustotal.com/gui/url/faa390517d136f2327329155eb7bd0b519294b664adc397ed4f62fbd188be792) *(Verdict: 1/92 malicious)*
* [https://srhe.ac.uk/](https://www.virustotal.com/gui/url/2ceb9a0508657e57af42e074a3d458fcb9877ad4de440d3cb5cb09445cbc2378) *(Verdict: 1/92 malicious)*

#### Resolved Infrastructure IP Candidates (Audit Historical Network Logs)
* [78.141.242.30](https://www.virustotal.com/gui/ip-address/78.141.242.30) *(Current resolution as of August 2025)*
* [178.79.147.194](https://www.virustotal.com/gui/ip-address/178.79.147.194) *(Historical: Sept 2022)*
* [46.37.175.21](https://www.virustotal.com/gui/ip-address/46.37.175.21) *(Historical: March 2021)*
* [46.255.73.44](https://www.virustotal.com/gui/ip-address/46.255.73.44) *(Historical: Sept 2019)*
* [46.255.72.51](https://www.virustotal.com/gui/ip-address/46.255.72.51) *(Historical: March 2015)*

---

## IV. Key Threats Identified

A breakdown of identified network objects categorized by risk level:

```
+-----------------------------------------------------------------------------------+
| Risk Level | Target Object / URL                                                  |
+-----------------------------------------------------------------------------------+
| LOW        | http://srhe.ac.uk/                                                   |
| LOW        | https://srhe.ac.uk/                                                  |
+-----------------------------------------------------------------------------------+
```

### Low Severity Analysis

#### 1. [http://srhe.ac.uk/](https://www.virustotal.com/gui/url/faa390517d136f2327329155eb7bd0b519294b664adc397ed4f62fbd188be792)
* **Verdict:** 1/92 malicious vendors.
* **Analysis:** The unencrypted HTTP root address returned a single vendor detection. The flag is assessed as a low-confidence heuristic anomaly, likely triggered by unencrypted transmission protocols or an outdated scanner database entry. Security policy dictates enforcing full HTTPS redirection to mitigate cleartext interception risks.

#### 2. [https://srhe.ac.uk/](https://www.virustotal.com/gui/url/2ceb9a0508657e57af42e074a3d458fcb9877ad4de440d3cb5cb09445cbc2378)
* **Verdict:** 1/92 malicious vendors.
* **Analysis:** Identical to its HTTP counterpart, the encrypted root URL carries a 1/92 engine detection ratio. Given that 91 major security vendors classify the endpoint as completely benign, this flag is formally categorized as a vendor false positive.

---

## V. Undetected / Benign Observations

The vast majority of assets linked to [srhe.ac.uk](https://www.virustotal.com/gui/domain/srhe.ac.uk) demonstrate clean security baselines, displaying a 0% malice detection rate across security products.

### 1. Associated Subdomains
All observed subdomains reflect expected operational infrastructure for an academic organization:
* Primary Domain: [srhe.ac.uk](https://www.virustotal.com/gui/domain/srhe.ac.uk)
* Public Web Front: [www.srhe.ac.uk](https://www.virustotal.com/gui/domain/www.srhe.ac.uk)
* Mail Server Gateway: [mail.srhe.ac.uk](https://www.virustotal.com/gui/domain/mail.srhe.ac.uk)
* Administrative Portal: [admin.srhe.ac.uk](https://www.virustotal.com/gui/domain/admin.srhe.ac.uk)

### 2. Functional Application Endpoints & Dynamic URLs
Endpoints associated with event management, research directories, and mailing services showed zero vendor flags:
* [https://srhe.ac.uk/civicrm/mailing/url/](https://www.virustotal.com/gui/url/55abdf6b0d5b8709bacd51226396840180de2d3c9eefc036f3221b24600b5caa) *(0/92 malicious)* — Used by CiviCRM for email link tracking.
* [https://srhe.ac.uk/research/prize-for-newer-researchers/](https://www.virustotal.com/gui/url/b9fd669de11e889673b4791024d076fd13a59441271e128a1f6d438d94b5fde2) *(0/93 malicious)*
* [https://srhe.ac.uk/events/](https://www.virustotal.com/gui/url/e05c1661835014e9ffa1141d4008a3d9318aee820d747ad7ccd3ce8641f7ae42) *(0/94 malicious)*
* [https://srhe.ac.uk/srhe-fellows-2025/](https://www.virustotal.com/gui/url/275f116125a4969c374796b4cbaa88deb0cc6335cab49007f1236a5d85af3286) *(0/98 malicious)*
* [https://srhe.ac.uk/research](https://www.virustotal.com/gui/url/4c36fa23a1005c39c9dd58999259335203adf11752114b3105b5aeae8d57ca31) *(0/97 malicious)*
* [https://srhe.ac.uk/about-srhe/](https://www.virustotal.com/gui/url/d857a1753f9ee9bc66c0975e43d6274b38f010640df42c20e8d570b5cb63241c) *(0/97 malicious)*

### 3. Public Document Resources (PDF Files)
Multiple PDF research publications hosted under WordPress media repositories and download paths were scanned and verified clean:
* [https://srhe.ac.uk/wp-content/uploads/2020/03/vigurs-katy-003.pdf](https://www.virustotal.com/gui/url/e3dcdd24c07bb70a85b7759b0820916f6664f77e43eeb8230a62226f379f9b6b) *(0/91 malicious)*
* [https://srhe.ac.uk/wp-content/uploads/2025/07/research_report_SRHE-Wilde-and-Fish-Class-based-Disablism.pdf](https://www.virustotal.com/gui/url/f3f51933ed6fd3aeae5cce542d47eebc60a0840b22c6f681b2894f8db47b2f37) *(0/95 malicious)*
* [https://srhe.ac.uk/wp-content/uploads/2020/03/YSkipper-MFay-SRHE-Research-Reoprt.pdf](https://www.virustotal.com/gui/url/dd4d35d43711f48287cdd64528c2e0214b9cbc21a8403359855f9073cd73a53d) *(0/95 malicious)*
* [https://srhe.ac.uk/downloads/reports-2017/CBurke-TScurry-SRHE-Research-Report.pdf](https://www.virustotal.com/gui/url/c43b320b5750af4ea337a0892986974d13489bd14553703ae1d5d2e434b3a5d6) *(0/98 malicious)*
* [https://srhe.ac.uk/wp-content/uploads/2020/03/Sarah-Lewthwaite-The-Pedagogy-of-Social-Science.pdf](https://www.virustotal.com/gui/url/76bb88995f481ad9cf6891718ba6a58036453a706b34f1c20a6c39406727043a) *(0/97 malicious)*
* [https://srhe.ac.uk/wp-content/uploads/2023/04/Katy-Jordan-SRHE_final_report.pdf](https://www.virustotal.com/gui/url/d6a917b4bf6a5fd77908dc873cf507518d28d38e7159ca27ecfa38418b782d4e) *(0/97 malicious)*
* [https://srhe.ac.uk/conference2010/abstracts/0152.pdf](https://www.virustotal.com/gui/url/2e78c63630f422ca960638e246fc1fb8caceb0e80890bd2227053f747761a349) *(0/96 malicious)*

### Strategic Conclusion
The domain [srhe.ac.uk](https://www.virustotal.com/gui/domain/srhe.ac.uk) poses no current active operational risk to enterprise networks. Cyber security teams should continue standard continuous monitoring on its public administrative interfaces ([admin.srhe.ac.uk](https://www.virustotal.com/gui/domain/admin.srhe.ac.uk)) and ensure basic security controls remain active.

---

## Target (DOMAIN): [srhe.ac.uk](https://www.virustotal.com/gui/domain/srhe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://srhe.ac.uk/](https://www.virustotal.com/gui/url/faa390517d136f2327329155eb7bd0b519294b664adc397ed4f62fbd188be792) *(Verdict: 1/92 malicious)*
  - [https://srhe.ac.uk/civicrm/mailing/url/](https://www.virustotal.com/gui/url/55abdf6b0d5b8709bacd51226396840180de2d3c9eefc036f3221b24600b5caa) *(Verdict: 0/92 malicious)*
  - [https://srhe.ac.uk/research/prize-for-newer-researchers/](https://www.virustotal.com/gui/url/b9fd669de11e889673b4791024d076fd13a59441271e128a1f6d438d94b5fde2) *(Verdict: 0/93 malicious)*
  - [https://srhe.ac.uk/wp-content/uploads/2020/03/vigurs-katy-003.pdf](https://www.virustotal.com/gui/url/e3dcdd24c07bb70a85b7759b0820916f6664f77e43eeb8230a62226f379f9b6b) *(Verdict: 0/91 malicious)*
  - [https://srhe.ac.uk/wp-content/uploads/2025/07/research_report_SRHE-Wilde-and-Fish-Class-based-Disablism.pdf](https://www.virustotal.com/gui/url/f3f51933ed6fd3aeae5cce542d47eebc60a0840b22c6f681b2894f8db47b2f37) *(Verdict: 0/95 malicious)*
  - [https://srhe.ac.uk/](https://www.virustotal.com/gui/url/2ceb9a0508657e57af42e074a3d458fcb9877ad4de440d3cb5cb09445cbc2378) *(Verdict: 1/92 malicious)*
  - [https://srhe.ac.uk/events/](https://www.virustotal.com/gui/url/e05c1661835014e9ffa1141d4008a3d9318aee820d747ad7ccd3ce8641f7ae42) *(Verdict: 0/94 malicious)*
  - [https://srhe.ac.uk/wp-content/uploads/2020/03/YSkipper-MFay-SRHE-Research-Reoprt.pdf](https://www.virustotal.com/gui/url/dd4d35d43711f48287cdd64528c2e0214b9cbc21a8403359855f9073cd73a53d) *(Verdict: 0/95 malicious)*
  - [https://srhe.ac.uk/downloads/reports-2017/CBurke-TScurry-SRHE-Research-Report.pdf](https://www.virustotal.com/gui/url/c43b320b5750af4ea337a0892986974d13489bd14553703ae1d5d2e434b3a5d6) *(Verdict: 0/98 malicious)*
  - [https://srhe.ac.uk/srhe-fellows-2025/](https://www.virustotal.com/gui/url/275f116125a4969c374796b4cbaa88deb0cc6335cab49007f1236a5d85af3286) *(Verdict: 0/98 malicious)*
  - [https://srhe.ac.uk/wp-content/uploads/2020/03/Sarah-Lewthwaite-The-Pedagogy-of-Social-Science.pdf](https://www.virustotal.com/gui/url/76bb88995f481ad9cf6891718ba6a58036453a706b34f1c20a6c39406727043a) *(Verdict: 0/97 malicious)*
  - [https://srhe.ac.uk/wp-content/uploads/2023/04/Katy-Jordan-SRHE_final_report.pdf](https://www.virustotal.com/gui/url/d6a917b4bf6a5fd77908dc873cf507518d28d38e7159ca27ecfa38418b782d4e) *(Verdict: 0/97 malicious)*
  - [https://srhe.ac.uk/research](https://www.virustotal.com/gui/url/4c36fa23a1005c39c9dd58999259335203adf11752114b3105b5aeae8d57ca31) *(Verdict: 0/97 malicious)*
  - [https://srhe.ac.uk/about-srhe/](https://www.virustotal.com/gui/url/d857a1753f9ee9bc66c0975e43d6274b38f010640df42c20e8d570b5cb63241c) *(Verdict: 0/97 malicious)*
  - [https://srhe.ac.uk/conference2010/abstracts/0152.pdf](https://www.virustotal.com/gui/url/2e78c63630f422ca960638e246fc1fb8caceb0e80890bd2227053f747761a349) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [78.141.242.30](https://www.virustotal.com/gui/ip-address/78.141.242.30) *(Date: 2025-08-23)*
  - [178.79.147.194](https://www.virustotal.com/gui/ip-address/178.79.147.194) *(Date: 2022-09-25)*
  - [46.37.175.21](https://www.virustotal.com/gui/ip-address/46.37.175.21) *(Date: 2021-03-04)*
  - [46.255.73.44](https://www.virustotal.com/gui/ip-address/46.255.73.44) *(Date: 2019-09-10)*
  - [46.255.72.51](https://www.virustotal.com/gui/ip-address/46.255.72.51) *(Date: 2015-03-26)*
- **Subdomains**:
  - [srhe.ac.uk](https://www.virustotal.com/gui/domain/srhe.ac.uk)
  - [mail.srhe.ac.uk](https://www.virustotal.com/gui/domain/mail.srhe.ac.uk)
  - [admin.srhe.ac.uk](https://www.virustotal.com/gui/domain/admin.srhe.ac.uk)
  - [www.srhe.ac.uk](https://www.virustotal.com/gui/domain/www.srhe.ac.uk)
---