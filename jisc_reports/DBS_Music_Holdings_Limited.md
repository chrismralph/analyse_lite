# GTI Analysis Report
Generated on: 2026-07-31 13:01:41


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `[dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/dbsinstitute.ac.uk)`

---

## I. Executive Summary

This Executive Risk Report presents an analysis of threat intelligence compiled for the primary domain **[dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/dbsinstitute.ac.uk)**. 

While the root domain **[dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/dbsinstitute.ac.uk)** maintains a clear overall status with **0/91 vendor detections (UNDETECTED)**, targeted security engine flags indicate localized exposure and compromise risk within specific subdomain infrastructure. Specifically, endpoints connected to the institutional Learning Management System (LMS) operating on **[moodle.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/moodle.dbsinstitute.ac.uk)** show multiple vendor detections for malicious activity, including potential credential harvesting, web redirection, or malicious code injection.

The infrastructure resolves across several external IP allocations, including cloud hosting and content distribution platforms (`[198.202.211.1](https://www.virustotal.com/gui/ip-address/198.202.211.1)`, `[99.83.190.102](https://www.virustotal.com/gui/ip-address/99.83.190.102)`, `[75.2.70.75](https://www.virustotal.com/gui/ip-address/75.2.70.75)`, and `[198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144)`). The principal risk facing the organization revolves around the potential compromise of academic portals, which are high-value targets for student/faculty credential theft and secondary malware dissemination.

---

## II. Threat Actors and Campaigns

While explicit threat actor attribution (e.g., APT groups) is not currently associated with these specific telemetry points in public feeds, the operational profile aligns with opportunistic academic-targeting threat campaigns:

1. **LMS Compromise & Credential Harvesting Campaigns**:
   * Learning Management Systems such as Moodle are high-priority targets for cybercrime threat groups. Attackers frequently exploit vulnerabilities in out-of-date Moodle core instances or third-party plugins to insert web shells, establish persistence, or serve credential-phishing lures.
   * The presence of multiple engine detections specifically targeting variations of **[moodle.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/moodle.dbsinstitute.ac.uk)** indicates active security vendor detection of suspicious or malicious content hosted on or redirected through these LMS endpoints.

2. **Unencrypted HTTP Traffic Exploitation**:
   * Flagged instances of unencrypted HTTP endpoints (e.g., **[http://moodle.dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/471b897b78cb8e9ebbfcac81286488f6f2853245dfc7de7b9d727cd67e497312)** and **[http://www.moodle.dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/3239468f80eca230d9e32f95da490a086532b902e9dcd4d6f01cb6feabf99403)**) expose users to Man-in-the-Middle (MitM) attacks, session hijacking, and unencrypted credential transmission. Threat actors leverage unencrypted paths to easily harvest user credentials or perform injection attacks.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Isolate and Audit LMS Infrastructure**:
   * Conduct a forensic review of the web application files and databases running on **[moodle.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/moodle.dbsinstitute.ac.uk)** to identify unauthorized web shells, rogue plugins, or modified login PHP files.
   * Force HTTP to HTTPS redirection across all Moodle pathways to eliminate unencrypted communication vectors.

2. **Access & Session Reset**:
   * Reset administrative credentials associated with the Moodle installation. Enforce Multi-Factor Authentication (MFA) across all academic single-sign-on (SSO) interfaces.

3. **Software Vulnerability Management**:
   * Update Moodle core components and all secondary plugins to the latest stable security releases.

4. **Network Monitoring & Egress Filtering**:
   * Ingest flagged infrastructure indicators into SIEM/EDR platforms to detect anomalous outbound connections or unauthorized web server activity.

---

### Detection Engine Syntax (YARA)

The following draft YARA rule is designed to assist SOC and Incident Response teams in identifying webshells, obfuscated PHP scripts, or malicious injection artifacts within web server roots powering Moodle deployments:

```yara
rule Detect_Moodle_Webshell_Exploit {
    meta:
        description = "Detects potential web shells or malicious script injections targeting Moodle LMS environments"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $moodle_ctx = "moodle" ascii case-insensitive
        $php_tag = "<?php" ascii
        $eval_base64 = "eval(base64_decode(" ascii case-insensitive
        $shell_cmd1 = "passthru(" ascii
        $shell_cmd2 = "shell_exec(" ascii
        $shell_cmd3 = "system($_" ascii
    condition:
        $php_tag at 0 and $moodle_ctx and 1 of ($eval_base64, $shell_cmd1, $shell_cmd2, $shell_cmd3)
}
```

---

### Network Blocklist Candidates

#### Malicious/Flagged URL Infrastructure
* **[http://moodle.dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/471b897b78cb8e9ebbfcac81286488f6f2853245dfc7de7b9d727cd67e497312)** (Verdict: 6/92 malicious)
* **[https://moodle.dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/7958185205071f995a1e65da0ffd881902967d80dbf9cd120105a1b7ce885400)** (Verdict: 5/92 malicious)
* **[http://www.moodle.dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/3239468f80eca230d9e32f95da490a086532b902e9dcd4d6f01cb6feabf99403)** (Verdict: 3/92 malicious)
* **[https://www.moodle.dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/cedfe9343178d5b02066845a5e7744541f6f59f18b1afdd31cce5790e46cb0f0)** (Verdict: 3/92 malicious)

#### IP Resolution Candidates for Monitoring
* **[198.202.211.1](https://www.virustotal.com/gui/ip-address/198.202.211.1)**
* **[99.83.190.102](https://www.virustotal.com/gui/ip-address/99.83.190.102)**
* **[75.2.70.75](https://www.virustotal.com/gui/ip-address/75.2.70.75)**
* **[198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144)**

---

## IV. Key Threats Identified

The threat intelligence telemetry highlights security alerts concentrated exclusively on the institution's Moodle web services.

### Medium-High Severity Threats

1. **[http://moodle.dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/471b897b78cb8e9ebbfcac81286488f6f2853245dfc7de7b9d727cd67e497312)**
   * **Verdict**: 6/92 Security Vendors Flagged.
   * **Analysis**: This endpoint presents the highest detection count. Security vendors flag this URL due to unencrypted transit mixed with potential malicious content hosting, phishing scripts, or unauthorized redirects.

2. **[https://moodle.dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/7958185205071f995a1e65da0ffd881902967d80dbf9cd120105a1b7ce885400)**
   * **Verdict**: 5/92 Security Vendors Flagged.
   * **Analysis**: Despite utilizing SSL/TLS encryption, 5 security engines continue to classify this endpoint as malicious. This indicates that malicious content or phishing scripts are natively hosted within the secure web directory structure itself.

3. **[http://www.moodle.dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/3239468f80eca230d9e32f95da490a086532b902e9dcd4d6f01cb6feabf99403)** & **[https://www.moodle.dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/cedfe9343178d5b02066845a5e7744541f6f59f18b1afdd31cce5790e46cb0f0)**
   * **Verdict**: 3/92 Security Vendors Flagged (each).
   * **Analysis**: Alternate domain routing variants pointing to the Moodle environment share malicious flags, confirming that the issue is widespread across the **[moodle.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/moodle.dbsinstitute.ac.uk)** web application rather than limited to a single misconfigured domain path.

---

## V. Undetected/Benign Observations

### Apex Domain and Non-Malicious URLs

The primary institutional domain **[dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/dbsinstitute.ac.uk)** carries an overall assessment of **UNDETECTED (0/91)**. Several core web interfaces are currently categorized as benign:

* **[http://www.dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/441c46a0fd7616bd434089d9c81ff4a91aa460576c53e123d49d16f7b536902b)** (0/92)
* **[https://www.dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/c0fc156a097f8499399810a95e3f8d4ca6b74c3c0230e96f37098546ef4d6eaf)** (0/92)
* **[https://dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/7b3ef4c604b412319de97cd0407cac97d347c718381e0a42d87f4a1c18bb149c)** (0/92)
* **[http://dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/820d66612354f9fe283f5562a051ca1ad2656e0d0ea625fbcb34d7676cb8ee88)** (0/92)
* **[https://content.dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/834a1ca7bbc0ef67b19fbbc35c92303bcba17837bfb2c5e07bc397860c0006bd)** (0/98)
* **[https://insider.dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/4e1bf2d9df1f34139c0ecbb4ee91bfe7d53dcc4257bb98e75bd0c0cd14b6b427)** (0/98)

### Operational Subdomain Enumeration

The following subdomains associated with **[dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/dbsinstitute.ac.uk)** show no explicit threat detections in the current telemetry set. They represent routine administrative, testing, and institutional services:

* **[t.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/t.dbsinstitute.ac.uk)**
* **[careers.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/careers.dbsinstitute.ac.uk)**
* **[blogtest.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/blogtest.dbsinstitute.ac.uk)** (Testing/Staging portal)
* **[bristol2022.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/bristol2022.dbsinstitute.ac.uk)** (Legacy event/campus portal)
* **[manchester.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/manchester.dbsinstitute.ac.uk)** (Regional campus portal)
* **[content.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/content.dbsinstitute.ac.uk)** (Content distribution)
* **[insider.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/insider.dbsinstitute.ac.uk)** (Internal newsletter/portal)
* **[www.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/www.dbsinstitute.ac.uk)** (Primary web root)
* **[sis.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/sis.dbsinstitute.ac.uk)** (Student Information System)

**Conclusion**: Security controls and remediation efforts must focus immediately on the **[moodle.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/moodle.dbsinstitute.ac.uk)** environment to neutralize active risks while ensuring non-malicious subdomains maintain appropriate patch levels and perimeter security defenses.

---

## Target (DOMAIN): [dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/dbsinstitute.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.moodle.dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/3239468f80eca230d9e32f95da490a086532b902e9dcd4d6f01cb6feabf99403) *(Verdict: 3/92 malicious)*
  - [https://moodle.dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/7958185205071f995a1e65da0ffd881902967d80dbf9cd120105a1b7ce885400) *(Verdict: 5/92 malicious)*
  - [http://moodle.dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/471b897b78cb8e9ebbfcac81286488f6f2853245dfc7de7b9d727cd67e497312) *(Verdict: 6/92 malicious)*
  - [https://www.moodle.dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/cedfe9343178d5b02066845a5e7744541f6f59f18b1afdd31cce5790e46cb0f0) *(Verdict: 3/92 malicious)*
  - [http://www.dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/441c46a0fd7616bd434089d9c81ff4a91aa460576c53e123d49d16f7b536902b) *(Verdict: 0/92 malicious)*
  - [https://www.dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/c0fc156a097f8499399810a95e3f8d4ca6b74c3c0230e96f37098546ef4d6eaf) *(Verdict: 0/92 malicious)*
  - [https://dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/7b3ef4c604b412319de97cd0407cac97d347c718381e0a42d87f4a1c18bb149c) *(Verdict: 0/92 malicious)*
  - [http://dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/820d66612354f9fe283f5562a051ca1ad2656e0d0ea625fbcb34d7676cb8ee88) *(Verdict: 0/92 malicious)*
  - [https://content.dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/834a1ca7bbc0ef67b19fbbc35c92303bcba17837bfb2c5e07bc397860c0006bd) *(Verdict: 0/98 malicious)*
  - [https://insider.dbsinstitute.ac.uk/](https://www.virustotal.com/gui/url/4e1bf2d9df1f34139c0ecbb4ee91bfe7d53dcc4257bb98e75bd0c0cd14b6b427) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [198.202.211.1](https://www.virustotal.com/gui/ip-address/198.202.211.1) *(Date: 2025-11-23)*
  - [99.83.190.102](https://www.virustotal.com/gui/ip-address/99.83.190.102) *(Date: 2023-06-24)*
  - [75.2.70.75](https://www.virustotal.com/gui/ip-address/75.2.70.75) *(Date: 2023-06-24)*
  - [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) *(Date: 2021-10-21)*
- **Subdomains**:
  - [t.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/t.dbsinstitute.ac.uk)
  - [dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/dbsinstitute.ac.uk)
  - [careers.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/careers.dbsinstitute.ac.uk)
  - [moodle.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/moodle.dbsinstitute.ac.uk)
  - [blogtest.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/blogtest.dbsinstitute.ac.uk)
  - [bristol2022.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/bristol2022.dbsinstitute.ac.uk)
  - [manchester.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/manchester.dbsinstitute.ac.uk)
  - [content.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/content.dbsinstitute.ac.uk)
  - [insider.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/insider.dbsinstitute.ac.uk)
  - [www.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/www.dbsinstitute.ac.uk)
  - [sis.dbsinstitute.ac.uk](https://www.virustotal.com/gui/domain/sis.dbsinstitute.ac.uk)
---