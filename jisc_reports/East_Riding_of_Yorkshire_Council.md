# GTI Analysis Report
Generated on: 2026-07-31 13:03:06


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date of Analysis:** July 31, 2026  
**Target Assessed:** [eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/eastridingadultlearn.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted for the target domain **[eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/eastridingadultlearn.ac.uk)** utilizing aggregated global threat intelligence telemetry from VirusTotal and Google Threat Intelligence (GTI). 

The target domain—an educational institution platform (.ac.uk)—currently presents an overall assessment verdict of **UNDETECTED** with a threat severity rating of **NONE**. Across 91 major security vendors, 0 vendors flagged the domain as malicious or suspicious. Secondary telemetry analyzing related infrastructure, including historical IP resolutions (e.g., **[188.64.187.125](https://www.virustotal.com/gui/ip-address/188.64.187.125)**), subdomains, and specific web endpoints, similarly showed clean vendor reputations with zero malicious detections.

While no active malware delivery, command-and-control (C2) activity, or phishing campaigns were detected, the domain maintains several public-facing administrative, learning management (Moodle/Mahara), and legacy subdomains. Strategic oversight and proactive hygiene are recommended to prevent potential exposure stemming from unpatched legacy software.

---

## II. Threat Actors and Campaigns

Based on current global threat telemetry and historical indicator mapping:

* **Attributed Threat Actors:** No known Advanced Persistent Threat (APT) groups or financially motivated threat actors are currently associated with **[eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/eastridingadultlearn.ac.uk)** or its infrastructure.
* **Active Campaigns:** No active malicious campaigns, targeted phishing operations, or ransomware distribution networks were identified leveraging this infrastructure.

*Tactical Note:* Educational sector infrastructure hosting platforms like Moodle (**[moodle.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/moodle.eastridingadultlearn.ac.uk)**) and Virtual Learning Environments (**[vle.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/vle.eastridingadultlearn.ac.uk)**) are frequent targets for opportunistic credential harvesting and web-shell deployment. Although no threat actor activity is currently observed, these exposed services remain high-value targets for initial access brokers (IABs).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Attack Surface Management:** Decommission or restrict access to legacy subdomains such as **[vle2015.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/vle2015.eastridingadultlearn.ac.uk)** and testing environments like **[test.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/test.eastridingadultlearn.ac.uk)** if they are no longer in active operational use.
2. **Web Application Firewall (WAF) Rule Enforcement:** Ensure strict inspection on dynamic PHP endpoints such as **[http://eastridingadultlearn.ac.uk/php/calendar.php](https://www.virustotal.com/gui/url/769908d47939ba1b54e6ca92d5fbb3791879a530086d67ea15797ed3f98c0c4c)** to mitigate arbitrary code execution or SQL injection risks.
3. **Authentication Hardening:** Implement mandatory Multi-Factor Authentication (MFA) across all staff and user access portals (**[staff.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/staff.eastridingadultlearn.ac.uk)** and **[users.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/users.eastridingadultlearn.ac.uk)**).

### YARA Detection Rule

The following draft YARA rule is designed to hunt proactively for potential malicious PHP script injections or web shells within web application directories (such as calendar or LMS components):

```yara
rule WebShell_Generic_PHP_LMS_Hunter {
    meta:
        description = "Detects generic PHP web shells and remote code execution patterns in web application directories"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $php_tag = "<?php" ascii lower
        $eval = "eval(base64_decode(" ascii
        $system = "system($_POST[" ascii
        $shell = "shell_exec(" ascii
        $passthru = "passthru(" ascii
        $cmd = "$_REQUEST['cmd']" ascii
    condition:
        $php_tag at 0 and 2 of ($eval, $system, $shell, $passthru, $cmd)
}
```

### Network Blocklist Candidates

Currently, **no mandatory blocklist entries are required** due to the benign state of the target infrastructure. However, for logging, monitoring, and SIEM ingestion, the following indicators should be tracked:

| Indicator | Type | Severity / Status | Recommended Action |
| :--- | :--- | :--- | :--- |
| **[eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/eastridingadultlearn.ac.uk)** | Domain | Clean / Informational | Monitor DNS Resolution Logs |
| **[188.64.187.125](https://www.virustotal.com/gui/ip-address/188.64.187.125)** | IP Address | Historical / Clean | SIEM Traffic Inspection |
| **[vle2015.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/vle2015.eastridingadultlearn.ac.uk)** | Subdomain | Legacy / Informational | Audit Exposure |

---

## IV. Key Threats Identified

No critical, high, or medium-severity threats were identified within the target dataset. The findings are categorized below according to operational risk severity:

### Critical & High Severity Threats
* *None Identified.*

### Medium Severity Threats
* *None Identified.*

### Low / Informational Risk Findings

1. **Exposed Legacy Infrastructure:**
   * **Target:** **[vle2015.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/vle2015.eastridingadultlearn.ac.uk)**
   * **Risk:** Legacy virtual learning environments often run outdated software versions susceptible to known CVEs.

2. **Exposed Administrative & Staging Subdomains:**
   * **Targets:** 
     * **[staff.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/staff.eastridingadultlearn.ac.uk)**
     * **[test.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/test.eastridingadultlearn.ac.uk)**
     * **[trial.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/trial.eastridingadultlearn.ac.uk)**
     * **[ftp.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/ftp.eastridingadultlearn.ac.uk)**
   * **Risk:** Subdomains designated for testing or legacy FTP services can present unintentional data leakage vectors if authentication controls drift over time.

---

## V. Undetected / Benign Observations

All evaluated URLs, domains, and IP resolutions returned zero security vendor flags across all detection engines.

* **Primary Target Domain:**
  * **[eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/eastridingadultlearn.ac.uk)** — Flagged 0/91 (Undetected).

* **Evaluated URLs:**
  * **[http://eastridingadultlearn.ac.uk/](https://www.virustotal.com/gui/url/647e5779cbcf41502d572c6957f9e9c373bcece4a7412dd4c958ac43ca0c5f32)** — Flagged 0/94 (Undetected). Root HTTP landing endpoint.
  * **[http://vle2015.eastridingadultlearn.ac.uk/](https://www.virustotal.com/gui/url/13b6ba04be5c9d3fd4db85e21fea26ee752a970e13048def3213697686f4a0df)** — Flagged 0/92 (Undetected). Legacy VLE root endpoint.
  * **[http://eastridingadultlearn.ac.uk/php/calendar.php](https://www.virustotal.com/gui/url/769908d47939ba1b54e6ca92d5fbb3791879a530086d67ea15797ed3f98c0c4c)** — Flagged 0/94 (Undetected). Web application script directory.

* **Resolved Infrastructure:**
  * **[188.64.187.125](https://www.virustotal.com/gui/ip-address/188.64.187.125)** — Historical resolution recorded on 2019-10-14. Neutral reputation.

* **Associated Subdomains (All Undetected / Benign):**
  * **[www.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/www.eastridingadultlearn.ac.uk)**
  * **[mail.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/mail.eastridingadultlearn.ac.uk)**
  * **[moodle.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/moodle.eastridingadultlearn.ac.uk)**
  * **[mahara.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/mahara.eastridingadultlearn.ac.uk)**
  * **[vle.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/vle.eastridingadultlearn.ac.uk)**
  * **[users.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/users.eastridingadultlearn.ac.uk)**
  * **[staff.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/staff.eastridingadultlearn.ac.uk)**
  * **[test.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/test.eastridingadultlearn.ac.uk)**
  * **[trial.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/trial.eastridingadultlearn.ac.uk)**
  * **[ftp.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/ftp.eastridingadultlearn.ac.uk)**
  * **[vle2015.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/vle2015.eastridingadultlearn.ac.uk)**

**Conclusion:** The infrastructure evaluated presents no active threat indicators or malicious associations. Security teams should maintain routine patch management for web platforms (Moodle, Mahara) and perform regular attack surface reviews on legacy subdomains.

---

## Target (DOMAIN): [eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/eastridingadultlearn.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://vle2015.eastridingadultlearn.ac.uk/](https://www.virustotal.com/gui/url/13b6ba04be5c9d3fd4db85e21fea26ee752a970e13048def3213697686f4a0df) *(Verdict: 0/92 malicious)*
  - [http://eastridingadultlearn.ac.uk/php/calendar.php](https://www.virustotal.com/gui/url/769908d47939ba1b54e6ca92d5fbb3791879a530086d67ea15797ed3f98c0c4c) *(Verdict: 0/94 malicious)*
  - [http://eastridingadultlearn.ac.uk/](https://www.virustotal.com/gui/url/647e5779cbcf41502d572c6957f9e9c373bcece4a7412dd4c958ac43ca0c5f32) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [188.64.187.125](https://www.virustotal.com/gui/ip-address/188.64.187.125) *(Date: 2019-10-14)*
- **Subdomains**:
  - [staff.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/staff.eastridingadultlearn.ac.uk)
  - [moodle.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/moodle.eastridingadultlearn.ac.uk)
  - [trial.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/trial.eastridingadultlearn.ac.uk)
  - [vle.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/vle.eastridingadultlearn.ac.uk)
  - [ftp.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/ftp.eastridingadultlearn.ac.uk)
  - [mahara.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/mahara.eastridingadultlearn.ac.uk)
  - [users.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/users.eastridingadultlearn.ac.uk)
  - [vle2015.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/vle2015.eastridingadultlearn.ac.uk)
  - [mail.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/mail.eastridingadultlearn.ac.uk)
  - [test.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/test.eastridingadultlearn.ac.uk)
  - [www.eastridingadultlearn.ac.uk](https://www.virustotal.com/gui/domain/www.eastridingadultlearn.ac.uk)
---