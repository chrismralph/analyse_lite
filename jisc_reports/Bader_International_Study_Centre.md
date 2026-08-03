# GTI Analysis Report
Generated on: 2026-07-31 12:48:17


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure & Threat Assessment

**Target Domain:** [queensu.ac.uk](https://www.virustotal.com/gui/domain/queensu.ac.uk)  
**Date of Analysis:** July 31, 2026  
**Assessment Verdict:** UNDETECTED (0/91 Security Vendors Flagged)  
**Assessed Overall Risk Level:** NONE / INFORMATIONAL  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain infrastructure of [queensu.ac.uk](https://www.virustotal.com/gui/domain/queensu.ac.uk). Based on multi-vendor security telemetry aggregated from VirusTotal and Google Threat Intelligence (GTI), the domain currently poses **no direct security threat** to organizational operations. Zero out of 91 security vendors have flagged the primary domain as malicious or suspicious.

Key highlights of the analysis include:
* **Clean Reputation**: The root domain [queensu.ac.uk](https://www.virustotal.com/gui/domain/queensu.ac.uk) and all sampled communicating URLs exhibit a 100% clean verdict across vendor engines.
* **Attack Surface Overview**: Telemetry highlights several subdomains linked to the Bader International Study Centre (BISC) infrastructure, including content management systems (Joomla), learning platforms (Moodle), internal documentation suites (BookStack), and mail/directory services (`autodiscover`, `biscdom4`, `biscdom6`).
* **Infrastructure Stability**: Historical IP resolutions demonstrate consistent network binding across specific ranges (e.g., `159.242.0.0/16` and legacy UK hosting space).

While no active malware, command-and-control (C2) activity, or phishing campaigns are currently tied to this domain, the exposed web application endpoints (e.g., Moodle, Joomla) represent standard attack surfaces that require continuous patch management and exposure auditing.

---

## II. Threat Actors and Campaigns

Based strictly on available threat intelligence data and telemetry logs:
* **Associated Threat Actors**: **None Identified**. There are no active or historical threat groups (APTs or cybercrime entities) currently associated with [queensu.ac.uk](https://www.virustotal.com/gui/domain/queensu.ac.uk).
* **Associated Campaigns**: **None Identified**. No malicious campaigns, watering hole operations, or credential harvesting exercises have been detected leveraging this infrastructure.

### Attack Surface Threat Modeling
Although no active threat actors are linked to the environment, educational infrastructure associated with [biscjoomla.queensu.ac.uk](https://www.virustotal.com/gui/domain/biscjoomla.queensu.ac.uk) and [biscmoodle.queensu.ac.uk](https://www.virustotal.com/gui/domain/biscmoodle.queensu.ac.uk) historically remains a target for generic exploit attempts (e.g., CMS vulnerability exploitation, automated botnet scanning, and credential spraying). 

---

## III. Actionable Summary

### Prioritized Defensive Recommendations

1. **Web Application & Vulnerability Management**:
   * Ensure applications hosted on [biscjoomla.queensu.ac.uk](https://www.virustotal.com/gui/domain/biscjoomla.queensu.ac.uk), [biscmoodle.queensu.ac.uk](https://www.virustotal.com/gui/domain/biscmoodle.queensu.ac.uk), and [bookstack.queensu.ac.uk](https://www.virustotal.com/gui/domain/bookstack.queensu.ac.uk) are running up-to-date, supported software versions and third-party plugins.
2. **Subdomain Hijacking Audits**:
   * Conduct periodic DNS hygiene reviews for subdomains such as [biscdom4.queensu.ac.uk](https://www.virustotal.com/gui/domain/biscdom4.queensu.ac.uk) and [biscdom6.queensu.ac.uk](https://www.virustotal.com/gui/domain/biscdom6.queensu.ac.uk) to prevent dangling DNS records or unauthorized subdomain takeover.
3. **Email & Identity Security**:
   * Verify robust DMARC, DKIM, and SPF policies for mail environments associated with [biscemail.queensu.ac.uk](https://www.virustotal.com/gui/domain/biscemail.queensu.ac.uk) and [autodiscover.queensu.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.queensu.ac.uk).

### YARA Rule Signature

The following proactive detection rule can be deployed within host-based or network-stream inspection platforms to flag potential phishing lures or domain-masquerading artifacts targeting this infrastructure context:

```yara
rule Infrastructure_Tracking_QueensU_Domains {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects references to targets and subdomains associated with Queens University telemetry"
        date = "2026-07-31"
        severity = "Informational"
        target_domain = "queensu.ac.uk"

    strings:
        $d1 = "queensu.ac.uk" ascii wide nocase
        $s1 = "biscjoomla.queensu.ac.uk" ascii wide nocase
        $s2 = "biscmoodle.queensu.ac.uk" ascii wide nocase
        $s3 = "biscemail.queensu.ac.uk" ascii wide nocase
        $s4 = "bookstack.queensu.ac.uk" ascii wide nocase

    condition:
        any of them
}
```

### Network Blocklist Candidates

> **Note**: Current threat intelligence yields **0 active malicious indicators**. The following network indicators represent clean baseline infrastructure associated with [queensu.ac.uk](https://www.virustotal.com/gui/domain/queensu.ac.uk) and should be used for **monitoring and baseline visibility**, rather than proactive blocking.

#### IPs (Historical Resolutions - Baseline Monitoring)
* [159.242.120.58](https://www.virustotal.com/gui/ip-address/159.242.120.58) (Verdict: Clean)
* [159.242.114.212](https://www.virustotal.com/gui/ip-address/159.242.114.212) (Verdict: Clean)
* [217.154.127.10](https://www.virustotal.com/gui/ip-address/217.154.127.10) (Verdict: Clean)

#### Domains (Monitored Infrastructure)
* [queensu.ac.uk](https://www.virustotal.com/gui/domain/queensu.ac.uk)
* [bisc.queensu.ac.uk](https://www.virustotal.com/gui/domain/bisc.queensu.ac.uk)
* [autodiscover.queensu.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.queensu.ac.uk)

---

## IV. Key Threats Identified

A breakdown of file telemetry and malicious artifact analysis categorized by threat severity:

### Critical Severity
* *No malicious files or critical threats detected in the provided dataset.*

### High Severity
* *No malicious files or high-severity threats detected in the provided dataset.*

### Medium Severity
* *No malicious files or medium-severity threats detected in the provided dataset.*

### Low Severity
* *No malicious files or low-severity threats detected in the provided dataset.*

---

## V. Undetected/Benign Observations

All analyzed URLs, subdomains, and IP resolutions within the target telemetry yielded undetected or completely benign verdicts. Below is an overview of the observed assets and their respective administrative operational roles:

### 1. Web Endpoints & Academic Content
* [http://queensu.ac.uk/](https://www.virustotal.com/gui/url/2978a461df9dac46c5e77394d0b12510ac30488fc870e2437837058a7cd29efd) *(0/71 malicious engines)*: Main web portal access point.
* [http://queensu.ac.uk/2022/01/11/medieval-medicine-at-herstmonceux-castle/](https://www.virustotal.com/gui/url/8721a8f0cbe3d4d3761505bec561ee584d69b3cb2dcf5ef8272d87da3e7c4c62) *(0/88 malicious engines)*: Academic publishing link detailing historical research at Herstmonceux Castle.
* [https://queensu.ac.uk/2022/01/11/medieval-medicine-at-herstmonceux-castle/](https://www.virustotal.com/gui/url/ee18e05a9404dc5ce878aeea1920b2050410ddc4729ee7bac4881f69cecfad42) *(0/93 malicious engines)*: Secure HTTPS mirror of the academic publishing content.

### 2. Infrastructure Subdomains
The subdomains primarily serve the Bader International Study Centre (BISC) operations:
* **Learning & Knowledge Management**:
  * [biscmoodle.queensu.ac.uk](https://www.virustotal.com/gui/domain/biscmoodle.queensu.ac.uk): Hosting Moodle Learning Management System (LMS).
  * [biscjoomla.queensu.ac.uk](https://www.virustotal.com/gui/domain/biscjoomla.queensu.ac.uk): Joomla CMS endpoint.
  * [bookstack.queensu.ac.uk](https://www.virustotal.com/gui/domain/bookstack.queensu.ac.uk): BookStack documentation platform.
  * [bisclibrary.queensu.ac.uk](https://www.virustotal.com/gui/domain/bisclibrary.queensu.ac.uk): Digital library services endpoint.
  * [dhbisc.queensu.ac.uk](https://www.virustotal.com/gui/domain/dhbisc.queensu.ac.uk) & [castlecuriosities.queensu.ac.uk](https://www.virustotal.com/gui/domain/castlecuriosities.queensu.ac.uk): Digital Humanities project portals.
* **Core Administration & Domain Services**:
  * [autodiscover.queensu.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.queensu.ac.uk) & [biscemail.queensu.ac.uk](https://www.virustotal.com/gui/domain/biscemail.queensu.ac.uk): Enterprise mail configuration and user authentication interfaces.
  * [bisc.queensu.ac.uk](https://www.virustotal.com/gui/domain/bisc.queensu.ac.uk), [biscdom4.queensu.ac.uk](https://www.virustotal.com/gui/domain/biscdom4.queensu.ac.uk), [biscdom6.queensu.ac.uk](https://www.virustotal.com/gui/domain/biscdom6.queensu.ac.uk), and [castledrum.queensu.ac.uk](https://www.virustotal.com/gui/domain/castledrum.queensu.ac.uk): Internal infrastructure and domain node hosts.

### 3. Historical IP Resolutions
* [159.242.120.58](https://www.virustotal.com/gui/ip-address/159.242.120.58) *(Recorded 2019-11-30)*
* [159.242.114.212](https://www.virustotal.com/gui/ip-address/159.242.114.212) *(Recorded 2019-09-19)*
* [217.154.127.10](https://www.virustotal.com/gui/ip-address/217.154.127.10) *(Recorded 2019-09-12)*

All historical resolutions reflect standard enterprise hosting configurations and show no recorded participation in malicious redirection networks or malware dissemination.

---

## Target (DOMAIN): [queensu.ac.uk](https://www.virustotal.com/gui/domain/queensu.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://queensu.ac.uk/2022/01/11/medieval-medicine-at-herstmonceux-castle/](https://www.virustotal.com/gui/url/8721a8f0cbe3d4d3761505bec561ee584d69b3cb2dcf5ef8272d87da3e7c4c62) *(Verdict: 0/88 malicious)*
  - [https://queensu.ac.uk/2022/01/11/medieval-medicine-at-herstmonceux-castle/](https://www.virustotal.com/gui/url/ee18e05a9404dc5ce878aeea1920b2050410ddc4729ee7bac4881f69cecfad42) *(Verdict: 0/93 malicious)*
  - [http://queensu.ac.uk/](https://www.virustotal.com/gui/url/2978a461df9dac46c5e77394d0b12510ac30488fc870e2437837058a7cd29efd) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [159.242.120.58](https://www.virustotal.com/gui/ip-address/159.242.120.58) *(Date: 2019-11-30)*
  - [159.242.114.212](https://www.virustotal.com/gui/ip-address/159.242.114.212) *(Date: 2019-09-19)*
  - [217.154.127.10](https://www.virustotal.com/gui/ip-address/217.154.127.10) *(Date: 2019-09-12)*
- **Subdomains**:
  - [castlecuriosities.queensu.ac.uk](https://www.virustotal.com/gui/domain/castlecuriosities.queensu.ac.uk)
  - [biscemail.queensu.ac.uk](https://www.virustotal.com/gui/domain/biscemail.queensu.ac.uk)
  - [autodiscover.queensu.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.queensu.ac.uk)
  - [biscdom6.queensu.ac.uk](https://www.virustotal.com/gui/domain/biscdom6.queensu.ac.uk)
  - [biscdom4.queensu.ac.uk](https://www.virustotal.com/gui/domain/biscdom4.queensu.ac.uk)
  - [biscjoomla.queensu.ac.uk](https://www.virustotal.com/gui/domain/biscjoomla.queensu.ac.uk)
  - [bisclibrary.queensu.ac.uk](https://www.virustotal.com/gui/domain/bisclibrary.queensu.ac.uk)
  - [biscmoodle.queensu.ac.uk](https://www.virustotal.com/gui/domain/biscmoodle.queensu.ac.uk)
  - [bookstack.queensu.ac.uk](https://www.virustotal.com/gui/domain/bookstack.queensu.ac.uk)
  - [castledrum.queensu.ac.uk](https://www.virustotal.com/gui/domain/castledrum.queensu.ac.uk)
  - [dhbisc.queensu.ac.uk](https://www.virustotal.com/gui/domain/dhbisc.queensu.ac.uk)
  - [bisc.queensu.ac.uk](https://www.virustotal.com/gui/domain/bisc.queensu.ac.uk)
---