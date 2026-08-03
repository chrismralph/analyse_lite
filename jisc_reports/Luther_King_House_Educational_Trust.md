# GTI Analysis Report
Generated on: 2026-07-31 13:17:26


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Target Analysis Subject:** `[lutherking.ac.uk](https://www.virustotal.com/gui/domain/lutherking.ac.uk)`  
**Report Date:** 2026-07-31  
**Assessment Status:** UNDETECTED / BENIGN  
**Risk Severity Level:** NONE  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on the higher education domain `[lutherking.ac.uk](https://www.virustotal.com/gui/domain/lutherking.ac.uk)`. Analysis across 91 major security vendors yielded **0 detections**, establishing an overall assessment verdict of **UNDETECTED** with a overall risk severity rating of **NONE**. 

The targeted asset functions as an academic web domain (Luther King House / Higher Education Institution) hosted across modern cloud infrastructure and managed services, including Google Cloud Platform (`[35.214.119.97](https://www.virustotal.com/gui/ip-address/35.214.119.97)`), AWS Global Accelerator (`[99.83.190.102](https://www.virustotal.com/gui/ip-address/99.83.190.102)` and `[75.2.70.75](https://www.virustotal.com/gui/ip-address/75.2.70.75)`), and legacy web hosting providers (`[77.72.1.98](https://www.virustotal.com/gui/ip-address/77.72.1.98)`).

Key scanned URLs—including `[https://lutherking.ac.uk/](https://www.virustotal.com/gui/url/c5f730e600d8478733a6aca501a614e4e62f45f4a1ce6f750ccb6f4f8b7cba1b)`, `[https://lutherking.ac.uk/luther-king-house/conference-rooms/](https://www.virustotal.com/gui/url/695cff849c8d38997ee74cdd6c2e0134ec253eb846644798db77760cd7c6d433)`, and `[http://lutherking.ac.uk/](https://www.virustotal.com/gui/url/aa2018fbb3a66d183b0e60fc4ca031e3bbd25a95e7b5da9ed3fd3058c4a94215)`—demonstrated clean results with zero malicious indicators reported across all scanning engines. Subdomain enumeration reveals standard cPanel service endpoints and mail MTA configuration endpoints (`[mta-sts.lutherking.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.lutherking.ac.uk)`). 

No active malware distribution, phishing campaigns, or active Command & Control (C2) operations are associated with this domain.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, **no active Advanced Persistent Threats (APTs) or known cybercrime groups** are explicitly linked to `[lutherking.ac.uk](https://www.virustotal.com/gui/domain/lutherking.ac.uk)` within the threat telemetry dataset.

### Campaign Analysis
There are **no active threat campaigns** registered against or originating from `[lutherking.ac.uk](https://www.virustotal.com/gui/domain/lutherking.ac.uk)`. 

*Intelligence Context:* While the sector (`.ac.uk` educational domain space) is frequently targeted by opportunistic phishing attacks, credential harvesting, and social engineering due to high user turnover (students/staff), current GTI telemetry confirms that neither `[lutherking.ac.uk](https://www.virustotal.com/gui/domain/lutherking.ac.uk)` nor any of its subdomains (`[www.lutherking.ac.uk](https://www.virustotal.com/gui/domain/www.lutherking.ac.uk)`, `[library.lutherking.ac.uk](https://www.virustotal.com/gui/domain/library.lutherking.ac.uk)`) have been hijacked or repurposed for malicious distribution.

---

## III. Actionable Summary

### Prioritized Remediation & Security Hardening Steps
1. **Enforce HTTPS-Only Redirection:** Ensure cleartext HTTP access via `[http://lutherking.ac.uk/](https://www.virustotal.com/gui/url/aa2018fbb3a66d183b0e60fc4ca031e3bbd25a95e7b5da9ed3fd3058c4a94215)` automatically redirects via a 301 Permanent Redirect to `[https://lutherking.ac.uk/](https://www.virustotal.com/gui/url/c5f730e600d8478733a6aca501a614e4e62f45f4a1ce6f750ccb6f4f8b7cba1b)` with HTTP Strict Transport Security (HSTS) headers enabled.
2. **Restrict Access to cPanel Administrative Subdomains:** Subdomains such as `[webdisk.lutherking.ac.uk](https://www.virustotal.com/gui/domain/webdisk.lutherking.ac.uk)`, `[cpcalendars.lutherking.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.lutherking.ac.uk)`, and `[cpcontacts.lutherking.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.lutherking.ac.uk)` should be protected behind multi-factor authentication (MFA) and restricted to authorized IP ranges where possible to prevent brute-force attacks.
3. **Mail Transfer Agent Strict Security (MTA-STS):** Ensure the `[mta-sts.lutherking.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.lutherking.ac.uk)` record is configured with a valid SSL certificate and an active TLS enforcement policy to prevent Man-in-the-Middle (MitM) mail interception.

### Threat Hunting YARA Rule
Although no malicious payloads were identified in the telemetry, the following detection rule is drafted to hunt for potential brand spoofing, credential harvesting templates, or unauthorized landing pages impersonating the institution:

```yara
rule Hunt_Academic_Phishing_Spoof {
    meta:
        description = "Detects unauthorized credential harvesting pages spoofing Luther King academic portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        target_domain = "lutherking.ac.uk"
    strings:
        $domain = "lutherking.ac.uk" ascii wide nocase
        $brand = "Luther King" ascii wide nocase
        $pass_field = "type=\"password\"" ascii wide nocase
        $login_form = "action=" ascii wide nocase
    condition:
        all of ($domain, $pass_field, $login_form) and $brand
}
```

### Infrastructure Watchlist Candidates
The following network infrastructure components should be monitored as baseline enterprise assets (not actively blocked, but logged for anomaly detection):

*   **Monitored IP Candidates:**
    *   `[35.214.119.97](https://www.virustotal.com/gui/ip-address/35.214.119.97)` (Google Cloud - Europe/London)
    *   `[99.83.190.102](https://www.virustotal.com/gui/ip-address/99.83.190.102)` (AWS Global Accelerator)
    *   `[75.2.70.75](https://www.virustotal.com/gui/ip-address/75.2.70.75)` (AWS Global Accelerator)
    *   `[77.72.1.98](https://www.virustotal.com/gui/ip-address/77.72.1.98)` (cPanel Web Hosting)
*   **Monitored Subdomain Candidates:**
    *   `[webdisk.lutherking.ac.uk](https://www.virustotal.com/gui/domain/webdisk.lutherking.ac.uk)`
    *   `[cpcalendars.lutherking.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.lutherking.ac.uk)`
    *   `[cpcontacts.lutherking.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.lutherking.ac.uk)`
    *   `[mta-sts.lutherking.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.lutherking.ac.uk)`

---

## IV. Key Threats Identified

A breakdown of potential threat vectors based on technical severity:

### Critical Severity
*   *None Identified.* No malicious binaries, ransomware, trojans, or active exploit kits were found associated with the provided dataset.

### High Severity
*   *None Identified.*

### Medium / Low Risk (Attack Surface & Posture Findings)
1. **Unencrypted HTTP Endpoint Exposure:**
   * **Indicator:** `[http://lutherking.ac.uk/](https://www.virustotal.com/gui/url/aa2018fbb3a66d183b0e60fc4ca031e3bbd25a95e7b5da9ed3fd3058c4a94215)`
   * **Verdict:** 0/94 Detections (Clean)
   * **Analysis:** Although benign, unencrypted web HTTP endpoints present risks of credential eavesdropping or injection attacks on insecure Wi-Fi networks if web traffic is not strictly forced to HTTPS (`[https://lutherking.ac.uk/](https://www.virustotal.com/gui/url/c5f730e600d8478733a6aca501a614e4e62f45f4a1ce6f750ccb6f4f8b7cba1b)`).

2. **Exposed Webmail & Administrative Portals:**
   * **Indicators:** `[webdisk.lutherking.ac.uk](https://www.virustotal.com/gui/domain/webdisk.lutherking.ac.uk)`, `[cpcontacts.lutherking.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.lutherking.ac.uk)`, `[cpcalendars.lutherking.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.lutherking.ac.uk)`
   * **Verdict:** Undetected
   * **Analysis:** These endpoints represent standard cPanel management interfaces. Public availability of these administrative portals increases exposure to automated password spraying and credential stuffing campaigns.

---

## V. Undetected/Benign Observations

All observed domains, subdomains, URLs, and IP addresses within the report demonstrate clean behavioral telemetry. Below is a detailed breakdown of benign assets:

### 1. Main Domains and Subdomains
*   `[lutherking.ac.uk](https://www.virustotal.com/gui/domain/lutherking.ac.uk)`: Primary domain for the institution. Verified by 91 security vendors as 0/91 malicious.
*   `[www.lutherking.ac.uk](https://www.virustotal.com/gui/domain/www.lutherking.ac.uk)`: Primary public web portal.
*   `[library.lutherking.ac.uk](https://www.virustotal.com/gui/domain/library.lutherking.ac.uk)`: Academic library services portal.
*   `[mta-sts.lutherking.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.lutherking.ac.uk)`: Mail Transfer Agent Strict Transport Security sub-domain, used for validating secure TLS communication between mail servers.

### 2. Communicating Web Resource Endpoints
*   `[https://lutherking.ac.uk/](https://www.virustotal.com/gui/url/c5f730e600d8478733a6aca501a614e4e62f45f4a1ce6f750ccb6f4f8b7cba1b)` (0/92 vendor detections): Secure root landing page.
*   `[https://lutherking.ac.uk/luther-king-house/conference-rooms/](https://www.virustotal.com/gui/url/695cff849c8d38997ee74cdd6c2e0134ec253eb846644798db77760cd7c6d433)` (0/95 vendor detections): Valid, benign sub-page dedicated to venue and conference room facilities.

### 3. IP Resolution Infrastructure Analysis
*   `[35.214.119.97](https://www.virustotal.com/gui/ip-address/35.214.119.97)` (Resolved: 2026-03-09): Google Cloud Platform node (`europe-west2`). Host for primary web presence.
*   `[99.83.190.102](https://www.virustotal.com/gui/ip-address/99.83.190.102)` & `[75.2.70.75](https://www.virustotal.com/gui/ip-address/75.2.70.75)` (Resolved: 2021-04-01): Amazon Web Services (AWS) Global Accelerator endpoints used for edge routing and latency optimization.
*   `[77.72.1.98](https://www.virustotal.com/gui/ip-address/77.72.1.98)` (Resolved: 2021-04-01): Dedicated web hosting server (UK-based) previously hosting direct WebDisk and cPanel services.

---

## Target (DOMAIN): [lutherking.ac.uk](https://www.virustotal.com/gui/domain/lutherking.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://lutherking.ac.uk/](https://www.virustotal.com/gui/url/c5f730e600d8478733a6aca501a614e4e62f45f4a1ce6f750ccb6f4f8b7cba1b) *(Verdict: 0/92 malicious)*
  - [https://lutherking.ac.uk/luther-king-house/conference-rooms/](https://www.virustotal.com/gui/url/695cff849c8d38997ee74cdd6c2e0134ec253eb846644798db77760cd7c6d433) *(Verdict: 0/95 malicious)*
  - [http://lutherking.ac.uk/](https://www.virustotal.com/gui/url/aa2018fbb3a66d183b0e60fc4ca031e3bbd25a95e7b5da9ed3fd3058c4a94215) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.119.97](https://www.virustotal.com/gui/ip-address/35.214.119.97) *(Date: 2026-03-09)*
  - [99.83.190.102](https://www.virustotal.com/gui/ip-address/99.83.190.102) *(Date: 2021-04-01)*
  - [75.2.70.75](https://www.virustotal.com/gui/ip-address/75.2.70.75) *(Date: 2021-04-01)*
  - [77.72.1.98](https://www.virustotal.com/gui/ip-address/77.72.1.98) *(Date: 2021-04-01)*
- **Subdomains**:
  - [mta-sts.lutherking.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.lutherking.ac.uk)
  - [lutherking.ac.uk](https://www.virustotal.com/gui/domain/lutherking.ac.uk)
  - [library.lutherking.ac.uk](https://www.virustotal.com/gui/domain/library.lutherking.ac.uk)
  - [cpcalendars.lutherking.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.lutherking.ac.uk)
  - [webdisk.lutherking.ac.uk](https://www.virustotal.com/gui/domain/webdisk.lutherking.ac.uk)
  - [www.lutherking.ac.uk](https://www.virustotal.com/gui/domain/www.lutherking.ac.uk)
  - [cpcontacts.lutherking.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.lutherking.ac.uk)
---