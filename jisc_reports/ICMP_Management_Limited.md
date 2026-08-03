# GTI Analysis Report
Generated on: 2026-07-31 13:10:24


## Executive AI Risk Report (Gemini)
# Executive Risk Report

**Report Timestamp:** 2026-07-31 13:10:24  
**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Focus Infrastructure:** UK Higher Education Domains (`.ac.uk`)  

---

## I. Executive Summary

This Executive Risk Report evaluates aggregated threat intelligence telemetry across five primary academic domain targets registered within the United Kingdom `.ac.uk` namespace: [ad-education.ac.uk](https://www.virustotal.com/gui/domain/ad-education.ac.uk), [ad-educationuk.ac.uk](https://www.virustotal.com/gui/domain/ad-educationuk.ac.uk), [adeducation.ac.uk](https://www.virustotal.com/gui/domain/adeducation.ac.uk), [adeuk.ac.uk](https://www.virustotal.com/gui/domain/adeuk.ac.uk), and [icmp.ac.uk](https://www.virustotal.com/gui/domain/icmp.ac.uk).

Key findings from multi-vendor threat intelligence processing indicate a **CLEAN / UNDETECTED** security posture across all evaluated endpoints, subdomains, URLs, and underlying hosting infrastructure:
* **Detection Score:** 0 security vendors out of up to 98 engine evaluations flagged any target domain or associated URL as malicious (`0/91` to `0/98` detection ratio).
* **Severity Rating:** **NONE / INFORMATIONAL**.
* **Infrastructure Assessment:** Infrastructure sharing was observed between [ad-education.ac.uk](https://www.virustotal.com/gui/domain/ad-education.ac.uk), [ad-educationuk.ac.uk](https://www.virustotal.com/gui/domain/ad-educationuk.ac.uk), [adeducation.ac.uk](https://www.virustotal.com/gui/domain/adeducation.ac.uk), and [adeuk.ac.uk](https://www.virustotal.com/gui/domain/adeuk.ac.uk), resolving to shared hosting nodes such as [212.42.162.31](https://www.virustotal.com/gui/ip-address/212.42.162.31), [185.122.70.205](https://www.virustotal.com/gui/ip-address/185.122.70.205), and [149.255.58.114](https://www.virustotal.com/gui/ip-address/149.255.58.114). The domain [icmp.ac.uk](https://www.virustotal.com/gui/domain/icmp.ac.uk) operates on independent hosting space ([5.10.16.45](https://www.virustotal.com/gui/ip-address/5.10.16.45), [23.185.0.4](https://www.virustotal.com/gui/ip-address/23.185.0.4), [139.59.186.127](https://www.virustotal.com/gui/ip-address/139.59.186.127)).

Currently, there is zero telemetry indicating that these web assets are compromised, leveraged for C2 redirection, or serving malicious payloads.

---

## II. Threat Actors and Campaigns

Based on current VirusTotal / GTI telemetry and historical domain analysis:

* **Active Threat Actors:** **NONE IDENTIFIED**. No advanced persistent threat (APT) groups, threat actor profiles, or cybercrime syndicates are currently linked to these domains or their associated IPs.
* **Active Campaigns:** **NONE IDENTIFIED**. There are no observed phishing, malware distribution, or credential harvesting campaigns exploiting these domains.

### Threat Context & Defensive Risk Analysis
While no malicious activity is actively taking place, educational institutions using `.ac.uk` infrastructure remain high-value targets for threat actors seeking:
1. **Typosquatting & Impersonation:** Domain variations like [ad-education.ac.uk](https://www.virustotal.com/gui/domain/ad-education.ac.uk), [ad-educationuk.ac.uk](https://www.virustotal.com/gui/domain/ad-educationuk.ac.uk), and [adeducation.ac.uk](https://www.virustotal.com/gui/domain/adeducation.ac.uk) represent defensive registrations to prevent typosquatting against the primary portal [adeuk.ac.uk](https://www.virustotal.com/gui/domain/adeuk.ac.uk).
2. **Credential Harvesting:** High-value authentication endpoints, such as [idp.icmp.ac.uk](https://www.virustotal.com/gui/url/8533b88d8398a780561edd1060235575ce7ee8f27dfcc435ec47bb94ce747f43) and [login.icmp.ac.uk](https://www.virustotal.com/gui/domain/login.icmp.ac.uk), are standard targets for adversary-in-the-middle (AiTM) phishing frameworks attempting to bypass Multi-Factor Authentication (MFA).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations

1. **Maintain Defensive Domain Parking:** Ensure secondary brand variations ([ad-education.ac.uk](https://www.virustotal.com/gui/domain/ad-education.ac.uk), [ad-educationuk.ac.uk](https://www.virustotal.com/gui/domain/ad-educationuk.ac.uk), and [adeducation.ac.uk](https://www.virustotal.com/gui/domain/adeducation.ac.uk)) remain registered with restrictive SPF (`v=spf1 -all`), DKIM, and DMARC (`p=reject`) policies to prevent spoofing.
2. **Harden Identity Authentication Subdomains:** Implement FIDO2/WebAuthn phishing-resistant MFA on authentication portals such as [idp.icmp.ac.uk](https://www.virustotal.com/gui/url/8533b88d8398a780561edd1060235575ce7ee8f27dfcc435ec47bb94ce747f43) and [outlook.icmp.ac.uk](https://www.virustotal.com/gui/url/99afd3edf0b7559bf2ae45379e5f0998c7cb7ff777f62a09b532307b4d5165a2).
3. **Continuous Subdomain & SSL Monitoring:** Implement automated attack surface management (ASM) to detect unauthorized subdomains provisioned under [adeuk.ac.uk](https://www.virustotal.com/gui/domain/adeuk.ac.uk) or [icmp.ac.uk](https://www.virustotal.com/gui/domain/icmp.ac.uk).

### YARA Rules Syntax

To detect potential credential harvesting pages or unauthorized phishing kits mimicking academic identity portals across web endpoints, the following proactive threat hunting rule set is provided:

```yara
rule Hunt_Academic_Phishing_LandingPage {
    meta:
        author = "Senior CTI Analyst"
        description = "Detects generic HTML/JS phishing patterns targeting educational identity portals and SSO subdomains"
        date = "2026-07-31"
        severity = "MEDIUM"
    strings:
        $sso1 = "idp.icmp.ac.uk" ascii wide nocase
        $sso2 = "outlook.icmp.ac.uk" ascii wide nocase
        $sso3 = "login.icmp.ac.uk" ascii wide nocase
        $phish1 = "password" ascii wide nocase
        $phish2 = "login" ascii wide nocase
        $phish3 = "auth" ascii wide nocase
        $form = "<form" ascii wide nocase
    condition:
        uint32(0) != 0x464C457F and $form and (any of ($sso*)) and (2 of ($phish*))
}
```

```yara
rule Hunt_Suspicious_Academic_PDF_Delivery {
    meta:
        author = "Senior CTI Analyst"
        description = "Detects suspicious PDF structures claiming to originate from academic portals"
        date = "2026-07-31"
        severity = "INFORMATIONAL"
    strings:
        $pdf_header = "%PDF-"
        $url1 = "icmp.ac.uk" ascii wide
        $url2 = "adeuk.ac.uk" ascii wide
        $action = "/Launch" ascii wide
        $js = "/JS" ascii wide
    condition:
        $pdf_header at 0 and (1 of ($url*)) and ($action or $js)
}
```

### Network Blocklist Candidates

> **Note:** The IPs and domains listed below are currently **BENIGN / UNFLAGGED** and represent legitimate infrastructure associated with the evaluated entities. They should **NOT** be blindly blocked in firewalls to avoid service disruption, but rather placed on **Watchlists** for anomalous outbound traffic or unauthorized certificate generation.

#### Infrastructure Watchlist IPs
* [185.122.70.205](https://www.virustotal.com/gui/ip-address/185.122.70.205)
* [149.255.58.114](https://www.virustotal.com/gui/ip-address/149.255.58.114)
* [212.42.162.31](https://www.virustotal.com/gui/ip-address/212.42.162.31)
* [5.10.16.45](https://www.virustotal.com/gui/ip-address/5.10.16.45)
* [23.185.0.4](https://www.virustotal.com/gui/ip-address/23.185.0.4)
* [139.59.186.127](https://www.virustotal.com/gui/ip-address/139.59.186.127)

#### Domain Watchlist Candidates
* [ad-education.ac.uk](https://www.virustotal.com/gui/domain/ad-education.ac.uk)
* [ad-educationuk.ac.uk](https://www.virustotal.com/gui/domain/ad-educationuk.ac.uk)
* [adeducation.ac.uk](https://www.virustotal.com/gui/domain/adeducation.ac.uk)
* [adeuk.ac.uk](https://www.virustotal.com/gui/domain/adeuk.ac.uk)
* [icmp.ac.uk](https://www.virustotal.com/gui/domain/icmp.ac.uk)

---

## IV. Key Threats Identified

Threat items are categorized by severity based on engine detection ratios, operational risk, and vulnerability exposure.

```
+-----------------------------------------------------------------------+
|                        SEVERITY BREAKDOWN                             |
|                                                                       |
|  [ CRITICAL ] ......................................... 0             |
|  [ HIGH ] ............................................. 0             |
|  [ MEDIUM ] ........................................... 0             |
|  [ LOW ] .............................................. 0             |
|  [ INFORMATIONAL / CLEAN ] ............................ 5 Target Sets |
+-----------------------------------------------------------------------+
```

### 1. Critical Severity
*No assets identified at this severity tier.*

### 2. High Severity
*No assets identified at this severity tier.*

### 3. Medium Severity
*No assets identified at this severity tier.*

### 4. Low Severity
*No assets identified at this severity tier.*

### 5. Informational / Clean Severity

#### Target Asset 1: [ad-education.ac.uk](https://www.virustotal.com/gui/domain/ad-education.ac.uk)
* **Verdict:** UNDETECTED (0/91 Vendors)
* **Severity:** NONE / INFORMATIONAL
* **Associated URLs:** [http://ad-education.ac.uk/](https://www.virustotal.com/gui/url/a69facccb228b8b06237d767dc5c180135bdd99f983b0a9fae7f9be8d16ebd0c) (0/97 malicious)
* **Subdomains:** [www.ad-education.ac.uk](https://www.virustotal.com/gui/domain/www.ad-education.ac.uk)
* **IP Resolutions:** [185.122.70.205](https://www.virustotal.com/gui/ip-address/185.122.70.205), [149.255.58.114](https://www.virustotal.com/gui/ip-address/149.255.58.114), [212.42.162.31](https://www.virustotal.com/gui/ip-address/212.42.162.31)

#### Target Asset 2: [ad-educationuk.ac.uk](https://www.virustotal.com/gui/domain/ad-educationuk.ac.uk)
* **Verdict:** UNDETECTED (0/91 Vendors)
* **Severity:** NONE / INFORMATIONAL
* **Associated URLs:** [http://ad-educationuk.ac.uk/](https://www.virustotal.com/gui/url/ab9111ccf58891741cb26f40728f61a9e95c9526438075e2b90ff5dd01b7c4bc) (0/97 malicious)
* **IP Resolutions:** [212.42.162.31](https://www.virustotal.com/gui/ip-address/212.42.162.31)

#### Target Asset 3: [adeducation.ac.uk](https://www.virustotal.com/gui/domain/adeducation.ac.uk)
* **Verdict:** UNDETECTED (0/91 Vendors)
* **Severity:** NONE / INFORMATIONAL
* **Associated URLs:** [http://adeducation.ac.uk/](https://www.virustotal.com/gui/url/9eea68e5bbf9699ee013f5cb93546dd2156fb1dd5ff0c21f5e7709cffb8f98b3) (0/97 malicious)
* **IP Resolutions:** [212.42.162.31](https://www.virustotal.com/gui/ip-address/212.42.162.31)

#### Target Asset 4: [adeuk.ac.uk](https://www.virustotal.com/gui/domain/adeuk.ac.uk)
* **Verdict:** UNDETECTED (0/91 Vendors)
* **Severity:** NONE / INFORMATIONAL
* **Associated URLs:** [https://pixelassure.adeuk.ac.uk/](https://www.virustotal.com/gui/url/a80121cf9e67bdcfa994ff5e39010b093dcd4ed58ddf856eaa78f84464d8b4d2) (0/93 malicious), [https://www.adeuk.ac.uk/](https://www.virustotal.com/gui/url/9b5589d8bc834cc9eae611a2754756f99896837fbc13f96c1b108244611fadd5) (0/94 malicious)
* **IP Resolutions:** [185.122.70.205](https://www.virustotal.com/gui/ip-address/185.122.70.205), [212.42.162.31](https://www.virustotal.com/gui/ip-address/212.42.162.31), [149.255.58.114](https://www.virustotal.com/gui/ip-address/149.255.58.114)

#### Target Asset 5: [icmp.ac.uk](https://www.virustotal.com/gui/domain/icmp.ac.uk)
* **Verdict:** UNDETECTED (0/91 Vendors)
* **Severity:** NONE / INFORMATIONAL
* **IP Resolutions:** [5.10.16.45](https://www.virustotal.com/gui/ip-address/5.10.16.45), [23.185.0.4](https://www.virustotal.com/gui/ip-address/23.185.0.4), [139.59.186.127](https://www.virustotal.com/gui/ip-address/139.59.186.127)

---

## V. Undetected/Benign Observations

Analysis of all observed subdomains, URLs, and historical IP resolutions reveals standard, operational academic infrastructure.

### Subdomain Architecture Breakdown

#### Operational & Administration Portals ([adeuk.ac.uk](https://www.virustotal.com/gui/domain/adeuk.ac.uk))
The subdomains mapped to [adeuk.ac.uk](https://www.virustotal.com/gui/domain/adeuk.ac.uk) demonstrate functional operational applications:
* **Internal Tools & Apps:** [pixelapps.adeuk.ac.uk](https://www.virustotal.com/gui/domain/pixelapps.adeuk.ac.uk), [connect.adeuk.ac.uk](https://www.virustotal.com/gui/domain/connect.adeuk.ac.uk)
* **Network Infrastructure:** [wifi.adeuk.ac.uk](https://www.virustotal.com/gui/domain/wifi.adeuk.ac.uk), [wi-fi.adeuk.ac.uk](https://www.virustotal.com/gui/domain/wi-fi.adeuk.ac.uk)
* **Support & Ticketing:** [helpdesk.adeuk.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.adeuk.ac.uk), [support.adeuk.ac.uk](https://www.virustotal.com/gui/domain/support.adeuk.ac.uk), [ticket.adeuk.ac.uk](https://www.virustotal.com/gui/domain/ticket.adeuk.ac.uk)
* **Business & Administration:** [finance.adeuk.ac.uk](https://www.virustotal.com/gui/domain/finance.adeuk.ac.uk), [forms.adeuk.ac.uk](https://www.virustotal.com/gui/domain/forms.adeuk.ac.uk), [pixeltimesheet.adeuk.ac.uk](https://www.virustotal.com/gui/domain/pixeltimesheet.adeuk.ac.uk)
* **Development & Staging Environments:** [pixeltimesheetdev.adeuk.ac.uk](https://www.virustotal.com/gui/domain/pixeltimesheetdev.adeuk.ac.uk), [pixelassuredev.adeuk.ac.uk](https://www.virustotal.com/gui/domain/pixelassuredev.adeuk.ac.uk), [test.adeuk.ac.uk](https://www.virustotal.com/gui/domain/test.adeuk.ac.uk)
* **Endpoint Management:** [wallpaper.adeuk.ac.uk](https://www.virustotal.com/gui/domain/wallpaper.adeuk.ac.uk), [desktop.adeuk.ac.uk](https://www.virustotal.com/gui/domain/desktop.adeuk.ac.uk)

#### Educational & Identity Infrastructure ([icmp.ac.uk](https://www.virustotal.com/gui/domain/icmp.ac.uk))
The subdomains and endpoints mapped to Institute of Contemporary Music Performance ([icmp.ac.uk](https://www.virustotal.com/gui/domain/icmp.ac.uk)) represent genuine academic systems:
* **Identity & Mail Portals:** [https://idp.icmp.ac.uk/](https://www.virustotal.com/gui/url/8533b88d8398a780561edd1060235575ce7ee8f27dfcc435ec47bb94ce747f43), [https://outlook.icmp.ac.uk/](https://www.virustotal.com/gui/url/99afd3edf0b7559bf2ae45379e5f0998c7cb7ff777f62a09b532307b4d5165a2), [login.icmp.ac.uk](https://www.virustotal.com/gui/domain/login.icmp.ac.uk)
* **Student Services & Portals:** [https://student.icmp.ac.uk/](https://www.virustotal.com/gui/url/c81d7c0f90d90ace12bd54fbb365de0ec5199e7ff3d4c01bcc8d0471c10dd7e2), [https://studentgateway.icmp.ac.uk/](https://www.virustotal.com/gui/url/7bf482c10cd9ab9e4623dd55ec0f6ad572966cdf333bbc7149cdc6ab1ad1f837), [studentwellbeing.icmp.ac.uk](https://www.virustotal.com/gui/domain/studentwellbeing.icmp.ac.uk), [applicant.icmp.ac.uk](https://www.virustotal.com/gui/domain/applicant.icmp.ac.uk), [records.icmp.ac.uk](https://www.virustotal.com/gui/domain/records.icmp.ac.uk)
* **Campus Facilities & Operations:** [queenspark.icmp.ac.uk](https://www.virustotal.com/gui/domain/queenspark.icmp.ac.uk), [dyneroad.icmp.ac.uk](https://www.virustotal.com/gui/domain/dyneroad.icmp.ac.uk), [studios.icmp.ac.uk](https://www.virustotal.com/gui/domain/studios.icmp.ac.uk), [radio.icmp.ac.uk](https://www.virustotal.com/gui/domain/radio.icmp.ac.uk), [tech.icmp.ac.uk](https://www.virustotal.com/gui/domain/tech.icmp.ac.uk)
* **Network Access & Tools:** [http://wifi.icmp.ac.uk/](https://www.virustotal.com/gui/url/74d5e898f3d8b98834c619b215bc5cad46c27e6dcd677805c1a95d871423fe3d), [https://wifi.icmp.ac.uk/](https://www.virustotal.com/gui/url/957264af8fdf637ef78731d65432814f8eccebef11aabc17924b6fc65c81cfe4), [http://connect.icmp.ac.uk/](https://www.virustotal.com/gui/url/f7123c12186b47a2a88eda964ef8c3fc90f9265e508b5cec349ea8ce58399e0b), [connect.icmp.ac.uk](https://www.virustotal.com/gui/domain/connect.icmp.ac.uk), [search.icmp.ac.uk](https://www.virustotal.com/gui/domain/search.icmp.ac.uk)
* **Specific Academic Resources & Content:** [https://shortcourses.icmp.ac.uk/](https://www.virustotal.com/gui/url/0c47ece9d50b589cdcdeb92c26a1c9fcb6d149a94c3fb4afab31e4008081d8cb), [https://icmp.ac.uk/alchemea-at-icmp](https://www.virustotal.com/gui/url/3c6ac0a0983c2b44fcb2e47495fd749a0454667763ab37554c0b0aeb7c07374e), [https://icmp.ac.uk/sites/default/files/pdf/prior_attainment_levels.pdf](https://www.virustotal.com/gui/url/5c7c61e8927ebf90dcfe06fd0d286012255a2725bf0f989244340ddafd0ab1f8)

### Summary Evaluation
All evaluated target domains and associated subdomains show consistent, benign operational profiles typical of legitimate educational institutions in the UK. No defensive escalation is required at this time beyond baseline network monitoring and standard domain posture management.

---

## Target (DOMAIN): [ad-education.ac.uk](https://www.virustotal.com/gui/domain/ad-education.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ad-education.ac.uk/](https://www.virustotal.com/gui/url/a69facccb228b8b06237d767dc5c180135bdd99f983b0a9fae7f9be8d16ebd0c) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [185.122.70.205](https://www.virustotal.com/gui/ip-address/185.122.70.205) *(Date: 2026-06-30)*
  - [149.255.58.114](https://www.virustotal.com/gui/ip-address/149.255.58.114) *(Date: 2026-04-01)*
  - [212.42.162.31](https://www.virustotal.com/gui/ip-address/212.42.162.31) *(Date: 2025-03-18)*
- **Subdomains**:
  - [www.ad-education.ac.uk](https://www.virustotal.com/gui/domain/www.ad-education.ac.uk)
---
## Target (DOMAIN): [ad-educationuk.ac.uk](https://www.virustotal.com/gui/domain/ad-educationuk.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ad-educationuk.ac.uk/](https://www.virustotal.com/gui/url/ab9111ccf58891741cb26f40728f61a9e95c9526438075e2b90ff5dd01b7c4bc) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [212.42.162.31](https://www.virustotal.com/gui/ip-address/212.42.162.31) *(Date: 2025-03-18)*
---
## Target (DOMAIN): [adeducation.ac.uk](https://www.virustotal.com/gui/domain/adeducation.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://adeducation.ac.uk/](https://www.virustotal.com/gui/url/9eea68e5bbf9699ee013f5cb93546dd2156fb1dd5ff0c21f5e7709cffb8f98b3) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [212.42.162.31](https://www.virustotal.com/gui/ip-address/212.42.162.31) *(Date: 2025-02-09)*
---
## Target (DOMAIN): [adeuk.ac.uk](https://www.virustotal.com/gui/domain/adeuk.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://pixelassure.adeuk.ac.uk/](https://www.virustotal.com/gui/url/a80121cf9e67bdcfa994ff5e39010b093dcd4ed58ddf856eaa78f84464d8b4d2) *(Verdict: 0/93 malicious)*
  - [https://www.adeuk.ac.uk/](https://www.virustotal.com/gui/url/9b5589d8bc834cc9eae611a2754756f99896837fbc13f96c1b108244611fadd5) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [185.122.70.205](https://www.virustotal.com/gui/ip-address/185.122.70.205) *(Date: 2026-06-23)*
  - [212.42.162.31](https://www.virustotal.com/gui/ip-address/212.42.162.31) *(Date: 2025-02-08)*
  - [149.255.58.114](https://www.virustotal.com/gui/ip-address/149.255.58.114) *(Date: 2025-02-06)*
- **Subdomains**:
  - [connect.adeuk.ac.uk](https://www.virustotal.com/gui/domain/connect.adeuk.ac.uk)
  - [pixelapps.adeuk.ac.uk](https://www.virustotal.com/gui/domain/pixelapps.adeuk.ac.uk)
  - [wifi.adeuk.ac.uk](https://www.virustotal.com/gui/domain/wifi.adeuk.ac.uk)
  - [wi-fi.adeuk.ac.uk](https://www.virustotal.com/gui/domain/wi-fi.adeuk.ac.uk)
  - [helpdesk.adeuk.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.adeuk.ac.uk)
  - [finance.adeuk.ac.uk](https://www.virustotal.com/gui/domain/finance.adeuk.ac.uk)
  - [ticket.adeuk.ac.uk](https://www.virustotal.com/gui/domain/ticket.adeuk.ac.uk)
  - [forms.adeuk.ac.uk](https://www.virustotal.com/gui/domain/forms.adeuk.ac.uk)
  - [pixeltimesheet.adeuk.ac.uk](https://www.virustotal.com/gui/domain/pixeltimesheet.adeuk.ac.uk)
  - [pixeltimesheetdev.adeuk.ac.uk](https://www.virustotal.com/gui/domain/pixeltimesheetdev.adeuk.ac.uk)
  - [pixelassuredev.adeuk.ac.uk](https://www.virustotal.com/gui/domain/pixelassuredev.adeuk.ac.uk)
  - [wallpaper.adeuk.ac.uk](https://www.virustotal.com/gui/domain/wallpaper.adeuk.ac.uk)
  - [desktop.adeuk.ac.uk](https://www.virustotal.com/gui/domain/desktop.adeuk.ac.uk)
  - [test.adeuk.ac.uk](https://www.virustotal.com/gui/domain/test.adeuk.ac.uk)
  - [support.adeuk.ac.uk](https://www.virustotal.com/gui/domain/support.adeuk.ac.uk)
---
## Target (DOMAIN): [icmp.ac.uk](https://www.virustotal.com/gui/domain/icmp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.icmp.ac.uk/](https://www.virustotal.com/gui/url/8c1081478da069d5bf71e1e2f8d552cd2f591083693bcddc7e4e3f1cd91b17e7) *(Verdict: 0/92 malicious)*
  - [https://icmp.ac.uk/](https://www.virustotal.com/gui/url/f16e358ef1e847a71eb744f39296d6a314b6d2f226c7d6f440751d6719cbaecd) *(Verdict: 0/92 malicious)*
  - [https://shortcourses.icmp.ac.uk/](https://www.virustotal.com/gui/url/0c47ece9d50b589cdcdeb92c26a1c9fcb6d149a94c3fb4afab31e4008081d8cb) *(Verdict: 0/92 malicious)*
  - [http://icmp.ac.uk/](https://www.virustotal.com/gui/url/987cfc140639a08e07761425089967adb53ccda4e074d56f90381d5534829d19) *(Verdict: 0/91 malicious)*
  - [https://www.icmp.ac.uk/](https://www.virustotal.com/gui/url/5298a03c58473db26ca1addcc78c164c7e9cb501651f72c93de2292afc08a902) *(Verdict: 0/91 malicious)*
  - [https://student.icmp.ac.uk/](https://www.virustotal.com/gui/url/c81d7c0f90d90ace12bd54fbb365de0ec5199e7ff3d4c01bcc8d0471c10dd7e2) *(Verdict: 0/95 malicious)*
  - [http://wifi.icmp.ac.uk/](https://www.virustotal.com/gui/url/74d5e898f3d8b98834c619b215bc5cad46c27e6dcd677805c1a95d871423fe3d) *(Verdict: 0/98 malicious)*
  - [http://connect.icmp.ac.uk/](https://www.virustotal.com/gui/url/f7123c12186b47a2a88eda964ef8c3fc90f9265e508b5cec349ea8ce58399e0b) *(Verdict: 0/98 malicious)*
  - [https://dashboard.icmp.ac.uk/](https://www.virustotal.com/gui/url/2c1ec770a79671d725e1c8be67e1e4877cc2d77afbc14f2ea3a846293e84515d) *(Verdict: 0/98 malicious)*
  - [https://studentgateway.icmp.ac.uk/](https://www.virustotal.com/gui/url/7bf482c10cd9ab9e4623dd55ec0f6ad572966cdf333bbc7149cdc6ab1ad1f837) *(Verdict: 0/97 malicious)*
  - [https://wifi.icmp.ac.uk/](https://www.virustotal.com/gui/url/957264af8fdf637ef78731d65432814f8eccebef11aabc17924b6fc65c81cfe4) *(Verdict: 0/97 malicious)*
  - [https://outlook.icmp.ac.uk/](https://www.virustotal.com/gui/url/99afd3edf0b7559bf2ae45379e5f0998c7cb7ff777f62a09b532307b4d5165a2) *(Verdict: 0/97 malicious)*
  - [https://idp.icmp.ac.uk/](https://www.virustotal.com/gui/url/8533b88d8398a780561edd1060235575ce7ee8f27dfcc435ec47bb94ce747f43) *(Verdict: 0/97 malicious)*
  - [https://icmp.ac.uk/alchemea-at-icmp](https://www.virustotal.com/gui/url/3c6ac0a0983c2b44fcb2e47495fd749a0454667763ab37554c0b0aeb7c07374e) *(Verdict: 0/90 malicious)*
  - [https://icmp.ac.uk/sites/default/files/pdf/prior_attainment_levels.pdf](https://www.virustotal.com/gui/url/5c7c61e8927ebf90dcfe06fd0d286012255a2725bf0f989244340ddafd0ab1f8) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [5.10.16.45](https://www.virustotal.com/gui/ip-address/5.10.16.45) *(Date: 2025-03-14)*
  - [23.185.0.4](https://www.virustotal.com/gui/ip-address/23.185.0.4) *(Date: 2019-12-11)*
  - [139.59.186.127](https://www.virustotal.com/gui/ip-address/139.59.186.127) *(Date: 2016-10-19)*
- **Subdomains**:
  - [upgradeforms.icmp.ac.uk](https://www.virustotal.com/gui/domain/upgradeforms.icmp.ac.uk)
  - [search.icmp.ac.uk](https://www.virustotal.com/gui/domain/search.icmp.ac.uk)
  - [la.icmp.ac.uk](https://www.virustotal.com/gui/domain/la.icmp.ac.uk)
  - [records.icmp.ac.uk](https://www.virustotal.com/gui/domain/records.icmp.ac.uk)
  - [tech.icmp.ac.uk](https://www.virustotal.com/gui/domain/tech.icmp.ac.uk)
  - [radio.icmp.ac.uk](https://www.virustotal.com/gui/domain/radio.icmp.ac.uk)
  - [studios.icmp.ac.uk](https://www.virustotal.com/gui/domain/studios.icmp.ac.uk)
  - [applicant.icmp.ac.uk](https://www.virustotal.com/gui/domain/applicant.icmp.ac.uk)
  - [url1994.icmp.ac.uk](https://www.virustotal.com/gui/domain/url1994.icmp.ac.uk)
  - [student.icmp.ac.uk](https://www.virustotal.com/gui/domain/student.icmp.ac.uk)
  - [connect.icmp.ac.uk](https://www.virustotal.com/gui/domain/connect.icmp.ac.uk)
  - [login.icmp.ac.uk](https://www.virustotal.com/gui/domain/login.icmp.ac.uk)
  - [queenspark.icmp.ac.uk](https://www.virustotal.com/gui/domain/queenspark.icmp.ac.uk)
  - [dyneroad.icmp.ac.uk](https://www.virustotal.com/gui/domain/dyneroad.icmp.ac.uk)
  - [studentwellbeing.icmp.ac.uk](https://www.virustotal.com/gui/domain/studentwellbeing.icmp.ac.uk)
---