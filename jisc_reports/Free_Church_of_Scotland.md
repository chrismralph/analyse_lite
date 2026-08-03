# GTI Analysis Report
Generated on: 2026-07-31 13:05:59


## Executive AI Risk Report (Gemini)
# Executive Risk Report

**Target Subject:** [ets.ac.uk](https://www.virustotal.com/gui/domain/ets.ac.uk)  
**Report Date:** 2026-07-31  
**Assessment Verdict:** UNDETECTED  
**Overall Threat Severity:** NONE / INFORMATIONAL  

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted on the domain [ets.ac.uk](https://www.virustotal.com/gui/domain/ets.ac.uk), representing Edinburgh Theological Seminary. Based on multi-engine telemetry aggregated from VirusTotal and Google Threat Intelligence (GTI), the target domain maintains a benign standing with **0 out of 91 security vendors** flagging it as malicious.

All sampled URLs under the root domain—including academic program descriptions, administrative notices, distance learning portals, and downloadable policy documents—show clean verdicts across security vendors. Infrastructure analysis reveals that [ets.ac.uk](https://www.virustotal.com/gui/domain/ets.ac.uk) utilizes Cloudflare's Content Delivery Network (CDN), routing through IP resolutions such as [104.21.33.219](https://www.virustotal.com/gui/ip-address/104.21.33.219), [172.67.193.27](https://www.virustotal.com/gui/ip-address/172.67.193.27), [104.18.38.133](https://www.virustotal.com/gui/ip-address/104.18.38.133), and [104.18.39.133](https://www.virustotal.com/gui/ip-address/104.18.39.133).

While no active malware, command-and-control (C2) activity, or phishing campaigns were detected, enumeration of the domain's attack surface highlights exposed staging and development subdomains (e.g., [staging2.ets.ac.uk](https://www.virustotal.com/gui/domain/staging2.ets.ac.uk), [staging4.ets.ac.uk](https://www.virustotal.com/gui/domain/staging4.ets.ac.uk), and [moodledev.ets.ac.uk](https://www.virustotal.com/gui/domain/moodledev.ets.ac.uk)). These instances present potential operational exposure if left unmonitored or unauthenticated.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, there is **no attribution or association** linking [ets.ac.uk](https://www.virustotal.com/gui/domain/ets.ac.uk) or any of its associated infrastructure to known Advanced Persistent Threat (APT) groups or cybercrime syndicates.

### Active Campaign Analysis
No active phishing, malware distribution, or credential-harvesting campaigns targeting or leveraging [ets.ac.uk](https://www.virustotal.com/gui/domain/ets.ac.uk) were identified in the evaluated threat intelligence dataset. 

**Contextual Threat Intelligence Note:** Although no active campaigns target this domain specifically, educational institutions are frequently targeted by threat actors for credential theft against Learning Management Systems (LMS) like Moodle ([moodle.ets.ac.uk](https://www.virustotal.com/gui/domain/moodle.ets.ac.uk)) and central single-sign-on portals ([portal.ets.ac.uk](https://www.virustotal.com/gui/domain/portal.ets.ac.uk)). Continuous perimeter monitoring remains necessary.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1. **Restrict Access to Staging & Development Subdomains:**
   - Implement IP whitelisting or HTTP authentication for test environments, specifically [staging2.ets.ac.uk](https://www.virustotal.com/gui/domain/staging2.ets.ac.uk), [staging4.ets.ac.uk](https://www.virustotal.com/gui/domain/staging4.ets.ac.uk), and [moodledev.ets.ac.uk](https://www.virustotal.com/gui/domain/moodledev.ets.ac.uk), to prevent public reconnaissance and accidental exposure of sensitive code.

2. **Secure Authentication & Enrollment Endpoints:**
   - Enforce mandatory Multi-Factor Authentication (MFA) across sensitive operational portals including [password.ets.ac.uk](https://www.virustotal.com/gui/domain/password.ets.ac.uk), [portal.ets.ac.uk](https://www.virustotal.com/gui/domain/portal.ets.ac.uk), and [enterpriseenrollment.ets.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.ets.ac.uk).

3. **Email Security Posture & Brand Protection:**
   - Enforce strict SPF (`v=spf1 ... -all`), DKIM, and DMARC (`p=reject`) policies on [ets.ac.uk](https://www.virustotal.com/gui/domain/ets.ac.uk) to prevent threat actors from spoofing official academic communications.

### Draft YARA Rule
The following YARA rule serves as a generic detection baseline for hunting suspicious PDF documents or malicious lures that attempt to spoof academic admission policies or PDF assets linked to higher education domains:

```yara
rule ThreatIntel_Academic_PDF_Lure_Detection {
    meta:
        description = "Detects potentially malicious PDF lures mimicking academic policy documents"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "https://ets.ac.uk/wp-content/uploads/2020/10/ETS_Policy_on_English_Language_Entry_Requirements.pdf"

    strings:
        $pdf_header = { 25 50 44 46 }
        $academic_kw1 = "English Language Entry Requirements" ascii wide nocase
        $academic_kw2 = "Admissions" ascii wide nocase
        $suspicious_js = "/JavaScript" ascii wide
        $suspicious_action = "/OpenAction" ascii wide
        $suspicious_launch = "/Launch" ascii wide

    condition:
        $pdf_header at 0 and
        any of ($academic_kw*) and
        any of ($suspicious_*)
}
```

### Network Blocklist Candidates

> **Caution:** The IP addresses resolved by the target belong to Cloudflare's shared CDN infrastructure. **Do not block these IP addresses at the perimeter firewall level**, as doing so will block legitimate traffic to thousands of non-malicious Cloudflare-hosted services.

* **Shared CDN IP Resolutions (Monitoring Only - Do Not Block):**
  - [104.21.33.219](https://www.virustotal.com/gui/ip-address/104.21.33.219)
  - [172.67.193.27](https://www.virustotal.com/gui/ip-address/172.67.193.27)
  - [104.18.38.133](https://www.virustotal.com/gui/ip-address/104.18.38.133)
  - [104.18.39.133](https://www.virustotal.com/gui/ip-address/104.18.39.133)

* **Domain Indicators:**
  - No active malicious domain IOCs identified.

---

## IV. Key Threats Identified

The assessed target and associated assets demonstrate **no critical or high-severity indicators of compromise**.

```
+-----------------------------------------------------------------------+
| SEVERITY LEVEL | ASSET / FINDING               | VULNERABILITY TYPE   |
+-----------------------------------------------------------------------+
| CRITICAL       | None Identified               | N/A                  |
| HIGH           | None Identified               | N/A                  |
| MEDIUM         | Staging Environment Exposure  | Attack Surface Risk  |
| LOW            | Public Administrative Endpoints| Information Disclosure|
+-----------------------------------------------------------------------+
```

### Medium Severity: Exposed Development & Staging Subdomains
* **Target Assets:** [staging2.ets.ac.uk](https://www.virustotal.com/gui/domain/staging2.ets.ac.uk), [staging4.ets.ac.uk](https://www.virustotal.com/gui/domain/staging4.ets.ac.uk), and [moodledev.ets.ac.uk](https://www.virustotal.com/gui/domain/moodledev.ets.ac.uk)
* **Risk Context:** Development and staging instances often contain unpatched software, relaxed security controls, active debugging modes, or legacy database backups that can be exploited by attackers to obtain initial access.

### Low Severity: Enterprise Management & Password Endpoints
* **Target Assets:** [password.ets.ac.uk](https://www.virustotal.com/gui/domain/password.ets.ac.uk), [portal.ets.ac.uk](https://www.virustotal.com/gui/domain/portal.ets.ac.uk), [enterpriseenrollment.ets.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.ets.ac.uk)
* **Risk Context:** Publicly reachable authentication endpoints invite automated password spraying, brute-force attacks, and credential stuffing.

---

## V. Undetected/Benign Observations

All inspected URLs, subdomains, and communicating files within the intelligence data returned clean verdicts.

### 1. Web Infrastructure & Academic Content URLs
All associated web paths evaluate as legitimate, clean academic resource pages:
- **Base Domain Access:** [http://ets.ac.uk/](https://www.virustotal.com/gui/url/a9491b88c619fbed2ccd94236470b5bb97c9ca3289c1497b717907ac7914de3b) (0/92) and [https://ets.ac.uk/](https://www.virustotal.com/gui/url/1dff0a597cc156c70ed3c0bf3e7650ccd20891a62fef9f33e4ebc26a25d1cf0d) (0/91).
- **Academic Degree Programs:**
  - [https://ets.ac.uk/courses/](https://www.virustotal.com/gui/url/d28f3cb176f467f8e8c5b892e859cb587acb247875de58c8a73242637a153684) (0/94)
  - [https://ets.ac.uk/courses/bachelor-of-theology/](https://www.virustotal.com/gui/url/0f5e257065f1881e039f17efcf16d867c04fbc9e5f7f9ed8c47c683afed62ee2) (0/97)
  - [https://ets.ac.uk/courses/bachelor-of-theology/?utm_source=chatgpt.com](https://www.virustotal.com/gui/url/bf2c99c9d96278a05c764868ee2a0146aba5784d4b89b6cf3e242e7eedb08918) (0/98)
  - [https://ets.ac.uk/courses/master-of-theology-research/](https://www.virustotal.com/gui/url/85d6d7460a2171fa079db9e37aad7057b5a5a0d0722a52986256ae90207bd528) (0/90)
  - [https://ets.ac.uk/courses/master-of-theology-in-missiology/](https://www.virustotal.com/gui/url/f148ec4fb4768d774321e91cfedb539e69dc2a2d40c6666e691eaba524a147a6) (0/90)
- **Institutional Information Pages:**
  - [https://ets.ac.uk/about/](https://www.virustotal.com/gui/url/040bf869123a520a7459996e3936bf5771adc4a0fff212a5e60c2940906f33f0) (0/96)
  - [https://ets.ac.uk/about/semester-dates/](https://www.virustotal.com/gui/url/27904347249fc4f3ea0c29037d5ad544fba39051fb4118d0fa89d240027660df) (0/88)
  - [https://ets.ac.uk/about/library-and-study/](https://www.virustotal.com/gui/url/a33db35e4fdacf532734c840404d375a458c601eae7899e476e976244c222b2e) (0/88)
  - [https://ets.ac.uk/death-of-professor-donald-macleod/](https://www.virustotal.com/gui/url/39236e2a9cec9e868a47ee54f854e12c3ec55ef6200b5da8d3fbaf22775ef351) (0/90)
  - [https://ets.ac.uk/admissions/tuition-fees-2021-22/](https://www.virustotal.com/gui/url/96dc79c773b33ae4d74871a19822fca6f69dac6bd55593c1fa89f3517c1ee6f2) (0/88)
  - [https://ets.ac.uk/admissions/distance-learning/](https://www.virustotal.com/gui/url/bfb031388b324e1830068d9bcf9d68ca705d0f76e4fd98aa05f90cac69f1ebbb) (0/92)

### 2. Document & Resource Integrity
- **PDF Asset:** [https://ets.ac.uk/wp-content/uploads/2020/10/ETS_Policy_on_English_Language_Entry_Requirements.pdf](https://www.virustotal.com/gui/url/c57c9491c16393c945a2eb2383c255f16c727e3b03c215c64b6e9971292d7964) (Verdict: 0/93 malicious). This document contains legitimate administrative entry policies and poses zero threat to end users.
- **URL Indicator Record:** [dd6887c0031404dc2132e32a4398c1c0a7a2539d31eda3c1eae565887dd98cc1](https://www.virustotal.com/gui/url/dd6887c0031404dc2132e32a4398c1c0a7a2539d31eda3c1eae565887dd98cc1) (Verdict: Undetected).

### 3. Subdomains and Educational Infrastructure
The following subdomains represent official academic platform infrastructure (LMS, web conferencing, application portals):
- Main Web Subdomains: [www.ets.ac.uk](https://www.virustotal.com/gui/domain/www.ets.ac.uk), [ets.ac.uk](https://www.virustotal.com/gui/domain/ets.ac.uk)
- Learning Management System (Moodle): [moodle.ets.ac.uk](https://www.virustotal.com/gui/domain/moodle.ets.ac.uk)
- Distance Learning / Video Conferencing (BigBlueButton): [bbb.ets.ac.uk](https://www.virustotal.com/gui/domain/bbb.ets.ac.uk), [bbb-production.ets.ac.uk](https://www.virustotal.com/gui/domain/bbb-production.ets.ac.uk)
- Application & Enterprise Portals: [apps.ets.ac.uk](https://www.virustotal.com/gui/domain/apps.ets.ac.uk), [portal.ets.ac.uk](https://www.virustotal.com/gui/domain/portal.ets.ac.uk), [enterpriseenrollment.ets.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.ets.ac.uk), [password.ets.ac.uk](https://www.virustotal.com/gui/domain/password.ets.ac.uk)

---

## Target (DOMAIN): [ets.ac.uk](https://www.virustotal.com/gui/domain/ets.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ets.ac.uk/](https://www.virustotal.com/gui/url/a9491b88c619fbed2ccd94236470b5bb97c9ca3289c1497b717907ac7914de3b) *(Verdict: 0/92 malicious)*
  - [https://ets.ac.uk/](https://www.virustotal.com/gui/url/1dff0a597cc156c70ed3c0bf3e7650ccd20891a62fef9f33e4ebc26a25d1cf0d) *(Verdict: 0/91 malicious)*
  - [https://ets.ac.uk/courses/bachelor-of-theology/?utm_source=chatgpt.com](https://www.virustotal.com/gui/url/bf2c99c9d96278a05c764868ee2a0146aba5784d4b89b6cf3e242e7eedb08918) *(Verdict: 0/98 malicious)*
  - [https://ets.ac.uk/courses/bachelor-of-theology/](https://www.virustotal.com/gui/url/0f5e257065f1881e039f17efcf16d867c04fbc9e5f7f9ed8c47c683afed62ee2) *(Verdict: 0/97 malicious)*
  - [https://ets.ac.uk/about/](https://www.virustotal.com/gui/url/040bf869123a520a7459996e3936bf5771adc4a0fff212a5e60c2940906f33f0) *(Verdict: 0/96 malicious)*
  - [https://ets.ac.uk/courses/](https://www.virustotal.com/gui/url/d28f3cb176f467f8e8c5b892e859cb587acb247875de58c8a73242637a153684) *(Verdict: 0/94 malicious)*
  - [https://ets.ac.uk/courses/master-of-theology-research/](https://www.virustotal.com/gui/url/85d6d7460a2171fa079db9e37aad7057b5a5a0d0722a52986256ae90207bd528) *(Verdict: 0/90 malicious)*
  - [https://ets.ac.uk/courses/master-of-theology-in-missiology/](https://www.virustotal.com/gui/url/f148ec4fb4768d774321e91cfedb539e69dc2a2d40c6666e691eaba524a147a6) *(Verdict: 0/90 malicious)*
  - [https://ets.ac.uk/death-of-professor-donald-macleod/](https://www.virustotal.com/gui/url/39236e2a9cec9e868a47ee54f854e12c3ec55ef6200b5da8d3fbaf22775ef351) *(Verdict: 0/90 malicious)*
  - [https://ets.ac.uk/admissions/tuition-fees-2021-22/](https://www.virustotal.com/gui/url/96dc79c773b33ae4d74871a19822fca6f69dac6bd55593c1fa89f3517c1ee6f2) *(Verdict: 0/88 malicious)*
  - [https://ets.ac.uk/about/semester-dates/](https://www.virustotal.com/gui/url/27904347249fc4f3ea0c29037d5ad544fba39051fb4118d0fa89d240027660df) *(Verdict: 0/88 malicious)*
  - [https://ets.ac.uk/about/library-and-study/](https://www.virustotal.com/gui/url/a33db35e4fdacf532734c840404d375a458c601eae7899e476e976244c222b2e) *(Verdict: 0/88 malicious)*
  - [dd6887c0031404dc2132e32a4398c1c0a7a2539d31eda3c1eae565887dd98cc1](https://www.virustotal.com/gui/url/dd6887c0031404dc2132e32a4398c1c0a7a2539d31eda3c1eae565887dd98cc1) *(Verdict: Undetected)*
  - [https://ets.ac.uk/admissions/distance-learning/](https://www.virustotal.com/gui/url/bfb031388b324e1830068d9bcf9d68ca705d0f76e4fd98aa05f90cac69f1ebbb) *(Verdict: 0/92 malicious)*
  - [https://ets.ac.uk/wp-content/uploads/2020/10/ETS_Policy_on_English_Language_Entry_Requirements.pdf](https://www.virustotal.com/gui/url/c57c9491c16393c945a2eb2383c255f16c727e3b03c215c64b6e9971292d7964) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.33.219](https://www.virustotal.com/gui/ip-address/104.21.33.219) *(Date: 2021-03-06)*
  - [172.67.193.27](https://www.virustotal.com/gui/ip-address/172.67.193.27) *(Date: 2020-08-12)*
  - [104.18.38.133](https://www.virustotal.com/gui/ip-address/104.18.38.133) *(Date: 2019-12-13)*
  - [104.18.39.133](https://www.virustotal.com/gui/ip-address/104.18.39.133) *(Date: 2019-12-13)*
- **Subdomains**:
  - [moodledev.ets.ac.uk](https://www.virustotal.com/gui/domain/moodledev.ets.ac.uk)
  - [staging4.ets.ac.uk](https://www.virustotal.com/gui/domain/staging4.ets.ac.uk)
  - [bbb-production.ets.ac.uk](https://www.virustotal.com/gui/domain/bbb-production.ets.ac.uk)
  - [staging2.ets.ac.uk](https://www.virustotal.com/gui/domain/staging2.ets.ac.uk)
  - [apps.ets.ac.uk](https://www.virustotal.com/gui/domain/apps.ets.ac.uk)
  - [enterpriseenrollment.ets.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.ets.ac.uk)
  - [password.ets.ac.uk](https://www.virustotal.com/gui/domain/password.ets.ac.uk)
  - [portal.ets.ac.uk](https://www.virustotal.com/gui/domain/portal.ets.ac.uk)
  - [bbb.ets.ac.uk](https://www.virustotal.com/gui/domain/bbb.ets.ac.uk)
  - [ets.ac.uk](https://www.virustotal.com/gui/domain/ets.ac.uk)
  - [www.ets.ac.uk](https://www.virustotal.com/gui/domain/www.ets.ac.uk)
  - [moodle.ets.ac.uk](https://www.virustotal.com/gui/domain/moodle.ets.ac.uk)
---