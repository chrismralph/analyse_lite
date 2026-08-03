# GTI Analysis Report
Generated on: 2026-07-31 13:02:27


## Executive AI Risk Report (Gemini)
# Threat Intelligence Risk Report: Domain Exposure Analysis for `generationpup.ac.uk`

**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Target Assessed:** [generationpup.ac.uk](https://www.virustotal.com/gui/domain/generationpup.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the primary domain [generationpup.ac.uk](https://www.virustotal.com/gui/domain/generationpup.ac.uk), an academic research domain associated with a UK-based longitudinal canine health initiative. Analysis of aggregated VirusTotal and GTI telemetry confirms that the target domain currently holds a **Clean / Undetected** status across **0/91 security vendors**, yielding an overall risk score and severity rating of **NONE**.

The domain's infrastructure comprises standard web portals, survey platforms, administrative portals, and mail-tracking subdomains. Historical resolution logs indicate hosting migration across cloud environments, including Google Cloud Platform (`35.214.x.x` range) and dedicated hosting providers. All associated URLs evaluated—including administrative endpoints such as [https://adminhub.generationpup.ac.uk/](https://www.virustotal.com/gui/url/b75a356816bed5a195d23630dec2e1d601978cc2ac078165357923cde47e283b)—return clean verdicts with zero malicious flags.

While no active malware, command-and-control (C2) communications, or malicious campaigns were identified, public-facing subdomains dedicated to administrative access ([adminhub.generationpup.ac.uk](https://www.virustotal.com/gui/domain/adminhub.generationpup.ac.uk)) and veterinary portals ([vethub.generationpup.ac.uk](https://www.virustotal.com/gui/domain/vethub.generationpup.ac.uk)) present a legitimate attack surface that warrants defensive monitoring, authentication hardening, and routine attack surface management (ASM).

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry, **no specific Threat Actors or active Cyber Crime Campaigns** are correlated with [generationpup.ac.uk](https://www.virustotal.com/gui/domain/generationpup.ac.uk) or its subdomains.

### Threat Landscape Assessment
* **Academic/Research Target Profile:** While no active threat group is linked to this specific domain, academic `.ac.uk` infrastructure is frequently targeted by opportunistic threat actors (e.g., initial access brokers, phishing actors, and credential harvesters) seeking access to institutional networks or user databases.
* **Attack Surface Vulnerability:** Subdomains such as [pms.generationpup.ac.uk](https://www.virustotal.com/gui/domain/pms.generationpup.ac.uk) (Project/Practice Management System) and [adminhub.generationpup.ac.uk](https://www.virustotal.com/gui/domain/adminhub.generationpup.ac.uk) represent high-value targets for brute-force credential stuffing and social engineering campaigns aimed at harvesting user access.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Attack Surface & Subdomain Hardening:** Ensure administrative interfaces like [adminhub.generationpup.ac.uk](https://www.virustotal.com/gui/domain/adminhub.generationpup.ac.uk) and [pms.generationpup.ac.uk](https://www.virustotal.com/gui/domain/pms.generationpup.ac.uk) are secured behind multi-factor authentication (MFA), IP whitelisting, or a Web Application Firewall (WAF).
2. **Email Tracking Infrastructure Security:** Monitor subdomains [e.generationpup.ac.uk](https://www.virustotal.com/gui/domain/e.generationpup.ac.uk) and [clicks.generationpup.ac.uk](https://www.virustotal.com/gui/domain/clicks.generationpup.ac.uk) for potential subdomain takeover or spoofing risks by validating strict SPF, DKIM, and DMARC policies.
3. **Continuous DNS & IP Monitoring:** Implement log monitoring for historical and current host IP addresses to detect potential rogue DNS changes or malicious redirection.

### Draft YARA Detection Rule
The following YARA rule is designed as a proactive hunting mechanism to detect suspicious web content, credential-harvesting pages, or unauthorized HTML/JS artifacts masquerading as administrative portals associated with [generationpup.ac.uk](https://www.virustotal.com/gui/domain/generationpup.ac.uk).

```yara
rule Hunt_Academic_Domain_Impersonation {
    meta:
        description = "Detects potential phishing or spoofing pages targeting generationpup.ac.uk infrastructure"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
        reference = "GTI Analysis - generationpup.ac.uk"

    strings:
        $domain_main = "generationpup.ac.uk" ascii wide nocase
        $sub_admin = "adminhub.generationpup.ac.uk" ascii wide nocase
        $sub_vethub = "vethub.generationpup.ac.uk" ascii wide nocase
        $form_login = "type=\"password\"" ascii wide nocase
        $phish_keyword = "login" ascii wide nocase

    condition:
        uint16(0) != 0x5A4D and
        (
            ($domain_main and $form_login) or
            ($sub_admin and $phish_keyword) or
            ($sub_vethub and $form_login)
        )
}
```

### Network Monitoring Infrastructure
Currently, **no blocklist candidates exist** as all indicators are benign. However, the following infrastructure indicators should be added to passive telemetry monitoring and SIEM allowlists/watchlists to establish standard traffic baselines:

#### Subdomain Candidates for DNS Monitoring
* [generationpup.ac.uk](https://www.virustotal.com/gui/domain/generationpup.ac.uk)
* [www.generationpup.ac.uk](https://www.virustotal.com/gui/domain/www.generationpup.ac.uk)
* [adminhub.generationpup.ac.uk](https://www.virustotal.com/gui/domain/adminhub.generationpup.ac.uk)
* [vethub.generationpup.ac.uk](https://www.virustotal.com/gui/domain/vethub.generationpup.ac.uk)
* [pms.generationpup.ac.uk](https://www.virustotal.com/gui/domain/pms.generationpup.ac.uk)
* [survey.generationpup.ac.uk](https://www.virustotal.com/gui/domain/survey.generationpup.ac.uk)
* [e.generationpup.ac.uk](https://www.virustotal.com/gui/domain/e.generationpup.ac.uk)
* [clicks.generationpup.ac.uk](https://www.virustotal.com/gui/domain/clicks.generationpup.ac.uk)

#### Network IP Address Resolution Watchlist
* [35.214.102.109](https://www.virustotal.com/gui/ip-address/35.214.102.109)
* [80.82.121.138](https://www.virustotal.com/gui/ip-address/80.82.121.138)
* [35.214.193.226](https://www.virustotal.com/gui/ip-address/35.214.193.226)
* [37.60.226.229](https://www.virustotal.com/gui/ip-address/37.60.226.229)

---

## IV. Key Threats Identified

### Malicious Files Analysis
* **Critical Severity:** None identified.
* **High Severity:** None identified.
* **Medium Severity:** None identified.
* **Low Severity:** None identified.

Zero malicious binaries, scripts, or weaponized payloads were discovered in association with [generationpup.ac.uk](https://www.virustotal.com/gui/domain/generationpup.ac.uk) during this analysis period.

---

## V. Undetected/Benign Observations

Analysis of the target dataset reveals multiple legitimate operational endpoints and historical infrastructural network connections, all of which returned completely clean engine detections.

### Evaluated URL Endpoints (All 0 Detection Flags)
* **[https://generationpup.ac.uk/](https://www.virustotal.com/gui/url/bb37beba51ceb3a74001c47abc46ba274ae212b06f45511a961d508d542516a0)** (0/94 Security Vendors) — Root HTTPS web server.
* **[http://generationpup.ac.uk/](https://www.virustotal.com/gui/url/6bd00a488f2e56adbfd0c5e0bded4e3f2acb237f6998db247b628bd93e9920a3)** (0/97 Security Vendors) — HTTP endpoint (redirects to secure layer).
* **[https://adminhub.generationpup.ac.uk/](https://www.virustotal.com/gui/url/b75a356816bed5a195d23630dec2e1d601978cc2ac078165357923cde47e283b)** (0/94 Security Vendors) — Administrative interface portal.
* **[https://generationpup.ac.uk/about/](https://www.virustotal.com/gui/url/1dbc8d48541bd63e805348e9e1bb10f14f4c6d164a66f92c7486a9f2697aa199)** (0/96 Security Vendors) — Informational page regarding study scope.
* **[https://generationpup.ac.uk/faqs/faq-for-owners/](https://www.virustotal.com/gui/url/8fc374bde20acb30d524db57973f81c36ea57a646370030c31ee84e912e0d66e)** (0/98 Security Vendors) — Static FAQ resource page.
* **[https://generationpup.ac.uk/pup-of-the-month/](https://www.virustotal.com/gui/url/6d22b90491b5b2d54b68dfd25f0912d711cd124c0b481f50aa4fc26c646c9a7c)** (0/90 Security Vendors) — Public engagement section.
* **[https://generationpup.ac.uk/results/](https://www.virustotal.com/gui/url/e077ec8ea2975af0845fef2efc2783cebcfe1d4926f739e565b6121238d425d6)** (0/88 Security Vendors) — Research publication/results dissemination section.

### Subdomain Taxonomy
The organization utilizes a logical DNS naming scheme tailored for operations, administration, and marketing outreach:
* **Core Application & Portals:** [adminhub.generationpup.ac.uk](https://www.virustotal.com/gui/domain/adminhub.generationpup.ac.uk), [vethub.generationpup.ac.uk](https://www.virustotal.com/gui/domain/vethub.generationpup.ac.uk), and [pms.generationpup.ac.uk](https://www.virustotal.com/gui/domain/pms.generationpup.ac.uk) cater to backend administration, veterinary user access, and management system integrations.
* **Data Collection & User Interaction:** [survey.generationpup.ac.uk](https://www.virustotal.com/gui/domain/survey.generationpup.ac.uk) handles longitudinal survey data intake.
* **Email & Telemetry Tracking:** [e.generationpup.ac.uk](https://www.virustotal.com/gui/domain/e.generationpup.ac.uk) and [clicks.generationpup.ac.uk](https://www.virustotal.com/gui/domain/clicks.generationpup.ac.uk) host outbound marketing and link-redirection analytics.

### Historical IP Resolutions
Domain resolution logs show hosting transitions across secure external providers over time:
* **[35.214.102.109](https://www.virustotal.com/gui/ip-address/35.214.102.109)** (Observed: 2023-12-24) — Google Cloud Infrastructure (europe-west2, UK).
* **[80.82.121.138](https://www.virustotal.com/gui/ip-address/80.82.121.138)** (Observed: 2022-02-23) — Dedicated web host provider.
* **[35.214.193.226](https://www.virustotal.com/gui/ip-address/35.214.193.226)** (Observed: 2020-03-25) — Google Cloud Infrastructure.
* **[37.60.226.229](https://www.virustotal.com/gui/ip-address/37.60.226.229)** (Observed: 2019-11-26) — Historical hosting provider.

### Conclusion
The target domain [generationpup.ac.uk](https://www.virustotal.com/gui/domain/generationpup.ac.uk) presents **no immediate threat** and shows no evidence of security compromise or malicious misuse. Security personnel are advised to maintain standard security hygiene and automated domain monitoring to preserve its current security posture.

---

## Target (DOMAIN): [generationpup.ac.uk](https://www.virustotal.com/gui/domain/generationpup.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://adminhub.generationpup.ac.uk/](https://www.virustotal.com/gui/url/b75a356816bed5a195d23630dec2e1d601978cc2ac078165357923cde47e283b) *(Verdict: 0/94 malicious)*
  - [https://generationpup.ac.uk/faqs/faq-for-owners/](https://www.virustotal.com/gui/url/8fc374bde20acb30d524db57973f81c36ea57a646370030c31ee84e912e0d66e) *(Verdict: 0/98 malicious)*
  - [http://generationpup.ac.uk/](https://www.virustotal.com/gui/url/6bd00a488f2e56adbfd0c5e0bded4e3f2acb237f6998db247b628bd93e9920a3) *(Verdict: 0/97 malicious)*
  - [https://generationpup.ac.uk/about/](https://www.virustotal.com/gui/url/1dbc8d48541bd63e805348e9e1bb10f14f4c6d164a66f92c7486a9f2697aa199) *(Verdict: 0/96 malicious)*
  - [https://generationpup.ac.uk/](https://www.virustotal.com/gui/url/bb37beba51ceb3a74001c47abc46ba274ae212b06f45511a961d508d542516a0) *(Verdict: 0/94 malicious)*
  - [https://generationpup.ac.uk/pup-of-the-month/](https://www.virustotal.com/gui/url/6d22b90491b5b2d54b68dfd25f0912d711cd124c0b481f50aa4fc26c646c9a7c) *(Verdict: 0/90 malicious)*
  - [https://generationpup.ac.uk/results/](https://www.virustotal.com/gui/url/e077ec8ea2975af0845fef2efc2783cebcfe1d4926f739e565b6121238d425d6) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.102.109](https://www.virustotal.com/gui/ip-address/35.214.102.109) *(Date: 2023-12-24)*
  - [80.82.121.138](https://www.virustotal.com/gui/ip-address/80.82.121.138) *(Date: 2022-02-23)*
  - [35.214.193.226](https://www.virustotal.com/gui/ip-address/35.214.193.226) *(Date: 2020-03-25)*
  - [37.60.226.229](https://www.virustotal.com/gui/ip-address/37.60.226.229) *(Date: 2019-11-26)*
- **Subdomains**:
  - [vethub.generationpup.ac.uk](https://www.virustotal.com/gui/domain/vethub.generationpup.ac.uk)
  - [pms.generationpup.ac.uk](https://www.virustotal.com/gui/domain/pms.generationpup.ac.uk)
  - [adminhub.generationpup.ac.uk](https://www.virustotal.com/gui/domain/adminhub.generationpup.ac.uk)
  - [generationpup.ac.uk](https://www.virustotal.com/gui/domain/generationpup.ac.uk)
  - [e.generationpup.ac.uk](https://www.virustotal.com/gui/domain/e.generationpup.ac.uk)
  - [clicks.generationpup.ac.uk](https://www.virustotal.com/gui/domain/clicks.generationpup.ac.uk)
  - [www.generationpup.ac.uk](https://www.virustotal.com/gui/domain/www.generationpup.ac.uk)
  - [survey.generationpup.ac.uk](https://www.virustotal.com/gui/domain/survey.generationpup.ac.uk)
---