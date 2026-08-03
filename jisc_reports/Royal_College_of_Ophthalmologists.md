# GTI Analysis Report
Generated on: 2026-07-31 13:30:36


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `rcophth.ac.uk`

**Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Target Resource:** [rcophth.ac.uk](https://www.virustotal.com/gui/domain/rcophth.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was performed on [rcophth.ac.uk](https://www.virustotal.com/gui/domain/rcophth.ac.uk), the primary web domain for the Royal College of Ophthalmologists. Based on aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI), the domain currently presents a **NONE / CLEAN** severity risk score. Out of 91 security vendors, **0 vendors flagged the domain as malicious or suspicious**.

Key findings from the structural and behavioral telemetry analysis include:
- **Clean Reputation:** The target root domain [rcophth.ac.uk](https://www.virustotal.com/gui/domain/rcophth.ac.uk) and all analyzed sub-resources show zero security vendor detections across all evaluated URLs and hosted files.
- **Enterprise Infrastructure:** Host resolutions indicate standard multi-cloud and content delivery network (CDN) utilization, shifting over time across Cloudflare, Google Cloud Platform (GCP), and distinct hosting providers.
- **Subdomain Attack Surface:** A total of 15 subdomains were identified. Legacy protocols (such as [ftp.rcophth.ac.uk](https://www.virustotal.com/gui/domain/ftp.rcophth.ac.uk) and [sip.rcophth.ac.uk](https://www.virustotal.com/gui/domain/sip.rcophth.ac.uk)) and authentication/SSO endpoints ([sso.rcophth.ac.uk](https://www.virustotal.com/gui/domain/sso.rcophth.ac.uk), [devsso.rcophth.ac.uk](https://www.virustotal.com/gui/domain/devsso.rcophth.ac.uk)) represent standard operational surface area requiring continuous monitoring against opportunistic credential harvesting or service exposure.
- **Associated File Analysis:** Evaluated PDF documents linked to the infrastructure—including [(Oxford Speciality Training_Revision Texts) Sohaib R. Rufai - MCQs for FRCOphth Part 1-Oxford University Press (2023).pdf (89976639df64...)](https://www.virustotal.com/gui/file/89976639df6457d69eb8fc545f6193dd354f5b5f895153c37605fa04f981d96f) and [/u/docs/20/frklmkrjac/NOD%20AMD%20Audit%20Full%20Annual%20Report%202023.pdf (db10e6dd2484...)](https://www.virustotal.com/gui/file/db10e6dd2484eb6d0a685c2a0ba84b2da951f8f1fc90951a382f3bfb2e3dcef0)—were confirmed benign (0/74 detections).

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry, **no explicit Threat Actor groups or active malicious Campaigns** (e.g., Advanced Persistent Threats, Ransomware-as-a-Service operations, or targeted Phishing campaigns) have been attributed to or observed leveraging [rcophth.ac.uk](https://www.virustotal.com/gui/domain/rcophth.ac.uk). 

### Vulnerability & Exploitation Context
While no active campaigns are observed, academic and medical institution domains are frequently targeted by threat actors for:
1. **Watering Hole Attacks:** Compromising legitimate educational/medical portals to host malicious payloads or redirect traffic.
2. **Credential Phishing:** Targeting single sign-on endpoints such as [sso.rcophth.ac.uk](https://www.virustotal.com/gui/domain/sso.rcophth.ac.uk) or development SSO portals like [devsso.rcophth.ac.uk](https://www.virustotal.com/gui/domain/devsso.rcophth.ac.uk).
3. **Subdomain Hijacking:** Monitoring inactive or legacy subdomains such as [wap.rcophth.ac.uk](https://www.virustotal.com/gui/domain/wap.rcophth.ac.uk) or [ftp.rcophth.ac.uk](https://www.virustotal.com/gui/domain/ftp.rcophth.ac.uk) for DNS misconfigurations.

Continuous threat monitoring is recommended to ensure these legitimate assets are not co-opted in future campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Subdomain Hardening and Hygiene:**
   - Audit authentication portals, specifically [sso.rcophth.ac.uk](https://www.virustotal.com/gui/domain/sso.rcophth.ac.uk) and [devsso.rcophth.ac.uk](https://www.virustotal.com/gui/domain/devsso.rcophth.ac.uk), ensuring Multi-Factor Authentication (MFA) is strictly enforced and development environments are restricted via IP whitelisting or VPN access.
   - decommission or securely restrict legacy endpoints such as [ftp.rcophth.ac.uk](https://www.virustotal.com/gui/domain/ftp.rcophth.ac.uk), [sip.rcophth.ac.uk](https://www.virustotal.com/gui/domain/sip.rcophth.ac.uk), and [wap.rcophth.ac.uk](https://www.virustotal.com/gui/domain/wap.rcophth.ac.uk) if no longer operationally required.

2. **DNS & E-Mail Authentication:**
   - Verify robust SPF, DKIM, and strict DMARC (`p=reject`) policies across [rcophth.ac.uk](https://www.virustotal.com/gui/domain/rcophth.ac.uk) to prevent threat actors from spoofing the university's domain in spear-phishing campaigns.

3. **Proactive File Integrity & Document Inspection:**
   - Deploy YARA rules to continuously monitor uploaded PDF documents for malicious embedded objects (JavaScript, OpenAction launching, or external payload fetching).

### Detection Rules (YARA)

The following hunting YARA rule is designed for Endpoint Detection and Response (EDR) or Mail Gateway platforms to detect suspicious embedded PDF objects or malicious URI hooks inside documents associated with academic/medical publication assets:

```yara
rule Hunt_Suspicious_PDF_Weaponization {
    meta:
        description = "Detects potentially weaponized PDF files containing auto-execution actions or suspicious JavaScript streams"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "rcophth.ac.uk Telemetry Analysis"
    strings:
        $pdf_magic = { 25 50 44 46 } // %PDF
        $js_action1 = "/JavaScript" ascii case_insensitive
        $js_action2 = "/JS" ascii case_insensitive
        $launch_act = "/Launch" ascii case_insensitive
        $open_action = "/OpenAction" ascii case_insensitive
        $uri_action = "/URI" ascii case_insensitive
    condition:
        $pdf_magic at 0 and
        ($open_action or $launch_act) and
        ($js_action1 or $js_action2 or $uri_action)
}
```

### Network Blocklist Candidates

Because zero malicious infrastructure was detected in this dataset, **no active network blocklisting is recommended** for the infrastructure of [rcophth.ac.uk](https://www.virustotal.com/gui/domain/rcophth.ac.uk) at this time. Blocking these IPs or domains would cause operational disruption to legitimate academic workflows. 

For awareness and operational monitoring, the associated historical IP resolutions and subdomains are cataloged below:

#### Host IPs (For Monitoring / Allowlisting Validation):
- [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20)
- [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21)
- [34.89.21.57](https://www.virustotal.com/gui/ip-address/34.89.21.57)
- [34.147.168.147](https://www.virustotal.com/gui/ip-address/34.147.168.147)
- [35.242.142.110](https://www.virustotal.com/gui/ip-address/35.242.142.110)
- [35.242.183.249](https://www.virustotal.com/gui/ip-address/35.242.183.249)
- [104.21.77.51](https://www.virustotal.com/gui/ip-address/104.21.77.51)
- [172.67.204.167](https://www.virustotal.com/gui/ip-address/172.67.204.167)
- [104.27.152.89](https://www.virustotal.com/gui/ip-address/104.27.152.89)
- [104.27.153.89](https://www.virustotal.com/gui/ip-address/104.27.153.89)
- [104.25.89.102](https://www.virustotal.com/gui/ip-address/104.25.89.102)
- [104.25.90.102](https://www.virustotal.com/gui/ip-address/104.25.90.102)
- [108.162.207.96](https://www.virustotal.com/gui/ip-address/108.162.207.96)
- [141.101.124.96](https://www.virustotal.com/gui/ip-address/141.101.124.96)
- [185.65.40.23](https://www.virustotal.com/gui/ip-address/185.65.40.23)

---

## IV. Key Threats Identified

### Malicious File Analysis by Severity

Analysis of the provided GTI telemetry reveals **no malicious files** associated with the target infrastructure. 

| Severity Level | Threat Count | Description |
| :--- | :--- | :--- |
| **CRITICAL** | 0 | No critical threats identified |
| **HIGH** | 0 | No high severity threats identified |
| **MEDIUM** | 0 | No medium severity threats identified |
| **LOW** | 0 | No low severity threats identified |

All files communicating with or originating from [rcophth.ac.uk](https://www.virustotal.com/gui/domain/rcophth.ac.uk) yielded 0 vendor detections across all scanning engines.

---

## V. Undetected/Benign Observations

### 1. Evaluated Communicating Files
The following files were identified in the telemetry communicating with [rcophth.ac.uk](https://www.virustotal.com/gui/domain/rcophth.ac.uk). Detailed inspection confirms both documents are standard, legitimate PDF files relating to medical literature and national audit reports:

- **[(Oxford Speciality Training_Revision Texts) Sohaib R. Rufai - MCQs for FRCOphth Part 1-Oxford University Press (2023).pdf (89976639df64...)](https://www.virustotal.com/gui/file/89976639df6457d69eb8fc545f6193dd354f5b5f895153c37605fa04f981d96f)**
  - **Verdict:** Clean (0/74 security vendor detections)
  - **Type:** PDF Document
  - **Purpose:** Academic examination preparation text for ophthalmology fellowship qualifications.

- **[/u/docs/20/frklmkrjac/NOD%20AMD%20Audit%20Full%20Annual%20Report%202023.pdf (db10e6dd2484...)](https://www.virustotal.com/gui/file/db10e6dd2484eb6d0a685c2a0ba84b2da951f8f1fc90951a382f3bfb2e3dcef0)**
  - **Verdict:** Clean (0/74 security vendor detections)
  - **Type:** PDF Document
  - **Purpose:** National Ophthalmology Database (NOD) Age-related Macular Degeneration (AMD) annual audit report.

### 2. Associated Web URLs
All requested URLs evaluated within the environment returned clean verdicts across up to 98 engine checks:
- [https://rcophth.ac.uk/](https://www.virustotal.com/gui/url/4a552f66c84a040d1f61d94e64c40adf4d1a548624cdd3860ebdb7691e33be08) *(0/92 malicious)*
- [https://inspire.rcophth.ac.uk/](https://www.virustotal.com/gui/url/9e1b0b11487311f233f13a4a3d52cd526c15b9fcee40fb0ed98698033c34e865) *(0/92 malicious)*
- [http://curriculum2024.rcophth.ac.uk/](https://www.virustotal.com/gui/url/74559b4e65acc9312cb0e1b090b41e6e873c51ba09281326c86d75562f47ec92) *(0/92 malicious)*
- [https://www.rcophth.ac.uk/](https://www.virustotal.com/gui/url/53e916152fe30aac344e588c6d1f69e6d8b906303f560eb52ba579a0fbb76130) *(0/92 malicious)*
- [https://curriculum.rcophth.ac.uk/](https://www.virustotal.com/gui/url/19481943ad002a9599cf0e9d65ba2558b263f39fad97e3b9783a689eb7953ce0) *(0/92 malicious)*
- [http://www.rcophth.ac.uk/](https://www.virustotal.com/gui/url/6fe6976d46882b86f13dc3f6f32637742bf6c04944f605857a840bcb304fa07d) *(0/92 malicious)*
- [https://shop.rcophth.ac.uk/](https://www.virustotal.com/gui/url/41cf0cb825effb0c5566d79be82351a9aa10e679a6f1187c49c25daf4c37efc6) *(0/92 malicious)*
- [http://rcophth.ac.uk/](https://www.virustotal.com/gui/url/0c5a5bd6f746f7dc092ff3dc3840a1d65ffb6220be297ed81ded89858487dfc2) *(0/92 malicious)*
- [https://rcophth.ac.uk/our-work/the-strategy](https://www.virustotal.com/gui/url/92abcabcd63382aadee73c740159e3630b48d7f17253136712f2e2ca6d517527) *(0/97 malicious)*
- [https://ihub.rcophth.ac.uk/](https://www.virustotal.com/gui/url/f4674864dbd410715c4fe5d85924b82b2f89c107a948c7e2e8f48765b8983257) *(0/98 malicious)*
- [http://inspire.rcophth.ac.uk/](https://www.virustotal.com/gui/url/aa58a467879ce140b37e72a402fd9a938e23a512623202485a79347dab1cd61c) *(0/98 malicious)*
- [77aa1b9262d742c0f1dd70361c781dee624a35e6fa3897bb8160759985e3745c](https://www.virustotal.com/gui/url/77aa1b9262d742c0f1dd70361c781dee624a35e6fa3897bb8160759985e3745c) *(Undetected)*
- [e2005f16ccdbc665df356deec6465b8753e5f3d80c767d07eb8826ad006fa368](https://www.virustotal.com/gui/url/e2005f16ccdbc665df356deec6465b8753e5f3d80c767d07eb8826ad006fa368) *(Undetected)*

### 3. Subdomain Enumeration Analysis
The following 15 active subdomains serve operational functions for the institution (curriculum hosting, document management, e-commerce, single sign-on):
- [myaccount.rcophth.ac.uk](https://www.virustotal.com/gui/domain/myaccount.rcophth.ac.uk)
- [devsso.rcophth.ac.uk](https://www.virustotal.com/gui/domain/devsso.rcophth.ac.uk)
- [shop.rcophth.ac.uk](https://www.virustotal.com/gui/domain/shop.rcophth.ac.uk)
- [dms.rcophth.ac.uk](https://www.virustotal.com/gui/domain/dms.rcophth.ac.uk)
- [url9704.rcophth.ac.uk](https://www.virustotal.com/gui/domain/url9704.rcophth.ac.uk)
- [feedback.rcophth.ac.uk](https://www.virustotal.com/gui/domain/feedback.rcophth.ac.uk)
- [sso.rcophth.ac.uk](https://www.virustotal.com/gui/domain/sso.rcophth.ac.uk)
- [eyeconnect.rcophth.ac.uk](https://www.virustotal.com/gui/domain/eyeconnect.rcophth.ac.uk)
- [curriculum2024.rcophth.ac.uk](https://www.virustotal.com/gui/domain/curriculum2024.rcophth.ac.uk)
- [inspire.rcophth.ac.uk](https://www.virustotal.com/gui/domain/inspire.rcophth.ac.uk)
- [wap.rcophth.ac.uk](https://www.virustotal.com/gui/domain/wap.rcophth.ac.uk)
- [enlighten.rcophth.ac.uk](https://www.virustotal.com/gui/domain/enlighten.rcophth.ac.uk)
- [e-news.rcophth.ac.uk](https://www.virustotal.com/gui/domain/e-news.rcophth.ac.uk)
- [ftp.rcophth.ac.uk](https://www.virustotal.com/gui/domain/ftp.rcophth.ac.uk)
- [sip.rcophth.ac.uk](https://www.virustotal.com/gui/domain/sip.rcophth.ac.uk)

**Conclusion:** The infrastructure of [rcophth.ac.uk](https://www.virustotal.com/gui/domain/rcophth.ac.uk) is benign and well-maintained based on available VirusTotal/GTI intelligence. Standard defensive hygiene (MFA, attack surface monitoring, and PDF payload scanning) should be maintained to preserve asset integrity.

---

## Target (DOMAIN): [rcophth.ac.uk](https://www.virustotal.com/gui/domain/rcophth.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://rcophth.ac.uk/](https://www.virustotal.com/gui/url/4a552f66c84a040d1f61d94e64c40adf4d1a548624cdd3860ebdb7691e33be08) *(Verdict: 0/92 malicious)*
  - [https://inspire.rcophth.ac.uk/](https://www.virustotal.com/gui/url/9e1b0b11487311f233f13a4a3d52cd526c15b9fcee40fb0ed98698033c34e865) *(Verdict: 0/92 malicious)*
  - [http://curriculum2024.rcophth.ac.uk/](https://www.virustotal.com/gui/url/74559b4e65acc9312cb0e1b090b41e6e873c51ba09281326c86d75562f47ec92) *(Verdict: 0/92 malicious)*
  - [https://www.rcophth.ac.uk/](https://www.virustotal.com/gui/url/53e916152fe30aac344e588c6d1f69e6d8b906303f560eb52ba579a0fbb76130) *(Verdict: 0/92 malicious)*
  - [https://curriculum.rcophth.ac.uk/](https://www.virustotal.com/gui/url/19481943ad002a9599cf0e9d65ba2558b263f39fad97e3b9783a689eb7953ce0) *(Verdict: 0/92 malicious)*
  - [http://www.rcophth.ac.uk/](https://www.virustotal.com/gui/url/6fe6976d46882b86f13dc3f6f32637742bf6c04944f605857a840bcb304fa07d) *(Verdict: 0/92 malicious)*
  - [https://shop.rcophth.ac.uk/](https://www.virustotal.com/gui/url/41cf0cb825effb0c5566d79be82351a9aa10e679a6f1187c49c25daf4c37efc6) *(Verdict: 0/92 malicious)*
  - [http://rcophth.ac.uk/](https://www.virustotal.com/gui/url/0c5a5bd6f746f7dc092ff3dc3840a1d65ffb6220be297ed81ded89858487dfc2) *(Verdict: 0/92 malicious)*
  - [https://rcophth.ac.uk/our-work/the-strategy](https://www.virustotal.com/gui/url/92abcabcd63382aadee73c740159e3630b48d7f17253136712f2e2ca6d517527) *(Verdict: 0/97 malicious)*
  - [https://ihub.rcophth.ac.uk/](https://www.virustotal.com/gui/url/f4674864dbd410715c4fe5d85924b82b2f89c107a948c7e2e8f48765b8983257) *(Verdict: 0/98 malicious)*
  - [http://inspire.rcophth.ac.uk/](https://www.virustotal.com/gui/url/aa58a467879ce140b37e72a402fd9a938e23a512623202485a79347dab1cd61c) *(Verdict: 0/98 malicious)*
  - [77aa1b9262d742c0f1dd70361c781dee624a35e6fa3897bb8160759985e3745c](https://www.virustotal.com/gui/url/77aa1b9262d742c0f1dd70361c781dee624a35e6fa3897bb8160759985e3745c) *(Verdict: Undetected)*
  - [e2005f16ccdbc665df356deec6465b8753e5f3d80c767d07eb8826ad006fa368](https://www.virustotal.com/gui/url/e2005f16ccdbc665df356deec6465b8753e5f3d80c767d07eb8826ad006fa368) *(Verdict: Undetected)*
- **Communicating Malicious Files**:
  - [(Oxford Speciality Training_Revision Texts) Sohaib R. Rufai - MCQs for FRCOphth Part 1-Oxford University Press (2023).pdf (89976639df64...)](https://www.virustotal.com/gui/file/89976639df6457d69eb8fc545f6193dd354f5b5f895153c37605fa04f981d96f) *(Verdict: 0/74 malicious)*
  - [/u/docs/20/frklmkrjac/NOD%20AMD%20Audit%20Full%20Annual%20Report%202023.pdf (db10e6dd2484...)](https://www.virustotal.com/gui/file/db10e6dd2484eb6d0a685c2a0ba84b2da951f8f1fc90951a382f3bfb2e3dcef0) *(Verdict: 0/74 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20) *(Date: 2024-11-22)*
  - [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21) *(Date: 2024-11-22)*
  - [34.89.21.57](https://www.virustotal.com/gui/ip-address/34.89.21.57) *(Date: 2024-04-03)*
  - [34.147.168.147](https://www.virustotal.com/gui/ip-address/34.147.168.147) *(Date: 2024-04-01)*
  - [35.242.142.110](https://www.virustotal.com/gui/ip-address/35.242.142.110) *(Date: 2023-12-05)*
  - [35.242.183.249](https://www.virustotal.com/gui/ip-address/35.242.183.249) *(Date: 2021-12-07)*
  - [104.21.77.51](https://www.virustotal.com/gui/ip-address/104.21.77.51) *(Date: 2021-02-17)*
  - [172.67.204.167](https://www.virustotal.com/gui/ip-address/172.67.204.167) *(Date: 2020-06-21)*
  - [104.27.152.89](https://www.virustotal.com/gui/ip-address/104.27.152.89) *(Date: 2019-11-22)*
  - [104.27.153.89](https://www.virustotal.com/gui/ip-address/104.27.153.89) *(Date: 2019-11-22)*
  - [104.25.89.102](https://www.virustotal.com/gui/ip-address/104.25.89.102) *(Date: 2019-11-04)*
  - [104.25.90.102](https://www.virustotal.com/gui/ip-address/104.25.90.102) *(Date: 2019-11-04)*
  - [108.162.207.96](https://www.virustotal.com/gui/ip-address/108.162.207.96) *(Date: 2016-04-30)*
  - [141.101.124.96](https://www.virustotal.com/gui/ip-address/141.101.124.96) *(Date: 2016-04-27)*
  - [185.65.40.23](https://www.virustotal.com/gui/ip-address/185.65.40.23) *(Date: 2015-06-29)*
- **Subdomains**:
  - [myaccount.rcophth.ac.uk](https://www.virustotal.com/gui/domain/myaccount.rcophth.ac.uk)
  - [devsso.rcophth.ac.uk](https://www.virustotal.com/gui/domain/devsso.rcophth.ac.uk)
  - [shop.rcophth.ac.uk](https://www.virustotal.com/gui/domain/shop.rcophth.ac.uk)
  - [dms.rcophth.ac.uk](https://www.virustotal.com/gui/domain/dms.rcophth.ac.uk)
  - [url9704.rcophth.ac.uk](https://www.virustotal.com/gui/domain/url9704.rcophth.ac.uk)
  - [feedback.rcophth.ac.uk](https://www.virustotal.com/gui/domain/feedback.rcophth.ac.uk)
  - [sso.rcophth.ac.uk](https://www.virustotal.com/gui/domain/sso.rcophth.ac.uk)
  - [eyeconnect.rcophth.ac.uk](https://www.virustotal.com/gui/domain/eyeconnect.rcophth.ac.uk)
  - [curriculum2024.rcophth.ac.uk](https://www.virustotal.com/gui/domain/curriculum2024.rcophth.ac.uk)
  - [inspire.rcophth.ac.uk](https://www.virustotal.com/gui/domain/inspire.rcophth.ac.uk)
  - [wap.rcophth.ac.uk](https://www.virustotal.com/gui/domain/wap.rcophth.ac.uk)
  - [enlighten.rcophth.ac.uk](https://www.virustotal.com/gui/domain/enlighten.rcophth.ac.uk)
  - [e-news.rcophth.ac.uk](https://www.virustotal.com/gui/domain/e-news.rcophth.ac.uk)
  - [ftp.rcophth.ac.uk](https://www.virustotal.com/gui/domain/ftp.rcophth.ac.uk)
  - [sip.rcophth.ac.uk](https://www.virustotal.com/gui/domain/sip.rcophth.ac.uk)
---