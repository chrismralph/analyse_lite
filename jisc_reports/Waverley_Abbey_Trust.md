# GTI Analysis Report
Generated on: 2026-07-31 13:48:59


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Infrastructure Analysis

**Target Domain:** [waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/waverleyabbeycollege.ac.uk)  
**Assessment Date:** July 31, 2026  
**Verdict:** UNDETECTED (0/91 Vendors Flagged)  
**Overall Risk Assessment:** LOW / INFORMATIONAL (Attack Surface Hygiene Required)

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted for the domain [waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/waverleyabbeycollege.ac.uk), representing an educational institution in the United Kingdom. Aggregated telemetry from VirusTotal/GTI indicates an overall **UNDETECTED** verdict with a **NONE** threat severity classification across 91 security vendors.

Key findings from the structural analysis of the domain's digital footprint include:
1. **Clean Reputation**: Neither the apex domain [waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/waverleyabbeycollege.ac.uk) nor its primary associated endpoints—such as [https://students.waverleyabbeycollege.ac.uk/](https://www.virustotal.com/gui/url/4d6c8124b27bdfb766cd039c36d7bb0f4f4b2337f1dba3dfcdda7f1e925448f4), [https://www.waverleyabbeycollege.ac.uk/](https://www.virustotal.com/gui/url/a020e932ecffc1e353e082dbeef62251260a520386dca89747da0cef172deb71), [https://portal.waverleyabbeycollege.ac.uk/](https://www.virustotal.com/gui/url/461f1eebb1b8c98cb8a5adc1901d55478123a0cc0e62a88ccf1b94d5f45889ce), [http://www.waverleyabbeycollege.ac.uk/](https://www.virustotal.com/gui/url/0062aac3f3780e9544e01fc7a87224ee63db86bbce0f44f6d6c1408c40a13356), [http://waverleyabbeycollege.ac.uk/](https://www.virustotal.com/gui/url/23ed257f2a872fa45b7e9b8a5d37088b0232058cb4ff2d620322bb2e9e9002ea), and [https://waverleyabbeycollege.ac.uk/application-form/](https://www.virustotal.com/gui/url/f7bd108a31962f599c8a6cc3bcfd6a2ba9d89aeb74c60c1c226cf2c6f3a9eb0e)—exhibit malicious behavior or vendor detections.
2. **Infrastructure Evolution**: Historical IP resolutions demonstrate host transitions spanning standard cloud hosting providers and web application firewalls (WAF), including Google Cloud Platform (GCP), Squarespace, Sucuri Cloudproxy, and Media Temple.
3. **Attack Surface Exposure**: Analysis of 15 enumerated subdomains revealed active development and administrative environments—such as [staging2.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/staging2.waverleyabbeycollege.ac.uk), [staging6.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/staging6.waverleyabbeycollege.ac.uk), [cdms.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/cdms.waverleyabbeycollege.ac.uk), and [cdmsv2.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/cdmsv2.waverleyabbeycollege.ac.uk). While currently benign, unmonitored staging environments represent potential threat vector exposures for credential harvesting or exploitation.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry, **no active Threat Actors or specific Cyber Attack Campaigns** are currently linked to [waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/waverleyabbeycollege.ac.uk) or its subdomains.

### Threat Context & Sector Profile
While no specific adversary attribution exists within this dataset, academic and higher education environments (`.ac.uk` domains) remain prime targets for:
* **Initial Access Brokers (IABs)**: Targeting public portals like [portal.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/portal.waverleyabbeycollege.ac.uk) and [students.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/students.waverleyabbeycollege.ac.uk) via credential harvesting campaigns.
* **Opportunistic Phishing**: Exploiting mail services such as [webmail.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.waverleyabbeycollege.ac.uk) and [smtp.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/smtp.waverleyabbeycollege.ac.uk).
* **Supply Chain/Staging Exploitation**: Leveraging exposed non-production servers like [staging2.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/staging2.waverleyabbeycollege.ac.uk) and [staging6.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/staging6.waverleyabbeycollege.ac.uk) as staging grounds if left unpatched or improperly configured.

---

## III. Actionable Summary

### Remediation & Risk Mitigation Steps (Prioritized)

1. **Staging Environment Decommissioning / Isolation (High Priority)**:
   * Restrict access to development subdomains—specifically [staging2.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/staging2.waverleyabbeycollege.ac.uk) and [staging6.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/staging6.waverleyabbeycollege.ac.uk)—via IP Whitelisting, VPN requirements, or HTTP Authentication.
2. **Authentication Portal Protection**:
   * Enforce Multi-Factor Authentication (MFA) across user-facing portals including [portal.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/portal.waverleyabbeycollege.ac.uk), [students.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/students.waverleyabbeycollege.ac.uk), and [apply.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/apply.waverleyabbeycollege.ac.uk).
3. **Email Infrastructure Hardening**:
   * Ensure robust SPF, DKIM, and DMARC (`p=reject`) policies are enforced for domains pointing to email endpoints like [smtp.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/smtp.waverleyabbeycollege.ac.uk), [autodiscover.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.waverleyabbeycollege.ac.uk), and [webmail.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.waverleyabbeycollege.ac.uk) to prevent domain spoofing.
4. **Historical Infrastructure Audit**:
   * Audit legacy IP resolutions (e.g., [216.70.123.139](https://www.virustotal.com/gui/ip-address/216.70.123.139), [35.214.84.59](https://www.virustotal.com/gui/ip-address/35.214.84.59)) to confirm DNS records are purged and no dangling CNAME/A records exist that could lead to Subdomain Takeover (STO).

---

### Detection Artifacts & YARA Rule

To protect organizational assets against potential phishing kits or malware masquerading as login pages for [waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/waverleyabbeycollege.ac.uk), the following threat monitoring YARA rule has been crafted:

```yara
rule Phish_Impersonation_WaverleyAbbeyCollege
{
    meta:
        description = "Detects phishing landing pages and artifacts targeting Waverley Abbey College portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "waverleyabbeycollege.ac.uk"

    strings:
        $brand_name = "Waverley Abbey College" nocase
        $domain = "waverleyabbeycollege.ac.uk" nocase
        $subdomain1 = "portal.waverleyabbeycollege.ac.uk" nocase
        $subdomain2 = "students.waverleyabbeycollege.ac.uk" nocase
        $login_field1 = "type=\"password\"" nocase
        $login_field2 = "name=\"login\"" nocase

    condition:
        uint16(0) == 0x213C or uint16(0) == 0x3C21 or uint16(0) == 0x3C21 or uint16(0) == 0x2121 or
        ( ($brand_name or $domain) and any of ($subdomain*) and any of ($login_field*) )
}
```

---

### Network Observables & Indicators

Below is the monitoring summary for network infrastructure linked to [waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/waverleyabbeycollege.ac.uk). Note that these indicators currently reflect valid institutional or cloud hosting infrastructure and should be monitored for anomalies rather than aggressively blocked in operational environments.

#### Domains / Subdomains for Threat Monitoring & Auditing:
* [waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/waverleyabbeycollege.ac.uk)
* [cdms.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/cdms.waverleyabbeycollege.ac.uk)
* [cdmsv2.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/cdmsv2.waverleyabbeycollege.ac.uk)
* [openday.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/openday.waverleyabbeycollege.ac.uk)
* [portal.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/portal.waverleyabbeycollege.ac.uk)
* [apply.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/apply.waverleyabbeycollege.ac.uk)
* [staging6.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/staging6.waverleyabbeycollege.ac.uk)
* [vopenday.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/vopenday.waverleyabbeycollege.ac.uk)
* [counsellors.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/counsellors.waverleyabbeycollege.ac.uk)
* [journal.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/journal.waverleyabbeycollege.ac.uk)
* [autodiscover.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.waverleyabbeycollege.ac.uk)
* [ns.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/ns.waverleyabbeycollege.ac.uk)
* [staging2.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/staging2.waverleyabbeycollege.ac.uk)
* [smtp.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/smtp.waverleyabbeycollege.ac.uk)
* [webmail.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.waverleyabbeycollege.ac.uk)
* [students.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/students.waverleyabbeycollege.ac.uk)

#### IP Resolution Observables:
* [35.214.103.105](https://www.virustotal.com/gui/ip-address/35.214.103.105) (Google Cloud Platform - Recorded Dec 2023)
* [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145) (Squarespace - Recorded Nov 2021)
* [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145) (Squarespace - Recorded Nov 2021)
* [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) (Squarespace - Recorded Nov 2021)
* [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144) (Squarespace - Recorded Nov 2021)
* [35.214.84.59](https://www.virustotal.com/gui/ip-address/35.214.84.59) (Google Cloud Platform - Recorded Oct 2020)
* [192.124.249.111](https://www.virustotal.com/gui/ip-address/192.124.249.111) (Sucuri Cloudproxy - Recorded Aug 2020)
* [216.70.123.139](https://www.virustotal.com/gui/ip-address/216.70.123.139) (Media Temple / GoDaddy - Recorded Aug 2019)

---

## IV. Key Threats Identified

No active malicious files, payloads, or ransomware hashes were detected directly within this dataset. Analysis categorizes findings based on exposure severity and asset vulnerability potential.

```
+-------------------------------------------------------------------------+
|                      RISK SEVERITY CLASSIFICATION                        |
+--------------------------+----------------------------------------------+
| Critical / High Severity | None Identified (0 File Detections)          |
+--------------------------+----------------------------------------------+
| Medium Severity          | Active Staging & Course Data Management Hosts|
+--------------------------+----------------------------------------------+
| Low / Informational      | Standard Web, Portal, and Mail Infrastructure|
+--------------------------+----------------------------------------------+
```

### Categorized Analysis

#### 1. Critical & High Severity Threats
* **Status**: None. No malware binaries, suspicious documents, script droppers, or compromised web shells were identified in association with [waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/waverleyabbeycollege.ac.uk).

#### 2. Medium Severity Risk Exposures
* **Database / Content Management Endpoints**:
  * [cdms.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/cdms.waverleyabbeycollege.ac.uk)
  * [cdmsv2.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/cdmsv2.waverleyabbeycollege.ac.uk)
  * *Analysis*: These host course management systems (CDMS). Exposed database interfaces are high-value targets for SQL injections, administrative default credential attacks, and unauthorized access to student records.
* **Exposed Staging Environments**:
  * [staging2.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/staging2.waverleyabbeycollege.ac.uk)
  * [staging6.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/staging6.waverleyabbeycollege.ac.uk)
  * *Analysis*: Non-production environments often lack production-grade security, logging, or patch management. Attackers target staging subdomains to identify unpatched software vulnerabilities or legacy configurations.

#### 3. Low / Informational Severity Assets
* Standard educational functional portals ([portal.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/portal.waverleyabbeycollege.ac.uk), [apply.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/apply.waverleyabbeycollege.ac.uk), [students.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/students.waverleyabbeycollege.ac.uk)) and institutional web infrastructure.

---

## V. Undetected / Benign Observations

All sampled associated URLs and resolved IP addresses were verified as benign across all scanning engines.

### Analysis of Associated URLs
* [https://students.waverleyabbeycollege.ac.uk/](https://www.virustotal.com/gui/url/4d6c8124b27bdfb766cd039c36d7bb0f4f4b2337f1dba3dfcdda7f1e925448f4) (0/92 Vendors) – Student interface portal.
* [https://www.waverleyabbeycollege.ac.uk/](https://www.virustotal.com/gui/url/a020e932ecffc1e353e082dbeef62251260a520386dca89747da0cef172deb71) (0/91 Vendors) – Primary landing page.
* [https://portal.waverleyabbeycollege.ac.uk/](https://www.virustotal.com/gui/url/461f1eebb1b8c98cb8a5adc1901d55478123a0cc0e62a88ccf1b94d5f45889ce) (0/98 Vendors) – Secure student/staff login interface.
* [http://www.waverleyabbeycollege.ac.uk/](https://www.virustotal.com/gui/url/0062aac3f3780e9544e01fc7a87224ee63db86bbce0f44f6d6c1408c40a13356) (0/97 Vendors) – HTTP redirect endpoint.
* [http://waverleyabbeycollege.ac.uk/](https://www.virustotal.com/gui/url/23ed257f2a872fa45b7e9b8a5d37088b0232058cb4ff2d620322bb2e9e9002ea) (0/96 Vendors) – Apex HTTP endpoint.
* [https://waverleyabbeycollege.ac.uk/application-form/](https://www.virustotal.com/gui/url/f7bd108a31962f599c8a6cc3bcfd6a2ba9d89aeb74c60c1c226cf2c6f3a9eb0e) (0/93 Vendors) – Prospective student registration endpoint.

### Infra Structure & Subdomain Functionality Mapping
* **Authentication & Student Services**:
  * [students.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/students.waverleyabbeycollege.ac.uk)
  * [portal.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/portal.waverleyabbeycollege.ac.uk)
  * [apply.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/apply.waverleyabbeycollege.ac.uk)
* **Administrative & Internal Systems**:
  * [cdms.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/cdms.waverleyabbeycollege.ac.uk)
  * [cdmsv2.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/cdmsv2.waverleyabbeycollege.ac.uk)
  * [counsellors.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/counsellors.waverleyabbeycollege.ac.uk)
* **Communication & Mail Routing**:
  * [smtp.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/smtp.waverleyabbeycollege.ac.uk)
  * [webmail.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.waverleyabbeycollege.ac.uk)
  * [autodiscover.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.waverleyabbeycollege.ac.uk)
* **Infrastructure Support & DNS**:
  * [ns.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/ns.waverleyabbeycollege.ac.uk)
* **Marketing & Publications**:
  * [openday.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/openday.waverleyabbeycollege.ac.uk)
  * [vopenday.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/vopenday.waverleyabbeycollege.ac.uk)
  * [journal.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/journal.waverleyabbeycollege.ac.uk)

### Historical Hosting Profile
The domain historically traversed multiple web hosting and cloud providers:
* **GCP Infrastructure**: Addresses [35.214.103.105](https://www.virustotal.com/gui/ip-address/35.214.103.105) and [35.214.84.59](https://www.virustotal.com/gui/ip-address/35.214.84.59) represent modern cloud application deployment.
* **CMS & Static Hosting**: Addresses [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145), [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145), [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144), and [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144) highlight past or partial reliance on Squarespace framework engines.
* **Security & Reverse Proxy**: [192.124.249.111](https://www.virustotal.com/gui/ip-address/192.124.249.111) reflects Sucuri Cloudproxy utilization, providing DDoS protection and WAF filtering.
* **Legacy Web Hosting**: [216.70.123.139](https://www.virustotal.com/gui/ip-address/216.70.123.139) reflects historical Media Temple infrastructure.

### Strategic Conclusion
The domain [waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/waverleyabbeycollege.ac.uk) exhibits no active malicious compromise or association with known threat groups. Threat mitigations should focus on ongoing attack surface management, restricting staging environment exposure, and enforcing strict authentication on student and faculty portals.

---

## Target (DOMAIN): [waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/waverleyabbeycollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://students.waverleyabbeycollege.ac.uk/](https://www.virustotal.com/gui/url/4d6c8124b27bdfb766cd039c36d7bb0f4f4b2337f1dba3dfcdda7f1e925448f4) *(Verdict: 0/92 malicious)*
  - [https://www.waverleyabbeycollege.ac.uk/](https://www.virustotal.com/gui/url/a020e932ecffc1e353e082dbeef62251260a520386dca89747da0cef172deb71) *(Verdict: 0/91 malicious)*
  - [https://portal.waverleyabbeycollege.ac.uk/](https://www.virustotal.com/gui/url/461f1eebb1b8c98cb8a5adc1901d55478123a0cc0e62a88ccf1b94d5f45889ce) *(Verdict: 0/98 malicious)*
  - [http://www.waverleyabbeycollege.ac.uk/](https://www.virustotal.com/gui/url/0062aac3f3780e9544e01fc7a87224ee63db86bbce0f44f6d6c1408c40a13356) *(Verdict: 0/97 malicious)*
  - [http://waverleyabbeycollege.ac.uk/](https://www.virustotal.com/gui/url/23ed257f2a872fa45b7e9b8a5d37088b0232058cb4ff2d620322bb2e9e9002ea) *(Verdict: 0/96 malicious)*
  - [https://waverleyabbeycollege.ac.uk/application-form/](https://www.virustotal.com/gui/url/f7bd108a31962f599c8a6cc3bcfd6a2ba9d89aeb74c60c1c226cf2c6f3a9eb0e) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.103.105](https://www.virustotal.com/gui/ip-address/35.214.103.105) *(Date: 2023-12-26)*
  - [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145) *(Date: 2021-11-28)*
  - [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145) *(Date: 2021-11-28)*
  - [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) *(Date: 2021-11-28)*
  - [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144) *(Date: 2021-11-28)*
  - [35.214.84.59](https://www.virustotal.com/gui/ip-address/35.214.84.59) *(Date: 2020-10-08)*
  - [192.124.249.111](https://www.virustotal.com/gui/ip-address/192.124.249.111) *(Date: 2020-08-04)*
  - [216.70.123.139](https://www.virustotal.com/gui/ip-address/216.70.123.139) *(Date: 2019-08-24)*
- **Subdomains**:
  - [cdms.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/cdms.waverleyabbeycollege.ac.uk)
  - [cdmsv2.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/cdmsv2.waverleyabbeycollege.ac.uk)
  - [openday.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/openday.waverleyabbeycollege.ac.uk)
  - [portal.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/portal.waverleyabbeycollege.ac.uk)
  - [apply.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/apply.waverleyabbeycollege.ac.uk)
  - [staging6.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/staging6.waverleyabbeycollege.ac.uk)
  - [vopenday.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/vopenday.waverleyabbeycollege.ac.uk)
  - [counsellors.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/counsellors.waverleyabbeycollege.ac.uk)
  - [journal.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/journal.waverleyabbeycollege.ac.uk)
  - [autodiscover.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.waverleyabbeycollege.ac.uk)
  - [ns.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/ns.waverleyabbeycollege.ac.uk)
  - [staging2.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/staging2.waverleyabbeycollege.ac.uk)
  - [smtp.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/smtp.waverleyabbeycollege.ac.uk)
  - [webmail.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.waverleyabbeycollege.ac.uk)
  - [students.waverleyabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/students.waverleyabbeycollege.ac.uk)
---