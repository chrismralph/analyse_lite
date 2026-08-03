# GTI Analysis Report
Generated on: 2026-07-31 12:51:24


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence evaluation based on VirusTotal and Google Threat Intelligence (GTI) aggregated datasets. The assessment evaluates three primary organizational domain assets belonging to Bloomsbury Institute London (formerly London School of Business and Management):
* [bil.ac.uk](https://www.virustotal.com/gui/domain/bil.ac.uk)
* [bloomsburyinstitute.ac.uk](https://www.virustotal.com/gui/domain/bloomsburyinstitute.ac.uk)
* [lsbm.ac.uk](https://www.virustotal.com/gui/domain/lsbm.ac.uk)

### Key Findings & Assessment Overview
1. **Clean Threat Profile Across Security Vendors**: Across over 90 distinct security vendor engines evaluated, **0 security engines flagged any of the domain targets, associated URLs, or underlying host infrastructure as malicious** (Verdict: **UNDETECTED**, Overall Risk Severity: **NONE**).
2. **Infrastructure Analysis**: The analyzed domains host core academic and administrative services, including Learning Management Systems (Canvas, Moodle), student attendance tracking, VPN services, enterprise mobility endpoints, and Microsoft Office 365 integration points.
3. **Network Hosting Infrastructure**: The infrastructure resolves primarily to reputable cloud edge and enterprise hosting providers, including Cloudflare CDN/Security services (e.g., [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42), [104.21.29.162](https://www.virustotal.com/gui/ip-address/104.21.29.162), [172.67.149.116](https://www.virustotal.com/gui/ip-address/172.67.149.116)) and Microsoft Azure / Office 365 IP spaces (e.g., [52.101.73.28](https://www.virustotal.com/gui/ip-address/52.101.73.28), [52.101.68.3](https://www.virustotal.com/gui/ip-address/52.101.68.3)).
4. **Strategic Risk Consideration**: Although no active malicious activity or file payloads are associated with these assets, exposed enterprise entry points—such as remote access endpoints like [vpn1.bil.ac.uk](https://www.virustotal.com/gui/domain/vpn1.bil.ac.uk) and login portals like [auth.lsbm.ac.uk](https://www.virustotal.com/gui/domain/auth.lsbm.ac.uk)—represent potential attack vectors for credential harvesting or initial access brokers targeting higher education institutions.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
* **Identified Threat Actors**: **None** in current dataset.
* **Analysis**: Based on current GTI telemetry, no known Advanced Persistent Threat (APT) groups, financially motivated threat groups, or access brokers are actively linked to the target infrastructure. 

### Campaign Analysis
* **Active Campaigns**: **None** observed.
* **Contextual Threat Landscape**: While no specific malicious campaign currently leverages these exact infrastructure nodes, higher education institutions frequently feature in phishing campaigns designed to harvest student and faculty credentials or exploit public-facing Learning Management Systems (LMS) and Single Sign-On (SSO) portals. Continuous brand monitoring and domain squatting detection are advised to ensure threat actors do not attempt typosquatting campaigns mimicking [bil.ac.uk](https://www.virustotal.com/gui/domain/bil.ac.uk) or [lsbm.ac.uk](https://www.virustotal.com/gui/domain/lsbm.ac.uk).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Multi-Factor Authentication (MFA) & Single Sign-On (SSO) Security**: Ensure mandatory MFA is applied across all public authentication subdomains, including [auth.lsbm.ac.uk](https://www.virustotal.com/gui/domain/auth.lsbm.ac.uk), [login.lsbm.ac.uk](https://www.virustotal.com/gui/domain/login.lsbm.ac.uk), [canvas.bil.ac.uk](https://www.virustotal.com/gui/url/9735a1a566addd1ed46381cbacd651fb1196b9435f9f35172e4c932aa6e9f368), and [moodle.lsbm.ac.uk](https://www.virustotal.com/gui/domain/moodle.lsbm.ac.uk).
2. **Remote Access Hardening**: Enforce strict posture checks, zero-trust network access (ZTNA) policies, and timely patching on remote access endpoints such as [vpn1.bil.ac.uk](https://www.virustotal.com/gui/domain/vpn1.bil.ac.uk).
3. **Brand Protection & Typosquatting Scanning**: Monitor domain registration logs for newly registered domains attempting to impersonate [bloomsburyinstitute.ac.uk](https://www.virustotal.com/gui/domain/bloomsburyinstitute.ac.uk) or related subdomains.

### Draft YARA Rule
To proactively monitor for malicious scripts or web shell implants targeting academic web portals and login services, the following YARA rule syntax is generated:

```yara
rule Edu_Portal_Phishing_Webshell_Implants {
    meta:
        description = "Detects generic credential harvesting or web shell artifacts targeting academic portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $p1 = "type=\"password\"" ascii wide nocase
        $p2 = "action=\"login.php\"" ascii wide nocase
        $s1 = "canvas" ascii wide nocase
        $s2 = "moodle" ascii wide nocase
        $s3 = "autodiscover" ascii wide nocase
        $w1 = "eval(base64_decode" ascii wide
        $w2 = "system($_POST[" ascii wide
    condition:
        ($p1 and $p2 and 1 of ($s*)) or (any of ($w*))
}
```

### Network Blocklist Candidates
* **Active Blocklist Candidates (Malicious)**: **0 candidates**. No domains or IP addresses in the dataset meet the threshold for malicious blocklisting (all 0/91+ vendor flags).
* **Operational Monitoring Tracking List** (Legitimate Enterprise Infrastructure to monitor for baseline anomalies rather than block):
  * **Domain Targets**: [bil.ac.uk](https://www.virustotal.com/gui/domain/bil.ac.uk), [bloomsburyinstitute.ac.uk](https://www.virustotal.com/gui/domain/bloomsburyinstitute.ac.uk), [lsbm.ac.uk](https://www.virustotal.com/gui/domain/lsbm.ac.uk)
  * **IP Resolutions**: 
    * [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) (Cloudflare)
    * [51.140.102.182](https://www.virustotal.com/gui/ip-address/51.140.102.182) (Microsoft Azure UK)
    * [85.233.160.215](https://www.virustotal.com/gui/ip-address/85.233.160.215) (UK Hosting Provider)
    * [52.101.73.28](https://www.virustotal.com/gui/ip-address/52.101.73.28), [52.101.68.3](https://www.virustotal.com/gui/ip-address/52.101.68.3), [52.101.73.30](https://www.virustotal.com/gui/ip-address/52.101.73.30), [52.101.68.21](https://www.virustotal.com/gui/ip-address/52.101.68.21) (Microsoft 365 Cloud)
    * [104.21.29.162](https://www.virustotal.com/gui/ip-address/104.21.29.162), [172.67.149.116](https://www.virustotal.com/gui/ip-address/172.67.149.116), [104.28.24.157](https://www.virustotal.com/gui/ip-address/104.28.24.157), [104.28.25.157](https://www.virustotal.com/gui/ip-address/104.28.25.157) (Cloudflare)
    * [178.250.53.253](https://www.virustotal.com/gui/ip-address/178.250.53.253) (UK Hosting)

---

## IV. Key Threats Identified

A breakdown of threat severity across all analyzed files and infrastructure components is summarized below:

| Severity Level | Count | Assessment Summary |
| :--- | :--- | :--- |
| **CRITICAL** | 0 | No active payloads, ransomware, or malicious C2 servers detected. |
| **HIGH** | 0 | No exploited web shells, compromised subdomains, or phishing hosts found. |
| **MEDIUM** | 0 | No adware, PUA, or suspicious network redirection mechanisms present. |
| **LOW / INFO** | 0 Malicious | All evaluated infrastructure consists of benign, operational academic infrastructure. |

---

## V. Undetected/Benign Observations

All assets evaluated in this dataset are benign academic domain structures and cloud infrastructure. A detailed breakdown of each target follows:

### 1. Target Domain: [bil.ac.uk](https://www.virustotal.com/gui/domain/bil.ac.uk)
* **Verdict**: UNDETECTED (0/91 Security Vendors)
* **Associated Web Endpoints**:
  * [https://bil.ac.uk/](https://www.virustotal.com/gui/url/952f1b1f599e184923266d36f85c654caa7ff1bef350e6a9887618c19478113d) *(0/92 malicious)*
  * [http://bil.ac.uk/](https://www.virustotal.com/gui/url/c063bb9e780095dbcbb52458f24b363cea1597ffce19cd9b8cf9bd668b188a61) *(0/93 malicious)*
  * [https://bilapps.bil.ac.uk/](https://www.virustotal.com/gui/url/76baffbc1be6e22be735f204f05be1b85357f822578d07449efeeb743d7afb15) *(0/98 malicious)*
  * [https://canvas.bil.ac.uk/](https://www.virustotal.com/gui/url/9735a1a566addd1ed46381cbacd651fb1196b9435f9f35172e4c932aa6e9f368) *(0/97 malicious)*
  * [https://www.bil.ac.uk/](https://www.virustotal.com/gui/url/236e9c43df097109f88f86192c60f9d6d8600f614b5bcff3d1f8b38a7639a88c) *(0/96 malicious)*
* **Historical IP Resolutions**:
  * [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Cloudflare infrastructure, 2023-08-08)*
  * [51.140.102.182](https://www.virustotal.com/gui/ip-address/51.140.102.182) *(Microsoft Azure UK, 2019-07-10)*
* **Subdomain Architecture**:
  * Student Services & Portals: [myattendance.bil.ac.uk](https://www.virustotal.com/gui/domain/myattendance.bil.ac.uk), [student-attendance.bil.ac.uk](https://www.virustotal.com/gui/domain/student-attendance.bil.ac.uk), [flow-attendance.bil.ac.uk](https://www.virustotal.com/gui/domain/flow-attendance.bil.ac.uk), [studentaccommodation.bil.ac.uk](https://www.virustotal.com/gui/domain/studentaccommodation.bil.ac.uk), [mytimetable.bil.ac.uk](https://www.virustotal.com/gui/domain/mytimetable.bil.ac.uk), [international-applicant.bil.ac.uk](https://www.virustotal.com/gui/domain/international-applicant.bil.ac.uk), [latam.bil.ac.uk](https://www.virustotal.com/gui/domain/latam.bil.ac.uk).
  * Administrative & Remote Access: [vpn1.bil.ac.uk](https://www.virustotal.com/gui/domain/vpn1.bil.ac.uk), [staff-training.bil.ac.uk](https://www.virustotal.com/gui/domain/staff-training.bil.ac.uk), [updates.bil.ac.uk](https://www.virustotal.com/gui/domain/updates.bil.ac.uk).
  * Development & Testing Subdomains: [test-attendance.bil.ac.uk](https://www.virustotal.com/gui/domain/test-attendance.bil.ac.uk), [studenttest-attendance.bil.ac.uk](https://www.virustotal.com/gui/domain/studenttest-attendance.bil.ac.uk), [flowtest-attendance.bil.ac.uk](https://www.virustotal.com/gui/domain/flowtest-attendance.bil.ac.uk), [mytimetable-test.bil.ac.uk](https://www.virustotal.com/gui/domain/mytimetable-test.bil.ac.uk).

### 2. Target Domain: [bloomsburyinstitute.ac.uk](https://www.virustotal.com/gui/domain/bloomsburyinstitute.ac.uk)
* **Verdict**: UNDETECTED (0/91 Security Vendors)
* **Historical IP Resolutions**:
  * [85.233.160.215](https://www.virustotal.com/gui/ip-address/85.233.160.215) *(UK Web Hosting infrastructure, 2025-03-18)*

### 3. Target Domain: [lsbm.ac.uk](https://www.virustotal.com/gui/domain/lsbm.ac.uk)
* **Verdict**: UNDETECTED (0/91 Security Vendors)
* **Associated Web Endpoints**:
  * [http://lsbm.ac.uk/](https://www.virustotal.com/gui/url/652163c0b83891c23b471007799ceda2ddf054f4d2227c393ec9a3fb9570f7b0) *(0/92 malicious)*
  * [https://lsbm.ac.uk/](https://www.virustotal.com/gui/url/bc7afb9f57d7cea1c38010fd6652a44dda98ee5ab3da01e35426aaf1348f5faa) *(0/92 malicious)*
* **Historical IP Resolutions**:
  * Microsoft 365 / Azure: [52.101.73.28](https://www.virustotal.com/gui/ip-address/52.101.73.28), [52.101.68.3](https://www.virustotal.com/gui/ip-address/52.101.68.3), [52.101.73.30](https://www.virustotal.com/gui/ip-address/52.101.73.30), [52.101.68.21](https://www.virustotal.com/gui/ip-address/52.101.68.21)
  * Cloudflare CDN: [104.21.29.162](https://www.virustotal.com/gui/ip-address/104.21.29.162), [172.67.149.116](https://www.virustotal.com/gui/ip-address/172.67.149.116), [104.28.24.157](https://www.virustotal.com/gui/ip-address/104.28.24.157), [104.28.25.157](https://www.virustotal.com/gui/ip-address/104.28.25.157)
  * UK Hosting: [178.250.53.253](https://www.virustotal.com/gui/ip-address/178.250.53.253)
* **Subdomain Architecture**:
  * Authentication & Enterprise Messaging: [autodiscover.lsbm.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.lsbm.ac.uk), [msoid.lsbm.ac.uk](https://www.virustotal.com/gui/domain/msoid.lsbm.ac.uk), [email.lsbm.ac.uk](https://www.virustotal.com/gui/domain/email.lsbm.ac.uk), [auth.lsbm.ac.uk](https://www.virustotal.com/gui/domain/auth.lsbm.ac.uk), [login.lsbm.ac.uk](https://www.virustotal.com/gui/domain/login.lsbm.ac.uk), [lyncdiscover.lsbm.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.lsbm.ac.uk), [sip.lsbm.ac.uk](https://www.virustotal.com/gui/domain/sip.lsbm.ac.uk), [turn.lsbm.ac.uk](https://www.virustotal.com/gui/domain/turn.lsbm.ac.uk), [conference.lsbm.ac.uk](https://www.virustotal.com/gui/domain/conference.lsbm.ac.uk), [enterpriseenrollment.lsbm.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.lsbm.ac.uk), [mobility.lsbm.ac.uk](https://www.virustotal.com/gui/domain/mobility.lsbm.ac.uk), [lsbmnps1.lsbm.ac.uk](https://www.virustotal.com/gui/domain/lsbmnps1.lsbm.ac.uk).
  * Learning Platforms: [canvas.lsbm.ac.uk](https://www.virustotal.com/gui/domain/canvas.lsbm.ac.uk), [moodle.lsbm.ac.uk](https://www.virustotal.com/gui/domain/moodle.lsbm.ac.uk).

---

## Target (DOMAIN): [bil.ac.uk](https://www.virustotal.com/gui/domain/bil.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://bil.ac.uk/](https://www.virustotal.com/gui/url/952f1b1f599e184923266d36f85c654caa7ff1bef350e6a9887618c19478113d) *(Verdict: 0/92 malicious)*
  - [http://bil.ac.uk/](https://www.virustotal.com/gui/url/c063bb9e780095dbcbb52458f24b363cea1597ffce19cd9b8cf9bd668b188a61) *(Verdict: 0/93 malicious)*
  - [https://bilapps.bil.ac.uk/](https://www.virustotal.com/gui/url/76baffbc1be6e22be735f204f05be1b85357f822578d07449efeeb743d7afb15) *(Verdict: 0/98 malicious)*
  - [https://canvas.bil.ac.uk/](https://www.virustotal.com/gui/url/9735a1a566addd1ed46381cbacd651fb1196b9435f9f35172e4c932aa6e9f368) *(Verdict: 0/97 malicious)*
  - [https://www.bil.ac.uk/](https://www.virustotal.com/gui/url/236e9c43df097109f88f86192c60f9d6d8600f614b5bcff3d1f8b38a7639a88c) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2023-08-08)*
  - [51.140.102.182](https://www.virustotal.com/gui/ip-address/51.140.102.182) *(Date: 2019-07-10)*
- **Subdomains**:
  - [myattendance.bil.ac.uk](https://www.virustotal.com/gui/domain/myattendance.bil.ac.uk)
  - [bil.ac.uk](https://www.virustotal.com/gui/domain/bil.ac.uk)
  - [updates.bil.ac.uk](https://www.virustotal.com/gui/domain/updates.bil.ac.uk)
  - [vpn1.bil.ac.uk](https://www.virustotal.com/gui/domain/vpn1.bil.ac.uk)
  - [staff-training.bil.ac.uk](https://www.virustotal.com/gui/domain/staff-training.bil.ac.uk)
  - [flow-attendance.bil.ac.uk](https://www.virustotal.com/gui/domain/flow-attendance.bil.ac.uk)
  - [student-attendance.bil.ac.uk](https://www.virustotal.com/gui/domain/student-attendance.bil.ac.uk)
  - [test-attendance.bil.ac.uk](https://www.virustotal.com/gui/domain/test-attendance.bil.ac.uk)
  - [studenttest-attendance.bil.ac.uk](https://www.virustotal.com/gui/domain/studenttest-attendance.bil.ac.uk)
  - [flowtest-attendance.bil.ac.uk](https://www.virustotal.com/gui/domain/flowtest-attendance.bil.ac.uk)
  - [studentaccommodation.bil.ac.uk](https://www.virustotal.com/gui/domain/studentaccommodation.bil.ac.uk)
  - [latam.bil.ac.uk](https://www.virustotal.com/gui/domain/latam.bil.ac.uk)
  - [international-applicant.bil.ac.uk](https://www.virustotal.com/gui/domain/international-applicant.bil.ac.uk)
  - [mytimetable.bil.ac.uk](https://www.virustotal.com/gui/domain/mytimetable.bil.ac.uk)
  - [mytimetable-test.bil.ac.uk](https://www.virustotal.com/gui/domain/mytimetable-test.bil.ac.uk)
---
## Target (DOMAIN): [bloomsburyinstitute.ac.uk](https://www.virustotal.com/gui/domain/bloomsburyinstitute.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [85.233.160.215](https://www.virustotal.com/gui/ip-address/85.233.160.215) *(Date: 2025-03-18)*
---
## Target (DOMAIN): [lsbm.ac.uk](https://www.virustotal.com/gui/domain/lsbm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://lsbm.ac.uk/](https://www.virustotal.com/gui/url/652163c0b83891c23b471007799ceda2ddf054f4d2227c393ec9a3fb9570f7b0) *(Verdict: 0/92 malicious)*
  - [https://lsbm.ac.uk/](https://www.virustotal.com/gui/url/bc7afb9f57d7cea1c38010fd6652a44dda98ee5ab3da01e35426aaf1348f5faa) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [52.101.73.28](https://www.virustotal.com/gui/ip-address/52.101.73.28) *(Date: 2024-12-30)*
  - [52.101.68.3](https://www.virustotal.com/gui/ip-address/52.101.68.3) *(Date: 2024-12-30)*
  - [52.101.73.30](https://www.virustotal.com/gui/ip-address/52.101.73.30) *(Date: 2024-12-30)*
  - [52.101.68.21](https://www.virustotal.com/gui/ip-address/52.101.68.21) *(Date: 2024-12-30)*
  - [104.21.29.162](https://www.virustotal.com/gui/ip-address/104.21.29.162) *(Date: 2021-03-10)*
  - [172.67.149.116](https://www.virustotal.com/gui/ip-address/172.67.149.116) *(Date: 2020-07-30)*
  - [104.28.24.157](https://www.virustotal.com/gui/ip-address/104.28.24.157) *(Date: 2019-11-28)*
  - [104.28.25.157](https://www.virustotal.com/gui/ip-address/104.28.25.157) *(Date: 2019-11-28)*
  - [178.250.53.253](https://www.virustotal.com/gui/ip-address/178.250.53.253) *(Date: 2019-01-29)*
- **Subdomains**:
  - [lsbm.ac.uk](https://www.virustotal.com/gui/domain/lsbm.ac.uk)
  - [conference.lsbm.ac.uk](https://www.virustotal.com/gui/domain/conference.lsbm.ac.uk)
  - [msoid.lsbm.ac.uk](https://www.virustotal.com/gui/domain/msoid.lsbm.ac.uk)
  - [lyncdiscover.lsbm.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.lsbm.ac.uk)
  - [turn.lsbm.ac.uk](https://www.virustotal.com/gui/domain/turn.lsbm.ac.uk)
  - [autodiscover.lsbm.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.lsbm.ac.uk)
  - [lsbmnps1.lsbm.ac.uk](https://www.virustotal.com/gui/domain/lsbmnps1.lsbm.ac.uk)
  - [email.lsbm.ac.uk](https://www.virustotal.com/gui/domain/email.lsbm.ac.uk)
  - [sip.lsbm.ac.uk](https://www.virustotal.com/gui/domain/sip.lsbm.ac.uk)
  - [mobility.lsbm.ac.uk](https://www.virustotal.com/gui/domain/mobility.lsbm.ac.uk)
  - [enterpriseenrollment.lsbm.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.lsbm.ac.uk)
  - [auth.lsbm.ac.uk](https://www.virustotal.com/gui/domain/auth.lsbm.ac.uk)
  - [canvas.lsbm.ac.uk](https://www.virustotal.com/gui/domain/canvas.lsbm.ac.uk)
  - [login.lsbm.ac.uk](https://www.virustotal.com/gui/domain/login.lsbm.ac.uk)
  - [moodle.lsbm.ac.uk](https://www.virustotal.com/gui/domain/moodle.lsbm.ac.uk)
---