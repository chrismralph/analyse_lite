# GTI Analysis Report
Generated on: 2026-07-31 12:57:15


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for [cnelm.ac.uk](https://www.virustotal.com/gui/domain/cnelm.ac.uk)

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date of Evaluation:** July 31, 2026  
**Target Entity:** [cnelm.ac.uk](https://www.virustotal.com/gui/domain/cnelm.ac.uk) (Centre for Nutrition Education & Lifestyle Management)  
**Overall Threat Severity:** **NONE** (0 / 91 Vendors Flagged as Malicious)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the primary domain [cnelm.ac.uk](https://www.virustotal.com/gui/domain/cnelm.ac.uk) utilizing threat data from VirusTotal/GTI. The evaluation encompassed associated network infrastructure, historical IP resolutions, subdomains, and public-facing HTTP/HTTPS web endpoints.

### Key Findings Overview
- **Domain Reputation**: [cnelm.ac.uk](https://www.virustotal.com/gui/domain/cnelm.ac.uk) maintains a clean security posture across **91 independent security vendor engines**, resulting in an overall assessment verdict of **UNDETECTED** and a assigned **Severity Level of NONE**.
- **Web Resources & Associated Endpoints**: All sampled web resources—including administrative, payment gateway integrations, and portal routes—show 0 vendor flags across 90+ scanning engines per URL.
- **Infrastructure History**: The target domain currently resolves to [195.20.233.141](https://www.virustotal.com/gui/ip-address/195.20.233.141) (as of March 2025). Previous DNS records track sequential hosting updates to [213.171.203.159](https://www.virustotal.com/gui/ip-address/213.171.203.159) (October 2024), [37.220.14.70](https://www.virustotal.com/gui/ip-address/37.220.14.70) (September 2022), and [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) (August 2022).
- **Attack Surface Risk**: The primary exposure risk does not stem from active malware infection or active Command & Control (C2) activity, but rather potential attack surface risks inherent to publicly accessible subdomains, specifically pre-production or staging assets such as [staging.cnelm.ac.uk](https://www.virustotal.com/gui/domain/staging.cnelm.ac.uk).

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
At the time of analysis, **no Threat Actors** (Advanced Persistent Threat groups or eCrime syndicates) have been attributed to or observed leveraging [cnelm.ac.uk](https://www.virustotal.com/gui/domain/cnelm.ac.uk) or its sub-infrastructure.

### Campaign Analysis
- **Active Campaigns**: No active malicious campaigns (e.g., phishing delivery, malware staging, drive-by compromise, or command-and-control operations) were detected involving [cnelm.ac.uk](https://www.virustotal.com/gui/domain/cnelm.ac.uk).
- **Target Profiling & Vulnerability Risk**: Academic institutional domains containing dedicated login resources such as [https://cnelm.ac.uk/student-login/](https://www.virustotal.com/gui/url/10f31d5bf310844b71277cd51d1ab2d7882708d971d93054c0bf4087ca4f3941) and finance portals such as [https://cnelm.ac.uk/student-finance/peertransfer/](https://www.virustotal.com/gui/url/29445ac5962961774728e70fcc8a77319d4c55db7759747f5939d3f3ca2f2cc5) are high-value targets for credential harvesting campaigns. Although telemetry shows zero abuse, threat actors frequently target educational institutions for credential access and institutional database reconnaissance.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Secure Pre-Production Assets**: Restrict public access to [staging.cnelm.ac.uk](https://www.virustotal.com/gui/domain/staging.cnelm.ac.uk) using IP whitelisting or HTTP Basic Authentication to prevent information disclosure or staging environment exploitation.
2. **Monitor Authentication Endpoints**: Implement Rate Limiting and Web Application Firewall (WAF) rule sets surrounding sensitive login paths like [https://cnelm.ac.uk/student-login/](https://www.virustotal.com/gui/url/10f31d5bf310844b71277cd51d1ab2d7882708d971d93054c0bf4087ca4f3941) and online application endpoints like [oas.cnelm.ac.uk](https://www.virustotal.com/gui/domain/oas.cnelm.ac.uk) to prevent credential stuffing attacks.
3. **DNS & Hosting Monitoring**: Continually audit changes across active IP space ([195.20.233.141](https://www.virustotal.com/gui/ip-address/195.20.233.141)) to detect unauthorized DNS modifications or subdomain takeover attempts.

### Threat Detection Draft (YARA Rule)
While no malicious binaries were present in the target data, the following threat hunting YARA rule is provided to detect potential external phishing landing pages spoofing the student portal associated with [cnelm.ac.uk](https://www.virustotal.com/gui/domain/cnelm.ac.uk):

```yara
rule Hunt_Academic_Phishing_CNELM {
    meta:
        description = "Detects suspicious HTML landing pages mimicking CNELM academic portals"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        reference = "Internal Risk Assessment - cnelm.ac.uk"
        severity = "Medium"
    strings:
        $domain = "cnelm.ac.uk" ascii wide nocase
        $login_path = "student-login" ascii wide nocase
        $form_input = "type=\"password\"" ascii wide nocase
        $phish_kit_1 = "login_submit" ascii wide nocase
        $phish_kit_2 = "redirect_to" ascii wide nocase
    condition:
        uint16(0) == 0x213C or uint16(0) == 0x3F3C and
        $domain and $login_path and $form_input and 
        any of ($phish_kit_*)
}
```

### Network Monitoring Watchlist
Although none of the following infrastructure items are currently deemed malicious, security operations teams should add these indicators to regular proxy, DNS, and NetFlow monitoring baselines:

#### Infrastructure & Domain Assets
- [cnelm.ac.uk](https://www.virustotal.com/gui/domain/cnelm.ac.uk)
- [www.cnelm.ac.uk](https://www.virustotal.com/gui/domain/www.cnelm.ac.uk)
- [apply.cnelm.ac.uk](https://www.virustotal.com/gui/domain/apply.cnelm.ac.uk)
- [staging.cnelm.ac.uk](https://www.virustotal.com/gui/domain/staging.cnelm.ac.uk)
- [server.cnelm.ac.uk](https://www.virustotal.com/gui/domain/server.cnelm.ac.uk)
- [oas.cnelm.ac.uk](https://www.virustotal.com/gui/domain/oas.cnelm.ac.uk)

#### IP Address Resolutions
- [195.20.233.141](https://www.virustotal.com/gui/ip-address/195.20.233.141) (Active/Current)
- [213.171.203.159](https://www.virustotal.com/gui/ip-address/213.171.203.159) (Historical: Oct 2024)
- [37.220.14.70](https://www.virustotal.com/gui/ip-address/37.220.14.70) (Historical: Sep 2022)
- [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) (Historical: Aug 2022)

---

## IV. Key Threats Identified

A complete audit of the dataset reveals **no active malicious files, payloads, or threats** associated with the target domain.

### Severity Breakdown

#### 1. Critical Severity Threats
* **Findings**: None. No malware payloads, ransomware, or exploits were identified.

#### 2. High Severity Threats
* **Findings**: None. No command-and-control communication, trojan distribution, or malicious redirect scripts were observed.

#### 3. Medium / Low Severity Threats
* **Findings**: None. No ad-ware, low-confidence risk indicators, or flagged URLs were reported.

---

## V. Undetected/Benign Observations

### Evaluation of Undetected Endpoints
All sampled URLs associated with [cnelm.ac.uk](https://www.virustotal.com/gui/domain/cnelm.ac.uk) returned clean detection ratios across all vendor telemetry. Below is a breakdown of the evaluated legitimate organizational pages:

- [http://cnelm.ac.uk/](https://www.virustotal.com/gui/url/feae7d08bc7aad602a3a7815ff800c79b352acae54870cbd7d3a8ab8d0673cbe) *(Verdict: 0/93 Malicious)* - Main web gateway over HTTP.
- [https://cnelm.ac.uk/](https://www.virustotal.com/gui/url/5dc6aafa089021ca4b35bcb215adfd985bc87f695b53f1651a45939717b0c9bf) *(Verdict: 0/94 Malicious)* - Primary root secure endpoint.
- [https://www.cnelm.ac.uk/](https://www.virustotal.com/gui/url/60b326b8a993e1aaf798fa318c59e36b7283390959c397e2d137b782174d70fc) *(Verdict: 0/94 Malicious)* - Primary canonical website URL.
- [https://cnelm.ac.uk/student-login/](https://www.virustotal.com/gui/url/10f31d5bf310844b71277cd51d1ab2d7882708d971d93054c0bf4087ca4f3941) *(Verdict: 0/96 Malicious)* - Educational student authentication portal.
- [https://cnelm.ac.uk/student-finance/peertransfer/](https://www.virustotal.com/gui/url/29445ac5962961774728e70fcc8a77319d4c55db7759747f5939d3f3ca2f2cc5) *(Verdict: 0/97 Malicious)* - Financial payment gateway integration page.
- [https://cnelm.ac.uk/personalised-nutrition-institute/staff/](https://www.virustotal.com/gui/url/e39ddcb71e14160cd9d38d16050a0f2eb6f69b5c0d9c9dfd51a472ce895b79f8) *(Verdict: 0/92 Malicious)* - Institutional directory page.
- [https://cnelm.ac.uk/dt_team/lara-boyd/](https://www.virustotal.com/gui/url/dc805e7556dea9519f55ee0754b6d8eddb4859e285aa5de65ad1e4898d933004) *(Verdict: 0/98 Malicious)* - Public team biography page.
- [https://cnelm.ac.uk/courses/postgraduate/](https://www.virustotal.com/gui/url/05692cd718be4e2bf50b3f0f810b8475e8cb950fad882a9215985da6ae50141e) *(Verdict: 0/95 Malicious)* - Course curriculum disclosure route.
- [https://cnelm.ac.uk/courses/undergraduate/](https://www.virustotal.com/gui/url/a9fc23fc8c7c54384f7817bc8b1a7915fd37938cbe066bb8a3ed91fe4c4ff7f0) *(Verdict: 0/95 Malicious)* - Course curriculum disclosure route.
- [https://cnelm.ac.uk/clinic/teaching-clinic/](https://www.virustotal.com/gui/url/2e8d841b7c5311a3fd9d7ed2442d547e6e7948d20faf5008a15b85c17afdeea3) *(Verdict: 0/90 Malicious)* - Academic clinic service page.
- [https://cnelm.ac.uk/the-student-experience-2/admissions-enrolment/](https://www.virustotal.com/gui/url/52c28ea6f7916238982db985adb3f476ef3b69c4425410096dfb25ed569a10a7) *(Verdict: 0/90 Malicious)* - Student admissions documentation endpoint.

### Subdomain Architecture Analysis
- [apply.cnelm.ac.uk](https://www.virustotal.com/gui/domain/apply.cnelm.ac.uk): Public-facing student application subdomain.
- [oas.cnelm.ac.uk](https://www.virustotal.com/gui/domain/oas.cnelm.ac.uk): Online Application System web application interface.
- [server.cnelm.ac.uk](https://www.virustotal.com/gui/domain/server.cnelm.ac.uk): Named server asset within the institutional domain structure.
- [staging.cnelm.ac.uk](https://www.virustotal.com/gui/domain/staging.cnelm.ac.uk): Development/staging environment. *Note: Staging domains should be verified for proper access controls to prevent accidental disclosure of pre-release features or unpatched vulnerabilities.*

---

## Target (DOMAIN): [cnelm.ac.uk](https://www.virustotal.com/gui/domain/cnelm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cnelm.ac.uk/](https://www.virustotal.com/gui/url/feae7d08bc7aad602a3a7815ff800c79b352acae54870cbd7d3a8ab8d0673cbe) *(Verdict: 0/93 malicious)*
  - [https://cnelm.ac.uk/personalised-nutrition-institute/staff/](https://www.virustotal.com/gui/url/e39ddcb71e14160cd9d38d16050a0f2eb6f69b5c0d9c9dfd51a472ce895b79f8) *(Verdict: 0/92 malicious)*
  - [https://www.cnelm.ac.uk/](https://www.virustotal.com/gui/url/60b326b8a993e1aaf798fa318c59e36b7283390959c397e2d137b782174d70fc) *(Verdict: 0/94 malicious)*
  - [https://cnelm.ac.uk/](https://www.virustotal.com/gui/url/5dc6aafa089021ca4b35bcb215adfd985bc87f695b53f1651a45939717b0c9bf) *(Verdict: 0/94 malicious)*
  - [https://cnelm.ac.uk/dt_team/lara-boyd/](https://www.virustotal.com/gui/url/dc805e7556dea9519f55ee0754b6d8eddb4859e285aa5de65ad1e4898d933004) *(Verdict: 0/98 malicious)*
  - [https://cnelm.ac.uk/student-finance/peertransfer/](https://www.virustotal.com/gui/url/29445ac5962961774728e70fcc8a77319d4c55db7759747f5939d3f3ca2f2cc5) *(Verdict: 0/97 malicious)*
  - [https://cnelm.ac.uk/student-login/](https://www.virustotal.com/gui/url/10f31d5bf310844b71277cd51d1ab2d7882708d971d93054c0bf4087ca4f3941) *(Verdict: 0/96 malicious)*
  - [https://cnelm.ac.uk/courses/postgraduate/](https://www.virustotal.com/gui/url/05692cd718be4e2bf50b3f0f810b8475e8cb950fad882a9215985da6ae50141e) *(Verdict: 0/95 malicious)*
  - [https://cnelm.ac.uk/courses/undergraduate/](https://www.virustotal.com/gui/url/a9fc23fc8c7c54384f7817bc8b1a7915fd37938cbe066bb8a3ed91fe4c4ff7f0) *(Verdict: 0/95 malicious)*
  - [https://cnelm.ac.uk/clinic/teaching-clinic/](https://www.virustotal.com/gui/url/2e8d841b7c5311a3fd9d7ed2442d547e6e7948d20faf5008a15b85c17afdeea3) *(Verdict: 0/90 malicious)*
  - [https://cnelm.ac.uk/the-student-experience-2/admissions-enrolment/](https://www.virustotal.com/gui/url/52c28ea6f7916238982db985adb3f476ef3b69c4425410096dfb25ed569a10a7) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [195.20.233.141](https://www.virustotal.com/gui/ip-address/195.20.233.141) *(Date: 2025-03-20)*
  - [213.171.203.159](https://www.virustotal.com/gui/ip-address/213.171.203.159) *(Date: 2024-10-03)*
  - [37.220.14.70](https://www.virustotal.com/gui/ip-address/37.220.14.70) *(Date: 2022-09-20)*
  - [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Date: 2022-08-08)*
- **Subdomains**:
  - [apply.cnelm.ac.uk](https://www.virustotal.com/gui/domain/apply.cnelm.ac.uk)
  - [staging.cnelm.ac.uk](https://www.virustotal.com/gui/domain/staging.cnelm.ac.uk)
  - [server.cnelm.ac.uk](https://www.virustotal.com/gui/domain/server.cnelm.ac.uk)
  - [cnelm.ac.uk](https://www.virustotal.com/gui/domain/cnelm.ac.uk)
  - [www.cnelm.ac.uk](https://www.virustotal.com/gui/domain/www.cnelm.ac.uk)
  - [oas.cnelm.ac.uk](https://www.virustotal.com/gui/domain/oas.cnelm.ac.uk)
---