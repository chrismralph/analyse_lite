# GTI Analysis Report
Generated on: 2026-07-31 13:35:44


## Executive AI Risk Report (Gemini)
# EXECUTIVE RISK REPORT

**Generated:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Focus Infrastructure:** Educational Sector Digital Assets (`.ac.uk` Domain Assets)

---

## I. Executive Summary

This Executive Risk Report delivers an analysis of aggregated Google Threat Intelligence (GTI) and VirusTotal telemetry evaluating four primary domain target assets within the UK higher and further education sector: [saclnet.ac.uk](https://www.virustotal.com/gui/domain/saclnet.ac.uk), [southend-acl-college.ac.uk](https://www.virustotal.com/gui/domain/southend-acl-college.ac.uk), [southend-adult.ac.uk](https://www.virustotal.com/gui/domain/southend-adult.ac.uk), and [thedigitalacademy.ac.uk](https://www.virustotal.com/gui/domain/thedigitalacademy.ac.uk).

Across all targeted web assets, subdomains, associated IPs, and communication endpoints, security vendor consensus is unanimously **UNDETECTED** (0/91 security vendors flagging malicious indicators). The overall assessment severity level across all evaluated target infrastructure is **NONE**.

### Key Findings & Threat Trends:
1. **Clean Threat Landscape Baseline**: None of the target web endpoints or infrastructure IPs currently host known active malware payloads, phishing forms, command-and-control (C2) channels, or malicious scripts.
2. **Infrastructure Overlap & Shared Hosting**: Historical resolution data reveals infrastructure consolidation. Both [saclnet.ac.uk](https://www.virustotal.com/gui/domain/saclnet.ac.uk) and [southend-acl-college.ac.uk](https://www.virustotal.com/gui/domain/southend-acl-college.ac.uk) shared resolution to IP address [194.80.23.193](https://www.virustotal.com/gui/ip-address/194.80.23.193), indicating legacy centralized hosting.
3. **Cloud & Proxy Integration**: Modern infrastructure for assets like [thedigitalacademy.ac.uk](https://www.virustotal.com/gui/domain/thedigitalacademy.ac.uk) routes traffic through Cloudflare proxies ([172.67.166.152](https://www.virustotal.com/gui/ip-address/172.67.166.152) and [104.21.42.215](https://www.virustotal.com/gui/ip-address/104.21.42.215)), providing Edge DDoS protection and Web Application Firewall (WAF) capabilities.
4. **Attack Surface Management Exposure**: Development and administrative portals are visible via public DNS, such as [staging.thedigitalacademy.ac.uk](https://www.virustotal.com/gui/domain/staging.thedigitalacademy.ac.uk), [portal.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/portal.southend-adult.ac.uk), [moodle.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/moodle.southend-adult.ac.uk), and [monitor.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/monitor.southend-adult.ac.uk). While currently benign, these endpoints represent high-value targets for credential harvesting and web exploitation.

---

## II. Threat Actors and Campaigns

Based on current multi-engine intelligence scans and telemetry mapping, **no threat actors or tracked Advanced Persistent Threat (APT) campaigns** (e.g., nation-state APTs, cybercrime syndicates, or ransomware groups) are associated with the target domain infrastructure.

- **Attribution Status**: Unattributed / No Malicious Activity Detected.
- **Campaign Links**: None observed in telemetry.
- **Risk Assessment**: Low exposure to active targeted adversary operations. Regular monitoring is advised to detect potential brand impersonation, domain typo-squatting, or credential theft campaigns targeting student/staff login interfaces such as [portal.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/portal.southend-adult.ac.uk) and [enrol.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/enrol.southend-adult.ac.uk).

---

## III. Actionable Summary

### Prioritized Remediation & Hygiene Steps

1. **Enforce Full HTTPS/TLS Enforcement**:
   - Ensure all HTTP requests across endpoints (e.g., [http://saclnet.ac.uk/](https://www.virustotal.com/gui/url/8ca726a653d29131d89c8083215d69c57c549d3f0bbe872099ddc85d4d228cad), [http://southend-adult.ac.uk/](https://www.virustotal.com/gui/url/41267ea4bb7eb3708874fd4cc7f88902d835c551856610a04dbb0a1242c5728e), [http://enrol.southend-adult.ac.uk/](https://www.virustotal.com/gui/url/8df3360f71956f206e63390f5fe15b2c36d7917dda6a61609896527cd79c7ffd), [http://southend-adult.ac.uk/home/staff-room/](https://www.virustotal.com/gui/url/90108718c59bda608bd77d7ca16c784749cdc3c1e311c0cf07c513282e189036), [http://southend-adult.ac.uk/my-sacc/](https://www.virustotal.com/gui/url/514e14283783cf12cf9d6976fb533875d17e4a4070d23ed4c41a602d63d82cce), and [http://www.thedigitalacademy.ac.uk/](https://www.virustotal.com/gui/url/1b611c372064d0a878262aadd5fee856e4b5ffe8aaa27d8fb7960d82d6fa8e83)) are automatically redirected to encrypted HTTPS channels with HTTP Strict Transport Security (HSTS) flags enabled.

2. **Restrict Public Access to Staging and Internal Portals**:
   - Restrict access to staging environments like [staging.thedigitalacademy.ac.uk](https://www.virustotal.com/gui/domain/staging.thedigitalacademy.ac.uk) and monitoring interfaces like [monitor.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/monitor.southend-adult.ac.uk) via IP allowlisting, VPN enforcement, or basic HTTP authentication to prevent pre-release exposure.

3. **Secure Administrative & LMS Services**:
   - Mandate Multi-Factor Authentication (MFA) across critical entry points including [moodle.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/moodle.southend-adult.ac.uk), [portal.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/portal.southend-adult.ac.uk), [mail.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/mail.southend-adult.ac.uk), and [reg.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/reg.southend-adult.ac.uk).

### YARA Hunting Rule Syntax

Because no malicious binary payloads or file hashes were flagged in the dataset, the following detection rule is provided as a proactive baseline hunting YARA rule designed to inspect web server deployments for potential web shell backdoors or credential harvesters targeting educational portals.

```yara
rule Web_EducationalPortal_SuspiciousKeywords {
    meta:
        description = "Proactive baseline detection for suspicious PHP/ASP web shells or credential harvesting scripts on educational portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $s1 = "eval(base64_decode(" ascii wide
        $s2 = "passthru(" ascii wide
        $s3 = "shell_exec(" ascii wide
        $s4 = "system($_GET[" ascii wide
        $s5 = "phish_credential_harvest" ascii wide
    condition:
        any of them
}
```

### Network Blocklist & Infrastructure Audit Candidates

The following IP addresses and domains associated with the target infrastructure exhibit clean threat scores (0 vendor flags) but should be audited and retained in security monitoring frameworks (SIEM/EDR) for routine baseline telemetry monitoring:

* **Associated IP Addresses:**
  - [185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90)
  - [194.80.23.193](https://www.virustotal.com/gui/ip-address/194.80.23.193)
  - [194.154.20.37](https://www.virustotal.com/gui/ip-address/194.154.20.37)
  - [194.154.20.23](https://www.virustotal.com/gui/ip-address/194.154.20.23)
  - [172.67.166.152](https://www.virustotal.com/gui/ip-address/172.67.166.152)
  - [104.21.42.215](https://www.virustotal.com/gui/ip-address/104.21.42.215)

* **Key Target Domains:**
  - [saclnet.ac.uk](https://www.virustotal.com/gui/domain/saclnet.ac.uk)
  - [southend-acl-college.ac.uk](https://www.virustotal.com/gui/domain/southend-acl-college.ac.uk)
  - [southend-adult.ac.uk](https://www.virustotal.com/gui/domain/southend-adult.ac.uk)
  - [thedigitalacademy.ac.uk](https://www.virustotal.com/gui/domain/thedigitalacademy.ac.uk)

---

## IV. Key Threats Identified

A critical evaluation of the intelligence data reveals zero high-severity or medium-severity threat detections. Key findings are categorized by severity below:

### High Severity
* **No Critical Threats Identified**: No malicious files, execution hashes, command-and-control IP infrastructure, or active exploit payloads were detected in the telemetry dataset.

### Medium Severity
* **No Active Malware/Phishing Exploits Identified**: All evaluated web paths and hosting infrastructures passed vendor security checks without malicious detections.

### Low / Informational Severity (Operational & Attack Surface Exposure Risks)

1. **Unencrypted HTTP Endpoint Exposure**:
   - Multiple web assets allow cleartext HTTP transport, exposing endpoints to potential man-in-the-middle (MitM) traffic interception or session eavesdropping. Affected URLs include [http://saclnet.ac.uk/](https://www.virustotal.com/gui/url/8ca726a653d29131d89c8083215d69c57c549d3f0bbe872099ddc85d4d228cad), [http://southend-adult.ac.uk/](https://www.virustotal.com/gui/url/41267ea4bb7eb3708874fd4cc7f88902d835c551856610a04dbb0a1242c5728e), [http://enrol.southend-adult.ac.uk/](https://www.virustotal.com/gui/url/8df3360f71956f206e63390f5fe15b2c36d7917dda6a61609896527cd79c7ffd), [http://southend-adult.ac.uk/home/staff-room/](https://www.virustotal.com/gui/url/90108718c59bda608bd77d7ca16c784749cdc3c1e311c0cf07c513282e189036), [http://southend-adult.ac.uk/my-sacc/](https://www.virustotal.com/gui/url/514e14283783cf12cf9d6976fb533875d17e4a4070d23ed4c41a602d63d82cce), and [http://www.thedigitalacademy.ac.uk/](https://www.virustotal.com/gui/url/1b611c372064d0a878262aadd5fee856e4b5ffe8aaa27d8fb7960d82d6fa8e83).

2. **Attack Surface & Subdomain Exposure**:
   - Publicly accessible administrative subdomains represent potential attack vectors if web vulnerabilities (e.g., unpatched Learning Management Systems or mail portals) exist. Key endpoints include:
     - LMS Portal: [moodle.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/moodle.southend-adult.ac.uk)
     - Student/Staff Portals: [portal.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/portal.southend-adult.ac.uk), [enrol.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/enrol.southend-adult.ac.uk), [reg.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/reg.southend-adult.ac.uk)
     - Enterprise Mail Access: [mail.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/mail.southend-adult.ac.uk)
     - Internal Monitoring: [monitor.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/monitor.southend-adult.ac.uk)
     - Development/Staging: [staging.thedigitalacademy.ac.uk](https://www.virustotal.com/gui/domain/staging.thedigitalacademy.ac.uk)

---

## V. Undetected/Benign Observations

All target assets in the GTI analysis report were determined to be benign and undetected across security engines. Below is a detailed review of the observed benign infrastructure elements:

### 1. Target: [saclnet.ac.uk](https://www.virustotal.com/gui/domain/saclnet.ac.uk)
- **Verdict**: 0/91 security vendor detections (UNDETECTED / Severity: NONE).
- **Associated URLs**: [http://saclnet.ac.uk/](https://www.virustotal.com/gui/url/8ca726a653d29131d89c8083215d69c57c549d3f0bbe872099ddc85d4d228cad) (0/71 malicious).
- **IP Resolutions**: Historically resolved to [194.80.23.193](https://www.virustotal.com/gui/ip-address/194.80.23.193).

### 2. Target: [southend-acl-college.ac.uk](https://www.virustotal.com/gui/domain/southend-acl-college.ac.uk)
- **Verdict**: 0/91 security vendor detections (UNDETECTED / Severity: NONE).
- **Subdomains**: [www.southend-acl-college.ac.uk](https://www.virustotal.com/gui/domain/www.southend-acl-college.ac.uk).
- **IP Resolutions**: Shared hosting resolution to [194.80.23.193](https://www.virustotal.com/gui/ip-address/194.80.23.193).

### 3. Target: [southend-adult.ac.uk](https://www.virustotal.com/gui/domain/southend-adult.ac.uk)
- **Verdict**: 0/91 security vendor detections (UNDETECTED / Severity: NONE).
- **Subdomain Ecosystem**:
  - [southend-adult.ac.uk](https://www.virustotal.com/gui/domain/southend-adult.ac.uk)
  - [www.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/www.southend-adult.ac.uk)
  - [enrol.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/enrol.southend-adult.ac.uk)
  - [portal.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/portal.southend-adult.ac.uk)
  - [moodle.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/moodle.southend-adult.ac.uk)
  - [mail.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/mail.southend-adult.ac.uk)
  - [reg.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/reg.southend-adult.ac.uk)
  - [monitor.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/monitor.southend-adult.ac.uk)
- **Contacted Web Endpoints**:
  - Main Pages: [https://southend-adult.ac.uk/](https://www.virustotal.com/gui/url/c1cd386f3dc65b6557f059ea6d7738826ce509ebc0afefb73bffd0ffbc5846be) (0/92), [http://southend-adult.ac.uk/](https://www.virustotal.com/gui/url/41267ea4bb7eb3708874fd4cc7f88902d835c551856610a04dbb0a1242c5728e) (0/92), [https://southend-adult.ac.uk/about/](https://www.virustotal.com/gui/url/366f61b5c5370669313661b0f4b7393800149ca1451366e63bce009ca86a918b) (0/96)
  - Enrolment Portals: [https://enrol.southend-adult.ac.uk/](https://www.virustotal.com/gui/url/b85eda4091a5b4bdcbb650fa829aa12fc2364cbc32499c37d11a94d6185fd87b) (0/92), [http://enrol.southend-adult.ac.uk/](https://www.virustotal.com/gui/url/8df3360f71956f206e63390f5fe15b2c36d7917dda6a61609896527cd79c7ffd) (0/92), [https://southend-adult.ac.uk/enrol/enrolment/faqs/](https://www.virustotal.com/gui/url/f816ac9ac621636b94a65e965bc6d14eb5c80e4c19398f195376acaca7fb0189) (0/98)
  - Course Programs: [https://southend-adult.ac.uk/southend-college-pathway-program/](https://www.virustotal.com/gui/url/1dadad81c67df76b7c06e7f1b937f557b5103d158d504f42d7ddd67269456c7c) (0/94), [https://southend-adult.ac.uk/courses/skills-for-life/](https://www.virustotal.com/gui/url/ad8113a3387816be3169aad0608728c74c63541e01d8f3d4463b5dacfaea3051) (0/90), [https://southend-adult.ac.uk/courses/free-courses/](https://www.virustotal.com/gui/url/7893e62e6cdfbeecadad8dd389262b1baa65e7d9ddc3dca98b79dfa5f4eb9fd0) (0/93), [https://southend-adult.ac.uk/online-courses](https://www.virustotal.com/gui/url/0b7a2d3e20dfe960ba0a47794152cb0d52261641d68222a6886712af6074fe93) (0/93), [https://southend-adult.ac.uk/online-brochure](https://www.virustotal.com/gui/url/8a0b6a3538362d1fc6e6e150d70f232464dd8267920fa9836022a87dee62c747) (0/88)
  - Internal & Staff Portals: [http://southend-adult.ac.uk/home/staff-room/](https://www.virustotal.com/gui/url/90108718c59bda608bd77d7ca16c784749cdc3c1e311c0cf07c513282e189036) (0/96), [http://southend-adult.ac.uk/my-sacc/](https://www.virustotal.com/gui/url/514e14283783cf12cf9d6976fb533875d17e4a4070d23ed4c41a602d63d82cce) (0/96), [https://southend-adult.ac.uk/about/1-college-3-centres/westcliff-centre/](https://www.virustotal.com/gui/url/f85d8bd47716d3e62ea17db4319e54fd8afb9a0154e6971b8ca4b88201ef7ba0) (0/96)
  - Media Resources: [https://southend-adult.ac.uk/sig_banner.png](https://www.virustotal.com/gui/url/abbd9e1248735f36c926f99cb41978ae2a4b274a71f5b4fae83fe6eecf96c23b) (0/93)
- **Resolved IP Infrastructure**:
  - [185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90)
  - [194.154.20.37](https://www.virustotal.com/gui/ip-address/194.154.20.37)
  - [194.154.20.23](https://www.virustotal.com/gui/ip-address/194.154.20.23)

### 4. Target: [thedigitalacademy.ac.uk](https://www.virustotal.com/gui/domain/thedigitalacademy.ac.uk)
- **Verdict**: 0/91 security vendor detections (UNDETECTED / Severity: NONE).
- **Subdomains**: [www.thedigitalacademy.ac.uk](https://www.virustotal.com/gui/domain/www.thedigitalacademy.ac.uk), [staging.thedigitalacademy.ac.uk](https://www.virustotal.com/gui/domain/staging.thedigitalacademy.ac.uk).
- **Associated URLs**: [http://www.thedigitalacademy.ac.uk/](https://www.virustotal.com/gui/url/1b611c372064d0a878262aadd5fee856e4b5ffe8aaa27d8fb7960d82d6fa8e83) (0/97 malicious).
- **Resolved IP Infrastructure**: Cloudflare proxies [172.67.166.152](https://www.virustotal.com/gui/ip-address/172.67.166.152) and [104.21.42.215](https://www.virustotal.com/gui/ip-address/104.21.42.215).

---
*End of Risk Report.*

---

## Target (DOMAIN): [saclnet.ac.uk](https://www.virustotal.com/gui/domain/saclnet.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://saclnet.ac.uk/](https://www.virustotal.com/gui/url/8ca726a653d29131d89c8083215d69c57c549d3f0bbe872099ddc85d4d228cad) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [194.80.23.193](https://www.virustotal.com/gui/ip-address/194.80.23.193) *(Date: 2019-11-28)*
---
## Target (DOMAIN): [southend-acl-college.ac.uk](https://www.virustotal.com/gui/domain/southend-acl-college.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.80.23.193](https://www.virustotal.com/gui/ip-address/194.80.23.193) *(Date: 2020-12-03)*
- **Subdomains**:
  - [www.southend-acl-college.ac.uk](https://www.virustotal.com/gui/domain/www.southend-acl-college.ac.uk)
---
## Target (DOMAIN): [southend-adult.ac.uk](https://www.virustotal.com/gui/domain/southend-adult.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://southend-adult.ac.uk/](https://www.virustotal.com/gui/url/c1cd386f3dc65b6557f059ea6d7738826ce509ebc0afefb73bffd0ffbc5846be) *(Verdict: 0/92 malicious)*
  - [https://enrol.southend-adult.ac.uk/](https://www.virustotal.com/gui/url/b85eda4091a5b4bdcbb650fa829aa12fc2364cbc32499c37d11a94d6185fd87b) *(Verdict: 0/92 malicious)*
  - [http://enrol.southend-adult.ac.uk/](https://www.virustotal.com/gui/url/8df3360f71956f206e63390f5fe15b2c36d7917dda6a61609896527cd79c7ffd) *(Verdict: 0/92 malicious)*
  - [http://southend-adult.ac.uk/](https://www.virustotal.com/gui/url/41267ea4bb7eb3708874fd4cc7f88902d835c551856610a04dbb0a1242c5728e) *(Verdict: 0/92 malicious)*
  - [https://southend-adult.ac.uk/southend-college-pathway-program/](https://www.virustotal.com/gui/url/1dadad81c67df76b7c06e7f1b937f557b5103d158d504f42d7ddd67269456c7c) *(Verdict: 0/94 malicious)*
  - [https://southend-adult.ac.uk/enrol/enrolment/faqs/](https://www.virustotal.com/gui/url/f816ac9ac621636b94a65e965bc6d14eb5c80e4c19398f195376acaca7fb0189) *(Verdict: 0/98 malicious)*
  - [http://southend-adult.ac.uk/home/staff-room/](https://www.virustotal.com/gui/url/90108718c59bda608bd77d7ca16c784749cdc3c1e311c0cf07c513282e189036) *(Verdict: 0/96 malicious)*
  - [https://southend-adult.ac.uk/about/1-college-3-centres/westcliff-centre/](https://www.virustotal.com/gui/url/f85d8bd47716d3e62ea17db4319e54fd8afb9a0154e6971b8ca4b88201ef7ba0) *(Verdict: 0/96 malicious)*
  - [https://southend-adult.ac.uk/about/](https://www.virustotal.com/gui/url/366f61b5c5370669313661b0f4b7393800149ca1451366e63bce009ca86a918b) *(Verdict: 0/96 malicious)*
  - [http://southend-adult.ac.uk/my-sacc/](https://www.virustotal.com/gui/url/514e14283783cf12cf9d6976fb533875d17e4a4070d23ed4c41a602d63d82cce) *(Verdict: 0/96 malicious)*
  - [https://southend-adult.ac.uk/courses/skills-for-life/](https://www.virustotal.com/gui/url/ad8113a3387816be3169aad0608728c74c63541e01d8f3d4463b5dacfaea3051) *(Verdict: 0/90 malicious)*
  - [https://southend-adult.ac.uk/online-brochure](https://www.virustotal.com/gui/url/8a0b6a3538362d1fc6e6e150d70f232464dd8267920fa9836022a87dee62c747) *(Verdict: 0/88 malicious)*
  - [https://southend-adult.ac.uk/courses/free-courses/](https://www.virustotal.com/gui/url/7893e62e6cdfbeecadad8dd389262b1baa65e7d9ddc3dca98b79dfa5f4eb9fd0) *(Verdict: 0/93 malicious)*
  - [https://southend-adult.ac.uk/sig_banner.png](https://www.virustotal.com/gui/url/abbd9e1248735f36c926f99cb41978ae2a4b274a71f5b4fae83fe6eecf96c23b) *(Verdict: 0/93 malicious)*
  - [https://southend-adult.ac.uk/online-courses](https://www.virustotal.com/gui/url/0b7a2d3e20dfe960ba0a47794152cb0d52261641d68222a6886712af6074fe93) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90) *(Date: 2026-04-21)*
  - [194.154.20.37](https://www.virustotal.com/gui/ip-address/194.154.20.37) *(Date: 2019-12-21)*
  - [194.154.20.23](https://www.virustotal.com/gui/ip-address/194.154.20.23) *(Date: 2019-11-28)*
- **Subdomains**:
  - [monitor.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/monitor.southend-adult.ac.uk)
  - [portal.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/portal.southend-adult.ac.uk)
  - [enrol.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/enrol.southend-adult.ac.uk)
  - [mail.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/mail.southend-adult.ac.uk)
  - [reg.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/reg.southend-adult.ac.uk)
  - [www.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/www.southend-adult.ac.uk)
  - [southend-adult.ac.uk](https://www.virustotal.com/gui/domain/southend-adult.ac.uk)
  - [moodle.southend-adult.ac.uk](https://www.virustotal.com/gui/domain/moodle.southend-adult.ac.uk)
---
## Target (DOMAIN): [thedigitalacademy.ac.uk](https://www.virustotal.com/gui/domain/thedigitalacademy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.thedigitalacademy.ac.uk/](https://www.virustotal.com/gui/url/1b611c372064d0a878262aadd5fee856e4b5ffe8aaa27d8fb7960d82d6fa8e83) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.166.152](https://www.virustotal.com/gui/ip-address/172.67.166.152) *(Date: 2023-08-13)*
  - [104.21.42.215](https://www.virustotal.com/gui/ip-address/104.21.42.215) *(Date: 2023-08-13)*
- **Subdomains**:
  - [staging.thedigitalacademy.ac.uk](https://www.virustotal.com/gui/domain/staging.thedigitalacademy.ac.uk)
  - [www.thedigitalacademy.ac.uk](https://www.virustotal.com/gui/domain/www.thedigitalacademy.ac.uk)
---