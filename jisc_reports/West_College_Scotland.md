# GTI Analysis Report
Generated on: 2026-07-31 13:49:12


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Institutional Infrastructure Assessment

**Generated on:** 2026-07-31 13:49:12  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Source Telemetry:** VirusTotal / Google Threat Intelligence (GTI)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on primary and legacy domain assets belonging to **West College Scotland** and its associated historical institutions. The evaluated infrastructure encompasses five main target domain nodes: [clydebank.ac.uk](https://www.virustotal.com/gui/domain/clydebank.ac.uk), [reid-kerr.ac.uk](https://www.virustotal.com/gui/domain/reid-kerr.ac.uk), [reidkerr.ac.uk](https://www.virustotal.com/gui/domain/reidkerr.ac.uk), [wcs.ac.uk](https://www.virustotal.com/gui/domain/wcs.ac.uk), and [westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/westcollegescotland.ac.uk).

### Key Findings & Global Assessment
- **Overall Threat Level**: **NONE / CLEAN** (Assessment Verdict: **UNDETECTED**)
- **Vendor Flag Consensus**: Across 91 independent security vendor engines evaluated per domain target, **0/91** vendors flagged any of the domains as malicious or suspicious.
- **URL Analysis**: Evaluated URLs—including institutional landing pages, Virtual Learning Environments (VLEs), and portal endpoints—show zero detections across up to 98 detection engines.
- **IP Infrastructure**: Resolved IP addresses, including Microsoft Azure cloud endpoints ([51.137.163.33](https://www.virustotal.com/gui/ip-address/51.137.163.33), [51.140.210.96](https://www.virustotal.com/gui/ip-address/51.140.210.96), [104.45.81.79](https://www.virustotal.com/gui/ip-address/104.45.81.79)) and legacy host IPs ([194.168.4.220](https://www.virustotal.com/gui/ip-address/194.168.4.220)), exhibit benign threat profiles.

### Strategic Risk Implications
While no immediate malware distribution, command-and-control (C2) activity, or phishing campaigns were detected on these infrastructure assets, educational institutions remain high-value targets for credential harvesting, initial access brokers, and ransomware operators. The expansive attack surface—encompassing legacy domains ([clydebank.ac.uk](https://www.virustotal.com/gui/domain/clydebank.ac.uk) and [reidkerr.ac.uk](https://www.virustotal.com/gui/domain/reidkerr.ac.uk)), remote access solutions (e.g., [aovpn1.wcs.ac.uk](https://www.virustotal.com/gui/domain/aovpn1.wcs.ac.uk), [vpn3.wcs.ac.uk](https://www.virustotal.com/gui/domain/vpn3.wcs.ac.uk)), and archived learning platforms ([moodlearchive2023.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/moodlearchive2023.westcollegescotland.ac.uk))—requires stringent posture management to prevent subdomain takeover or unauthorized exposure of unpatched systems.

---

## II. Threat Actors and Campaigns

### Deep Threat Actor Analysis
Based on the aggregated GTI dataset, **no explicit Threat Actors (APTs or Cybercrime groups)** are currently associated with the targeted infrastructure. 

### Campaign Attribution
No active or historical cyber campaigns were flagged in connection with [westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/westcollegescotland.ac.uk) or its regional aliases ([clydebank.ac.uk](https://www.virustotal.com/gui/domain/clydebank.ac.uk), [reid-kerr.ac.uk](https://www.virustotal.com/gui/domain/reid-kerr.ac.uk), [reidkerr.ac.uk](https://www.virustotal.com/gui/domain/reidkerr.ac.uk), [wcs.ac.uk](https://www.virustotal.com/gui/domain/wcs.ac.uk)). 

**Analyst Assessment**: The infrastructure analyzed represents legitimate academic IT resources for further and higher education in Scotland. The lack of threat actor association indicates that these platforms have not recently been compromised for use as watering holes, phishing proxies, or malware hosting infrastructure. Continual monitoring remains necessary due to common adversary tactics targeting UK higher education infrastructure.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Legacy Domain & Subdomain Decommissioning Audit**:
   - Audit legacy domains such as [reidkerr.ac.uk](https://www.virustotal.com/gui/domain/reidkerr.ac.uk) and [clydebank.ac.uk](https://www.virustotal.com/gui/domain/clydebank.ac.uk) to ensure DNS records do not point to dangling external IPs or unmaintained servers, preventing Subdomain Takeover attacks.
2. **Remote Access & Gateway Hardening**:
   - Enforce strict Multi-Factor Authentication (MFA) and zero-trust policies on remote access endpoints such as [aovpn1.wcs.ac.uk](https://www.virustotal.com/gui/domain/aovpn1.wcs.ac.uk), [vpn3.wcs.ac.uk](https://www.virustotal.com/gui/domain/vpn3.wcs.ac.uk), [gateway.wcs.ac.uk](https://www.virustotal.com/gui/domain/gateway.wcs.ac.uk), and [gateway2.wcs.ac.uk](https://www.virustotal.com/gui/domain/gateway2.wcs.ac.uk).
3. **Archived Web Application Isolation**:
   - Web applications maintaining historical data (e.g., [moodlearchive2023.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/moodlearchive2023.westcollegescotland.ac.uk), [moodlearchive2021.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/moodlearchive2021.westcollegescotland.ac.uk), [wdcvlearchive.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/wdcvlearchive.westcollegescotland.ac.uk)) must be isolated behind Web Application Firewalls (WAF) or restricted network access lists (ACLs) to avoid exploitation of outdated software components.
4. **Email Security Posture Enforcement**:
   - Ensure explicit DMARC (`p=reject`), DKIM, and SPF enforcement across mail-related domains including [mailhost.reid-kerr.ac.uk](https://www.virustotal.com/gui/domain/mailhost.reid-kerr.ac.uk), [mail.clydebank.ac.uk](https://www.virustotal.com/gui/domain/mail.clydebank.ac.uk), [smtp.wcs.ac.uk](https://www.virustotal.com/gui/domain/smtp.wcs.ac.uk), and [mailer.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/mailer.reidkerr.ac.uk).

### YARA Detection Rules
Because no malicious payloads or binaries were identified in the GTI data dump, the following draft YARA rule is created for proactive defense. It provides threat hunting capabilities to detect potential credential-harvesting phishing kits spoofing academic portals (such as Moodle or webmail endpoints).

```yara
rule Academic_Portal_Phishing_Indicator {
    meta:
        description = "Detects generic phishing and credential harvesting artifacts impersonating educational portals"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        version = "1.0"
    strings:
        $login_form = "<form" ascii wide nocase
        $pass_field = "type=\"password\"" ascii wide nocase
        $brand_1 = "West College Scotland" ascii wide nocase
        $brand_2 = "moodle" ascii wide nocase
        $brand_3 = "webmail" ascii wide nocase
        $suspicious_eval = "eval(function(p,a,c,k,e,d)" ascii wide
        $phish_kit = "login_submit" ascii wide nocase
    condition:
        uint16(0) == 0x213C or uint16(0) == 0x3C21 // HTML file indicators ("<!" or "!")
        and $login_form
        and $pass_field
        and 1 of ($brand_*)
        and ($suspicious_eval or $phish_kit)
}
```

### Network Blocklist Candidates
*Note: None of the domains or IP addresses in the evaluated telemetry were flagged as malicious by security vendors. The IPs below are listed for infrastructural baseline tracking rather than active blocking.*

- **Malicious Blocklist Candidates**: `0 Candidates Found` (Telemetry contains zero malicious domains or IPs).
- **Infrastructural Baseline IPs (Monitor / Whitelist Validation)**:
  - [51.137.163.33](https://www.virustotal.com/gui/ip-address/51.137.163.33) (Microsoft Azure UK South)
  - [51.140.210.96](https://www.virustotal.com/gui/ip-address/51.140.210.96) (Microsoft Azure UK South)
  - [104.45.81.79](https://www.virustotal.com/gui/ip-address/104.45.81.79) (Microsoft Azure North Europe)
  - [194.168.4.220](https://www.virustotal.com/gui/ip-address/194.168.4.220) (Legacy Resolution)

---

## IV. Key Threats Identified

The evaluated dataset was analyzed and categorized by threat severity levels:

### 1. Critical Severity Threats
* **Count**: 0
* **Analysis**: No critical threat payloads, ransomware samples, or malicious C2 communications were identified.

### 2. High Severity Threats
* **Count**: 0
* **Analysis**: No high-severity trojans, backdoors, or exploit attempts were detected.

### 3. Medium Severity Threats
* **Count**: 0
* **Analysis**: No medium-severity adware, potentially unwanted applications (PUAs), or suspicious scripts were detected.

### 4. Low Severity Threats / Exposure Informational Risks
* **Count**: 0 Direct Malicious Artifacts.
* **Informational Surface Exposure Analysis**:
  - **Exposed Remote Access Endpoints**: VPN portals such as [aovpn1.wcs.ac.uk](https://www.virustotal.com/gui/domain/aovpn1.wcs.ac.uk) and [vpn3.wcs.ac.uk](https://www.virustotal.com/gui/domain/vpn3.wcs.ac.uk) increase the organization's remote exposure surface.
  - **Archived Virtual Learning Environments**: Subdomains like [moodlearchive2023.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/moodlearchive2023.westcollegescotland.ac.uk), [moodlearchive2021.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/moodlearchive2021.westcollegescotland.ac.uk), and [wdcvlearchive.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/wdcvlearchive.westcollegescotland.ac.uk) run legacy software that may accumulate unpatched vulnerabilities if not strictly monitored.

---

## V. Undetected/Benign Observations

All assets identified within the GTI report returned a **0-detection verdict**, confirming that the infrastructure is operating under standard benign conditions. Below is an categorized analysis of the observed infrastructure:

### 1. Primary Institutional Domains & Web Endpoints
- **Primary Domain**: [westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/westcollegescotland.ac.uk) (0/91 vendors flagged)
  - Associated clean URLs: [https://westcollegescotland.ac.uk/](https://www.virustotal.com/gui/url/780de046e2e548b5ae97c2e3f4352c1536f90eedadbb8d913df99f2e259b26fa), [https://www.westcollegescotland.ac.uk/](https://www.virustotal.com/gui/url/313dd1357abe09176221772f62f4e0df79aba7f047e8965c75f8fe9f0a2b12ae), [http://westcollegescotland.ac.uk/](https://www.virustotal.com/gui/url/c7ab984b05d2cc597638c9e22eb408f5b267d8c7651668eedfc1c24b38808985), and [http://www.westcollegescotland.ac.uk/](https://www.virustotal.com/gui/url/c1eda57b3ea7b5c764b8c45644edf61bcf02c4b88d1cc4f92a662887592e5b21).
  - Resolved Cloud IPs: [51.137.163.33](https://www.virustotal.com/gui/ip-address/51.137.163.33), [51.140.210.96](https://www.virustotal.com/gui/ip-address/51.140.210.96), and [104.45.81.79](https://www.virustotal.com/gui/ip-address/104.45.81.79).
- **Shortened Domain Target**: [wcs.ac.uk](https://www.virustotal.com/gui/domain/wcs.ac.uk) (0/91 vendors flagged)
  - Associated clean URLs: [http://wcs.ac.uk/](https://www.virustotal.com/gui/url/377b2684a7d3fa014ac0bf992f41019d9ae6fae35e3dde36193ee7616ee5f400) and user email endpoint [http://colette.smith@wcs.ac.uk/](https://www.virustotal.com/gui/url/0f8e8c047dc538240ab17fa5f318229f0f5507d6959c0d3401cfb82196e6218e).

### 2. Legacy Merged Entity Domains
- **Clydebank Assets**: [clydebank.ac.uk](https://www.virustotal.com/gui/domain/clydebank.ac.uk) (0/91 vendors flagged)
  - Operational subdomains: [www.clydebank.ac.uk](https://www.virustotal.com/gui/domain/www.clydebank.ac.uk), [mail.clydebank.ac.uk](https://www.virustotal.com/gui/domain/mail.clydebank.ac.uk), [webmail.clydebank.ac.uk](https://www.virustotal.com/gui/domain/webmail.clydebank.ac.uk), [orps1.clydebank.ac.uk](https://www.virustotal.com/gui/domain/orps1.clydebank.ac.uk), [orps2.clydebank.ac.uk](https://www.virustotal.com/gui/domain/orps2.clydebank.ac.uk), [moodle.clydebank.ac.uk](https://www.virustotal.com/gui/domain/moodle.clydebank.ac.uk), [hronline.clydebank.ac.uk](https://www.virustotal.com/gui/domain/hronline.clydebank.ac.uk), and [funding.clydebank.ac.uk](https://www.virustotal.com/gui/domain/funding.clydebank.ac.uk).
- **Reid Kerr Assets**: [reid-kerr.ac.uk](https://www.virustotal.com/gui/domain/reid-kerr.ac.uk) & [reidkerr.ac.uk](https://www.virustotal.com/gui/domain/reidkerr.ac.uk) (0/91 vendors flagged)
  - Historical resolution: [194.168.4.220](https://www.virustotal.com/gui/ip-address/194.168.4.220).
  - Subdomain infrastructure: [mailhost.reid-kerr.ac.uk](https://www.virustotal.com/gui/domain/mailhost.reid-kerr.ac.uk), [mail.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/mail.reidkerr.ac.uk), [mailer.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/mailer.reidkerr.ac.uk), [portal.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/portal.reidkerr.ac.uk), [gate.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/gate.reidkerr.ac.uk), [college.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/college.reidkerr.ac.uk), [studentsupport.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/studentsupport.reidkerr.ac.uk), [blended.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/blended.reidkerr.ac.uk), [wg.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/wg.reidkerr.ac.uk), [web.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/web.reidkerr.ac.uk), [mrw.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/mrw.reidkerr.ac.uk), [ws1153.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/ws1153.reidkerr.ac.uk), [heritage.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/heritage.reidkerr.ac.uk), [tech.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/tech.reidkerr.ac.uk), [columbus.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/columbus.reidkerr.ac.uk), and [cams.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/cams.reidkerr.ac.uk).

### 3. Student Services, Learning & HR Application Subdomains
- **Learning Platforms**:
  - [https://moodle.westcollegescotland.ac.uk/](https://www.virustotal.com/gui/url/f8d029b3d0443dbb9b4383439248a41d6933fae5a7839f79cbde65d79691200c)
  - [http://moodlearchive2023.westcollegescotland.ac.uk/](https://www.virustotal.com/gui/url/a8b285cae09a1b01d1386ea4ba963206c990865e68c8ccf9e29aead5719b845a)
  - [http://dls.westcollegescotland.ac.uk/](https://www.virustotal.com/gui/url/11e472c0c070551dbc10a41ee7ed532d0100e71ef2ec7ebcdf3e39d2ee682ef0)
  - [https://dls.westcollegescotland.ac.uk/](https://www.virustotal.com/gui/url/375c89d3374a63f5be933a0105c871b61a8515f6a42c34687968db4249542492)
  - [ilearn4.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/ilearn4.westcollegescotland.ac.uk)
  - [mydispense.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/mydispense.westcollegescotland.ac.uk)
- **Student & Staff Portals**:
  - [myfunding.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/myfunding.westcollegescotland.ac.uk)
  - [staffroom.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/staffroom.westcollegescotland.ac.uk)
  - [launchpad.wcs.ac.uk](https://www.virustotal.com/gui/domain/launchpad.wcs.ac.uk)
  - [pcbooking.wcs.ac.uk](https://www.virustotal.com/gui/domain/pcbooking.wcs.ac.uk)
  - [evolve.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/evolve.westcollegescotland.ac.uk)
  - [sd.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/sd.westcollegescotland.ac.uk)
  - [mc.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/mc.westcollegescotland.ac.uk)

### 4. Administrative, Authentication, and Infrastructure Services
- **Direct Access / Gateway Nodes**:
  - [https://da.westcollegescotland.ac.uk/](https://www.virustotal.com/gui/url/fd9882468517b665874061b13c3d2d1446ae0d89afe9574baf2c5d23c887f45f)
  - [https://da1.westcollegescotland.ac.uk/](https://www.virustotal.com/gui/url/be2cbfe60fd63a45bfee94d82fb2ff11bea7e0239dd6b3645b3f9e50a79c8017)
  - [da5.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/da5.westcollegescotland.ac.uk)
  - [rrc-da-03.wcs.ac.uk](https://www.virustotal.com/gui/domain/rrc-da-03.wcs.ac.uk)
  - [rrc-vgw-01.wcs.ac.uk](https://www.virustotal.com/gui/domain/rrc-vgw-01.wcs.ac.uk)
  - [qqc-vgw-01.wcs.ac.uk](https://www.virustotal.com/gui/domain/qqc-vgw-01.wcs.ac.uk)
- **Email, Discovery & Antivirus Endpoints**:
  - [autodiscover.wcs.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.wcs.ac.uk)
  - [autodiscover.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.westcollegescotland.ac.uk)
  - [msoid.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/msoid.westcollegescotland.ac.uk)
  - [lyncdiscover.wcs.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.wcs.ac.uk)
  - [smtp.wcs.ac.uk](https://www.virustotal.com/gui/domain/smtp.wcs.ac.uk)
  - [av.wcs.ac.uk](https://www.virustotal.com/gui/domain/av.wcs.ac.uk)
  - [av2.wcs.ac.uk](https://www.virustotal.com/gui/domain/av2.wcs.ac.uk)
  - [localhost.wcs.ac.uk](https://www.virustotal.com/gui/domain/localhost.wcs.ac.uk)
  - [localhost.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/localhost.westcollegescotland.ac.uk)

**Conclusion**: The target organization demonstrates clean operational status across its digital footprint. Maintaining routine domain security audits, WAF protection, and MFA policies across these identified endpoints will ensure continued operational security against emerging threats.

---

## Target (DOMAIN): [clydebank.ac.uk](https://www.virustotal.com/gui/domain/clydebank.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [orps2.clydebank.ac.uk](https://www.virustotal.com/gui/domain/orps2.clydebank.ac.uk)
  - [webmail.clydebank.ac.uk](https://www.virustotal.com/gui/domain/webmail.clydebank.ac.uk)
  - [moodle.clydebank.ac.uk](https://www.virustotal.com/gui/domain/moodle.clydebank.ac.uk)
  - [orps1.clydebank.ac.uk](https://www.virustotal.com/gui/domain/orps1.clydebank.ac.uk)
  - [hronline.clydebank.ac.uk](https://www.virustotal.com/gui/domain/hronline.clydebank.ac.uk)
  - [mail.clydebank.ac.uk](https://www.virustotal.com/gui/domain/mail.clydebank.ac.uk)
  - [funding.clydebank.ac.uk](https://www.virustotal.com/gui/domain/funding.clydebank.ac.uk)
  - [www.clydebank.ac.uk](https://www.virustotal.com/gui/domain/www.clydebank.ac.uk)
---
## Target (DOMAIN): [reid-kerr.ac.uk](https://www.virustotal.com/gui/domain/reid-kerr.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [mailhost.reid-kerr.ac.uk](https://www.virustotal.com/gui/domain/mailhost.reid-kerr.ac.uk)
---
## Target (DOMAIN): [reidkerr.ac.uk](https://www.virustotal.com/gui/domain/reidkerr.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.168.4.220](https://www.virustotal.com/gui/ip-address/194.168.4.220) *(Date: 2019-09-12)*
- **Subdomains**:
  - [wg.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/wg.reidkerr.ac.uk)
  - [web.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/web.reidkerr.ac.uk)
  - [mrw.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/mrw.reidkerr.ac.uk)
  - [blended.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/blended.reidkerr.ac.uk)
  - [studentsupport.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/studentsupport.reidkerr.ac.uk)
  - [ws1153.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/ws1153.reidkerr.ac.uk)
  - [college.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/college.reidkerr.ac.uk)
  - [heritage.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/heritage.reidkerr.ac.uk)
  - [tech.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/tech.reidkerr.ac.uk)
  - [gate.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/gate.reidkerr.ac.uk)
  - [portal.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/portal.reidkerr.ac.uk)
  - [mailer.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/mailer.reidkerr.ac.uk)
  - [columbus.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/columbus.reidkerr.ac.uk)
  - [mail.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/mail.reidkerr.ac.uk)
  - [cams.reidkerr.ac.uk](https://www.virustotal.com/gui/domain/cams.reidkerr.ac.uk)
---
## Target (DOMAIN): [wcs.ac.uk](https://www.virustotal.com/gui/domain/wcs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://colette.smith@wcs.ac.uk/](https://www.virustotal.com/gui/url/0f8e8c047dc538240ab17fa5f318229f0f5507d6959c0d3401cfb82196e6218e) *(Verdict: 0/95 malicious)*
  - [http://wcs.ac.uk/](https://www.virustotal.com/gui/url/377b2684a7d3fa014ac0bf992f41019d9ae6fae35e3dde36193ee7616ee5f400) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [pcbooking.wcs.ac.uk](https://www.virustotal.com/gui/domain/pcbooking.wcs.ac.uk)
  - [aovpn1.wcs.ac.uk](https://www.virustotal.com/gui/domain/aovpn1.wcs.ac.uk)
  - [rrc-da-03.wcs.ac.uk](https://www.virustotal.com/gui/domain/rrc-da-03.wcs.ac.uk)
  - [av2.wcs.ac.uk](https://www.virustotal.com/gui/domain/av2.wcs.ac.uk)
  - [av.wcs.ac.uk](https://www.virustotal.com/gui/domain/av.wcs.ac.uk)
  - [vpn3.wcs.ac.uk](https://www.virustotal.com/gui/domain/vpn3.wcs.ac.uk)
  - [gateway.wcs.ac.uk](https://www.virustotal.com/gui/domain/gateway.wcs.ac.uk)
  - [localhost.wcs.ac.uk](https://www.virustotal.com/gui/domain/localhost.wcs.ac.uk)
  - [rrc-vgw-01.wcs.ac.uk](https://www.virustotal.com/gui/domain/rrc-vgw-01.wcs.ac.uk)
  - [qqc-vgw-01.wcs.ac.uk](https://www.virustotal.com/gui/domain/qqc-vgw-01.wcs.ac.uk)
  - [smtp.wcs.ac.uk](https://www.virustotal.com/gui/domain/smtp.wcs.ac.uk)
  - [autodiscover.wcs.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.wcs.ac.uk)
  - [gateway2.wcs.ac.uk](https://www.virustotal.com/gui/domain/gateway2.wcs.ac.uk)
  - [launchpad.wcs.ac.uk](https://www.virustotal.com/gui/domain/launchpad.wcs.ac.uk)
  - [lyncdiscover.wcs.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.wcs.ac.uk)
---
## Target (DOMAIN): [westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/westcollegescotland.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://westcollegescotland.ac.uk/](https://www.virustotal.com/gui/url/780de046e2e548b5ae97c2e3f4352c1536f90eedadbb8d913df99f2e259b26fa) *(Verdict: 0/92 malicious)*
  - [http://moodlearchive2023.westcollegescotland.ac.uk/](https://www.virustotal.com/gui/url/a8b285cae09a1b01d1386ea4ba963206c990865e68c8ccf9e29aead5719b845a) *(Verdict: 0/93 malicious)*
  - [http://dls.westcollegescotland.ac.uk/](https://www.virustotal.com/gui/url/11e472c0c070551dbc10a41ee7ed532d0100e71ef2ec7ebcdf3e39d2ee682ef0) *(Verdict: 0/91 malicious)*
  - [https://moodle.westcollegescotland.ac.uk/](https://www.virustotal.com/gui/url/f8d029b3d0443dbb9b4383439248a41d6933fae5a7839f79cbde65d79691200c) *(Verdict: 0/95 malicious)*
  - [https://www.westcollegescotland.ac.uk/](https://www.virustotal.com/gui/url/313dd1357abe09176221772f62f4e0df79aba7f047e8965c75f8fe9f0a2b12ae) *(Verdict: 0/94 malicious)*
  - [https://da1.westcollegescotland.ac.uk/](https://www.virustotal.com/gui/url/be2cbfe60fd63a45bfee94d82fb2ff11bea7e0239dd6b3645b3f9e50a79c8017) *(Verdict: 0/94 malicious)*
  - [https://da.westcollegescotland.ac.uk/](https://www.virustotal.com/gui/url/fd9882468517b665874061b13c3d2d1446ae0d89afe9574baf2c5d23c887f45f) *(Verdict: 0/94 malicious)*
  - [https://dls.westcollegescotland.ac.uk/](https://www.virustotal.com/gui/url/375c89d3374a63f5be933a0105c871b61a8515f6a42c34687968db4249542492) *(Verdict: 0/94 malicious)*
  - [http://westcollegescotland.ac.uk/](https://www.virustotal.com/gui/url/c7ab984b05d2cc597638c9e22eb408f5b267d8c7651668eedfc1c24b38808985) *(Verdict: 0/92 malicious)*
  - [http://www.westcollegescotland.ac.uk/](https://www.virustotal.com/gui/url/c1eda57b3ea7b5c764b8c45644edf61bcf02c4b88d1cc4f92a662887592e5b21) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [51.137.163.33](https://www.virustotal.com/gui/ip-address/51.137.163.33) *(Date: 2025-12-12)*
  - [51.140.210.96](https://www.virustotal.com/gui/ip-address/51.140.210.96) *(Date: 2024-08-31)*
  - [104.45.81.79](https://www.virustotal.com/gui/ip-address/104.45.81.79) *(Date: 2023-01-19)*
- **Subdomains**:
  - [myfunding.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/myfunding.westcollegescotland.ac.uk)
  - [westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/westcollegescotland.ac.uk)
  - [staffroom.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/staffroom.westcollegescotland.ac.uk)
  - [mydispense.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/mydispense.westcollegescotland.ac.uk)
  - [wdcvlearchive.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/wdcvlearchive.westcollegescotland.ac.uk)
  - [sd.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/sd.westcollegescotland.ac.uk)
  - [mc.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/mc.westcollegescotland.ac.uk)
  - [moodlearchive2023.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/moodlearchive2023.westcollegescotland.ac.uk)
  - [ilearn4.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/ilearn4.westcollegescotland.ac.uk)
  - [moodlearchive2021.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/moodlearchive2021.westcollegescotland.ac.uk)
  - [evolve.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/evolve.westcollegescotland.ac.uk)
  - [autodiscover.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.westcollegescotland.ac.uk)
  - [localhost.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/localhost.westcollegescotland.ac.uk)
  - [msoid.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/msoid.westcollegescotland.ac.uk)
  - [da5.westcollegescotland.ac.uk](https://www.virustotal.com/gui/domain/da5.westcollegescotland.ac.uk)
---