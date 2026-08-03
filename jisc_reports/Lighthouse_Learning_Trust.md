# GTI Analysis Report
Generated on: 2026-07-31 13:14:43


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Target Infrastructure**: Educational Ecosystem / Lighthouse Learning Trust  
**Report Date**: July 31, 2026  
**Prepared By**: Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted across eight primary educational network domains associated with the UK-based Lighthouse Learning Trust and its affiliated institutions. The analyzed assets include [gosportmarineskillscentre.ac.uk](https://www.virustotal.com/gui/domain/gosportmarineskillscentre.ac.uk), [lighthouselearningtrust.ac.uk](https://www.virustotal.com/gui/domain/lighthouselearningtrust.ac.uk), [llt.ac.uk](https://www.virustotal.com/gui/domain/llt.ac.uk), [richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/richardtaunton.ac.uk), [richardtaunton6thformcollege.ac.uk](https://www.virustotal.com/gui/domain/richardtaunton6thformcollege.ac.uk), [richardtauntons.ac.uk](https://www.virustotal.com/gui/domain/richardtauntons.ac.uk), [stvincent.ac.uk](https://www.virustotal.com/gui/domain/stvincent.ac.uk), and [tauntons.ac.uk](https://www.virustotal.com/gui/domain/tauntons.ac.uk).

While all eight root domains currently maintain a clean vendor verdict (0/91 security engine flags), cross-infrastructure relationship mapping reveals significant risk indicators:

1. **Active Communication with Malicious Binary**: A high-risk malicious binary, [obs (488e1038a5f3...)](https://www.virustotal.com/gui/file/488e1038a5f398435d8c63ec5a84408406c80bfaf3b0dcf3ffad89dff7166bfc) (flagged as malicious by **46 out of 75** security vendors), actively communicates with [richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/richardtaunton.ac.uk).
2. **Suspicious Endpoint Activity**: The URL [http://richardtaunton6thformcollege.ac.uk/](https://www.virustotal.com/gui/url/3ab31edce1a04d393a387c4548404af842045dd3dab337172e5e61308355798f) has been flagged by a security vendor (1/96 verdict), suggesting potential minor hosting compromise or low-confidence malicious redirection.
3. **Shared Cloud Infrastructure**: Shared hosting environments exist across trust infrastructure—notably DigitalOcean IP [165.232.37.195](https://www.virustotal.com/gui/ip-address/165.232.37.195), shared between [richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/richardtaunton.ac.uk) and [stvincent.ac.uk](https://www.virustotal.com/gui/domain/stvincent.ac.uk).

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
No specific APT (Advanced Persistent Threat) group or named threat actor is explicitly attributed in the immediate dataset. However, the presence of [obs (488e1038a5f3...)](https://www.virustotal.com/gui/file/488e1038a5f398435d8c63ec5a84408406c80bfaf3b0dcf3ffad89dff7166bfc) communicating directly with [richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/richardtaunton.ac.uk) strongly suggests opportunistic or targeted cybercrime operations aimed at the UK further education (FE) sector.

### Campaign & TTP Assessment
- **Targeting Academic Networks**: Threat actors routinely target UK `.ac.uk` domains to exploit high trust scores, leverage educational computing resources, harvest credentials via single sign-on (SSO) systems, or distribute malware masked as legitimate academic utility software.
- **Attack Surface Exposure**: Analysis of mapped subdomains reveals critical infrastructure exposing administrative interfaces, including Active Directory Federation Services ([adfs.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/adfs.richardtaunton.ac.uk)), Identity Providers ([idp.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/idp.richardtaunton.ac.uk)), Virtual Learning Environments ([vle.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/vle.richardtaunton.ac.uk)), and remote access protocols ([radius1.stvincent.ac.uk](https://www.virustotal.com/gui/domain/radius1.stvincent.ac.uk)). These expose broad attack surface areas for potential credential harvesting or exploitation.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Incident Response**: Conduct an immediate EDR/SIEM threat hunt for execution traces or network sessions related to hash [obs (488e1038a5f3...)](https://www.virustotal.com/gui/file/488e1038a5f398435d8c63ec5a84408406c80bfaf3b0dcf3ffad89dff7166bfc) across all enterprise host systems.
2. **Web Server Audit**: Audit the web infrastructure serving [richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/richardtaunton.ac.uk) and [richardtaunton6thformcollege.ac.uk](https://www.virustotal.com/gui/domain/richardtaunton6thformcollege.ac.uk) for unauthorized file uploads, rogue web scripts, or malicious redirection rules.
3. **Identity System Hardening**: Enforce multi-factor authentication (MFA) and strictly monitor authentication logs on identity subdomains like [adfs.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/adfs.richardtaunton.ac.uk) and [idp.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/idp.richardtaunton.ac.uk).
4. **Deploy YARA Detection**: Deploy the compiled detection rule across host-based security tools to catch the communicating malware.

### Draft YARA Rule

```yara
rule Malware_Academic_Communicating_OBS {
    meta:
        description = "Detects malicious OBS binary associated with academic network communications"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        reference = "GTI Analysis Report"
        hash = "488e1038a5f398435d8c63ec5a84408406c80bfaf3b0dcf3ffad89dff7166bfc"
    strings:
        $mz = { 4D 5A }
        $str_domain = "richardtaunton.ac.uk" ascii wide
        $str_obs = "obs" ascii wide
    condition:
        $mz at 0 and filesize < 15MB and ($str_domain or $str_obs)
}
```

### Network Blocklist & Indicator Candidates
- **Malicious File Hashes**:
  - [obs (488e1038a5f3...)](https://www.virustotal.com/gui/file/488e1038a5f398435d8c63ec5a84408406c80bfaf3b0dcf3ffad89dff7166bfc)
- **Suspicious URLs**:
  - [http://richardtaunton6thformcollege.ac.uk/](https://www.virustotal.com/gui/url/3ab31edce1a04d393a387c4548404af842045dd3dab337172e5e61308355798f)
- **Infrastructure Under Observation (Host Monitoring Candidates)**:
  - Domain context: [richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/richardtaunton.ac.uk)
  - Hosted IP Nodes: [165.232.37.195](https://www.virustotal.com/gui/ip-address/165.232.37.195), [88.208.200.82](https://www.virustotal.com/gui/ip-address/88.208.200.82), [212.219.117.84](https://www.virustotal.com/gui/ip-address/212.219.117.84)

---

## IV. Key Threats Identified

### High Severity
- **Communicating Executable**: [obs (488e1038a5f3...)](https://www.virustotal.com/gui/file/488e1038a5f398435d8c63ec5a84408406c80bfaf3b0dcf3ffad89dff7166bfc)
  - **Detection Ratio**: 46/75 Security Vendors
  - **Impact**: Severe operational risk. This executable communicates directly with [richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/richardtaunton.ac.uk). Such behavior indicates that either the domain is utilized as a Command-and-Control (C2) endpoint, hosting secondary payloads, or receiving exfiltrated data from compromised client machines running the binary.

### Low / Informational Severity
- **Suspicious Contacted URL**: [http://richardtaunton6thformcollege.ac.uk/](https://www.virustotal.com/gui/url/3ab31edce1a04d393a387c4548404af842045dd3dab337172e5e61308355798f)
  - **Detection Ratio**: 1/96 Security Vendors
  - **Impact**: Low immediate risk; likely a low-confidence false positive or early indicator of malicious domain park/redirect configuration. Requires standard web application monitoring.

---

## V. Undetected/Benign Observations

### Undetected Domain Assessment
All primary targeted domains returned clean detection verdicts (0/91):
- [gosportmarineskillscentre.ac.uk](https://www.virustotal.com/gui/domain/gosportmarineskillscentre.ac.uk)
- [lighthouselearningtrust.ac.uk](https://www.virustotal.com/gui/domain/lighthouselearningtrust.ac.uk)
- [llt.ac.uk](https://www.virustotal.com/gui/domain/llt.ac.uk)
- [richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/richardtaunton.ac.uk)
- [richardtaunton6thformcollege.ac.uk](https://www.virustotal.com/gui/domain/richardtaunton6thformcollege.ac.uk)
- [richardtauntons.ac.uk](https://www.virustotal.com/gui/domain/richardtauntons.ac.uk)
- [stvincent.ac.uk](https://www.virustotal.com/gui/domain/stvincent.ac.uk)
- [tauntons.ac.uk](https://www.virustotal.com/gui/domain/tauntons.ac.uk)

### Validated Clean Associated URLs
Multiple institutional endpoints evaluated showed clean status (0 flagging vendors):
- [http://lighthouselearningtrust.ac.uk/](https://www.virustotal.com/gui/url/761c0357461a4e912be0737b3f36b842142f8dcf58126a958dda027c4d2d836a) (0/95)
- [https://www.lighthouselearningtrust.ac.uk/](https://www.virustotal.com/gui/url/da790689f8f0ba5150fba6eff20eaf2d05a4adf36eac87b70246d648c1a00ad0) (0/97)
- [http://apply.lighthouselearningtrust.ac.uk/](https://www.virustotal.com/gui/url/df24e8b850f3bfb3d5788359e74fa224c7d3a4c7b6d8ca2a8e52ed1bc1b228c3) (0/96)
- [https://richardtaunton.ac.uk/](https://www.virustotal.com/gui/url/c2107afd23b91dd94ca0e2f76387526d9cbec0afebb7d0cd36756a4b75f8d917) (0/92)
- [http://richardtaunton.ac.uk/](https://www.virustotal.com/gui/url/cf827e993a65e610d2060c31ada171d06caf5cfca5485a058fb5ed1244a0d721) (0/92)
- [https://www.richardtaunton.ac.uk/](https://www.virustotal.com/gui/url/10b27e55a964d7528b98751512824c005d2d6883c84553e8af928f18171f46af) (0/97)
- [https://stvincent.ac.uk/](https://www.virustotal.com/gui/url/c1a8da3258062995f5952c196c7b60940118410e5418efa237883fc7c362c42c) (0/92)
- [https://www.stvincent.ac.uk/](https://www.virustotal.com/gui/url/408f354d6b2763471e7e407bb05204bc186a24cb4162a61fd2c85960495704d1) (0/91)
- [http://www.stvincent.ac.uk/](https://www.virustotal.com/gui/url/94f8cde88d94a55328ed67b4db423dea5021bed645c75a6f9c65f1725657f193) (0/94)
- [http://stvincent.ac.uk/](https://www.virustotal.com/gui/url/dd4439d93a42a12977651be022bb1e7d9baf45ab413f78ee50f591c15cfb09f0) (0/92)
- [https://parents.stvincent.ac.uk/](https://www.virustotal.com/gui/url/84d5ba4f9a4e5087c0f27fe619d0120ffc2d2d3b3ad4294ecf1c84fd3f13b9c4) (0/96)

### Subdomain Context & Network Infrastructure
The aggregated dataset highlights standard educational administrative subdomains:
- **Richard Taunton Subdomains**: [richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/richardtaunton.ac.uk), [email.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/email.richardtaunton.ac.uk), [ready.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/ready.richardtaunton.ac.uk), [heritageonline.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/heritageonline.richardtaunton.ac.uk), [webmail.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/webmail.richardtaunton.ac.uk), [mail.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/mail.richardtaunton.ac.uk), [test.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/test.richardtaunton.ac.uk), [adfs.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/adfs.richardtaunton.ac.uk), [webdisk.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/webdisk.richardtaunton.ac.uk), [student.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/student.richardtaunton.ac.uk), [myportal.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/myportal.richardtaunton.ac.uk), [staff.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/staff.richardtaunton.ac.uk), [application.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/application.richardtaunton.ac.uk), [idp.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/idp.richardtaunton.ac.uk), and [vle.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/vle.richardtaunton.ac.uk).
- **St Vincent Subdomains**: [email.stvincent.ac.uk](https://www.virustotal.com/gui/domain/email.stvincent.ac.uk), [ready.stvincent.ac.uk](https://www.virustotal.com/gui/domain/ready.stvincent.ac.uk), [radius1.stvincent.ac.uk](https://www.virustotal.com/gui/domain/radius1.stvincent.ac.uk), [portaltraining.stvincent.ac.uk](https://www.virustotal.com/gui/domain/portaltraining.stvincent.ac.uk), [monitortraining.stvincent.ac.uk](https://www.virustotal.com/gui/domain/monitortraining.stvincent.ac.uk), [stvincent.ac.uk](https://www.virustotal.com/gui/domain/stvincent.ac.uk), [student.stvincent.ac.uk](https://www.virustotal.com/gui/domain/student.stvincent.ac.uk), [staff.stvincent.ac.uk](https://www.virustotal.com/gui/domain/staff.stvincent.ac.uk), [pms-4.stvincent.ac.uk](https://www.virustotal.com/gui/domain/pms-4.stvincent.ac.uk), [isa5.stvincent.ac.uk](https://www.virustotal.com/gui/domain/isa5.stvincent.ac.uk), [proachieve.stvincent.ac.uk](https://www.virustotal.com/gui/domain/proachieve.stvincent.ac.uk), [testmoodle.stvincent.ac.uk](https://www.virustotal.com/gui/domain/testmoodle.stvincent.ac.uk), [isa6.stvincent.ac.uk](https://www.virustotal.com/gui/domain/isa6.stvincent.ac.uk), [pms-2b.stvincent.ac.uk](https://www.virustotal.com/gui/domain/pms-2b.stvincent.ac.uk), and [isa4.stvincent.ac.uk](https://www.virustotal.com/gui/domain/isa4.stvincent.ac.uk).
- **Other Trust Subdomains**: [www.gosportmarineskillscentre.ac.uk](https://www.virustotal.com/gui/domain/www.gosportmarineskillscentre.ac.uk), [lighthouselearningtrust.ac.uk](https://www.virustotal.com/gui/domain/lighthouselearningtrust.ac.uk), [apply.lighthouselearningtrust.ac.uk](https://www.virustotal.com/gui/domain/apply.lighthouselearningtrust.ac.uk), [www.lighthouselearningtrust.ac.uk](https://www.virustotal.com/gui/domain/www.lighthouselearningtrust.ac.uk), [www.llt.ac.uk](https://www.virustotal.com/gui/domain/www.llt.ac.uk), [mail.tauntons.ac.uk](https://www.virustotal.com/gui/domain/mail.tauntons.ac.uk), and [www.tauntons.ac.uk](https://www.virustotal.com/gui/domain/www.tauntons.ac.uk).

### IP Infrastructure Analysis
Historical and current IP resolutions indicate a reliance on legitimate UK academic network allocations (JANET / JISC subnetworks `195.194.182.x` and `212.219.117.x`), supplemented by modern cloud hosting infrastructure:
- [165.232.37.195](https://www.virustotal.com/gui/ip-address/165.232.37.195) (DigitalOcean VPS - shared by [richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/richardtaunton.ac.uk) and [stvincent.ac.uk](https://www.virustotal.com/gui/domain/stvincent.ac.uk))
- [88.208.200.82](https://www.virustotal.com/gui/ip-address/88.208.200.82) (Fasthosts Hosting)
- [212.219.117.84](https://www.virustotal.com/gui/ip-address/212.219.117.84), [212.219.117.88](https://www.virustotal.com/gui/ip-address/212.219.117.88) (JANET Academic Network)
- [195.194.182.71](https://www.virustotal.com/gui/ip-address/195.194.182.71), [195.194.182.55](https://www.virustotal.com/gui/ip-address/195.194.182.55), [195.194.182.10](https://www.virustotal.com/gui/ip-address/195.194.182.10), [195.194.182.21](https://www.virustotal.com/gui/ip-address/195.194.182.21), [195.194.182.36](https://www.virustotal.com/gui/ip-address/195.194.182.36) (JANET Academic Network)

These IP allocations appear standard for UK educational institutions; however, hosting public web services on third-party cloud infrastructure ([165.232.37.195](https://www.virustotal.com/gui/ip-address/165.232.37.195)) requires heightened vulnerability management to ensure web applications do not become ingress points for threat actors.

---

## Target (DOMAIN): [gosportmarineskillscentre.ac.uk](https://www.virustotal.com/gui/domain/gosportmarineskillscentre.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [195.194.182.71](https://www.virustotal.com/gui/ip-address/195.194.182.71) *(Date: 2015-08-07)*
- **Subdomains**:
  - [www.gosportmarineskillscentre.ac.uk](https://www.virustotal.com/gui/domain/www.gosportmarineskillscentre.ac.uk)
---
## Target (DOMAIN): [lighthouselearningtrust.ac.uk](https://www.virustotal.com/gui/domain/lighthouselearningtrust.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://lighthouselearningtrust.ac.uk/](https://www.virustotal.com/gui/url/761c0357461a4e912be0737b3f36b842142f8dcf58126a958dda027c4d2d836a) *(Verdict: 0/95 malicious)*
  - [https://www.lighthouselearningtrust.ac.uk/](https://www.virustotal.com/gui/url/da790689f8f0ba5150fba6eff20eaf2d05a4adf36eac87b70246d648c1a00ad0) *(Verdict: 0/97 malicious)*
  - [http://apply.lighthouselearningtrust.ac.uk/](https://www.virustotal.com/gui/url/df24e8b850f3bfb3d5788359e74fa224c7d3a4c7b6d8ca2a8e52ed1bc1b228c3) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [195.194.182.55](https://www.virustotal.com/gui/ip-address/195.194.182.55) *(Date: 2019-11-20)*
  - [212.219.117.88](https://www.virustotal.com/gui/ip-address/212.219.117.88) *(Date: 2018-09-25)*
- **Subdomains**:
  - [lighthouselearningtrust.ac.uk](https://www.virustotal.com/gui/domain/lighthouselearningtrust.ac.uk)
  - [apply.lighthouselearningtrust.ac.uk](https://www.virustotal.com/gui/domain/apply.lighthouselearningtrust.ac.uk)
  - [www.lighthouselearningtrust.ac.uk](https://www.virustotal.com/gui/domain/www.lighthouselearningtrust.ac.uk)
---
## Target (DOMAIN): [llt.ac.uk](https://www.virustotal.com/gui/domain/llt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.llt.ac.uk](https://www.virustotal.com/gui/domain/www.llt.ac.uk)
---
## Target (DOMAIN): [richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/richardtaunton.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://richardtaunton.ac.uk/](https://www.virustotal.com/gui/url/c2107afd23b91dd94ca0e2f76387526d9cbec0afebb7d0cd36756a4b75f8d917) *(Verdict: 0/92 malicious)*
  - [http://richardtaunton.ac.uk/](https://www.virustotal.com/gui/url/cf827e993a65e610d2060c31ada171d06caf5cfca5485a058fb5ed1244a0d721) *(Verdict: 0/92 malicious)*
  - [https://www.richardtaunton.ac.uk/](https://www.virustotal.com/gui/url/10b27e55a964d7528b98751512824c005d2d6883c84553e8af928f18171f46af) *(Verdict: 0/97 malicious)*
- **Communicating Malicious Files**:
  - [obs (488e1038a5f3...)](https://www.virustotal.com/gui/file/488e1038a5f398435d8c63ec5a84408406c80bfaf3b0dcf3ffad89dff7166bfc) *(Verdict: 46/75 malicious)*
- **IP / Domain Resolutions**:
  - [165.232.37.195](https://www.virustotal.com/gui/ip-address/165.232.37.195) *(Date: 2020-10-01)*
  - [88.208.200.82](https://www.virustotal.com/gui/ip-address/88.208.200.82) *(Date: 2019-11-21)*
  - [212.219.117.84](https://www.virustotal.com/gui/ip-address/212.219.117.84) *(Date: 2016-01-11)*
- **Subdomains**:
  - [richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/richardtaunton.ac.uk)
  - [email.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/email.richardtaunton.ac.uk)
  - [ready.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/ready.richardtaunton.ac.uk)
  - [heritageonline.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/heritageonline.richardtaunton.ac.uk)
  - [webmail.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/webmail.richardtaunton.ac.uk)
  - [mail.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/mail.richardtaunton.ac.uk)
  - [test.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/test.richardtaunton.ac.uk)
  - [adfs.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/adfs.richardtaunton.ac.uk)
  - [webdisk.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/webdisk.richardtaunton.ac.uk)
  - [student.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/student.richardtaunton.ac.uk)
  - [myportal.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/myportal.richardtaunton.ac.uk)
  - [staff.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/staff.richardtaunton.ac.uk)
  - [application.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/application.richardtaunton.ac.uk)
  - [idp.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/idp.richardtaunton.ac.uk)
  - [vle.richardtaunton.ac.uk](https://www.virustotal.com/gui/domain/vle.richardtaunton.ac.uk)
---
## Target (DOMAIN): [richardtaunton6thformcollege.ac.uk](https://www.virustotal.com/gui/domain/richardtaunton6thformcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://richardtaunton6thformcollege.ac.uk/](https://www.virustotal.com/gui/url/3ab31edce1a04d393a387c4548404af842045dd3dab337172e5e61308355798f) *(Verdict: 1/96 malicious)*
---
## Target (DOMAIN): [richardtauntons.ac.uk](https://www.virustotal.com/gui/domain/richardtauntons.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [stvincent.ac.uk](https://www.virustotal.com/gui/domain/stvincent.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://stvincent.ac.uk/](https://www.virustotal.com/gui/url/c1a8da3258062995f5952c196c7b60940118410e5418efa237883fc7c362c42c) *(Verdict: 0/92 malicious)*
  - [https://www.stvincent.ac.uk/](https://www.virustotal.com/gui/url/408f354d6b2763471e7e407bb05204bc186a24cb4162a61fd2c85960495704d1) *(Verdict: 0/91 malicious)*
  - [http://www.stvincent.ac.uk/](https://www.virustotal.com/gui/url/94f8cde88d94a55328ed67b4db423dea5021bed645c75a6f9c65f1725657f193) *(Verdict: 0/94 malicious)*
  - [http://stvincent.ac.uk/](https://www.virustotal.com/gui/url/dd4439d93a42a12977651be022bb1e7d9baf45ab413f78ee50f591c15cfb09f0) *(Verdict: 0/92 malicious)*
  - [https://parents.stvincent.ac.uk/](https://www.virustotal.com/gui/url/84d5ba4f9a4e5087c0f27fe619d0120ffc2d2d3b3ad4294ecf1c84fd3f13b9c4) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [165.232.37.195](https://www.virustotal.com/gui/ip-address/165.232.37.195) *(Date: 2022-07-04)*
  - [195.194.182.10](https://www.virustotal.com/gui/ip-address/195.194.182.10) *(Date: 2021-03-15)*
  - [195.194.182.21](https://www.virustotal.com/gui/ip-address/195.194.182.21) *(Date: 2019-11-23)*
  - [195.194.182.36](https://www.virustotal.com/gui/ip-address/195.194.182.36) *(Date: 2018-05-07)*
  - [195.194.182.71](https://www.virustotal.com/gui/ip-address/195.194.182.71) *(Date: 2013-10-09)*
- **Subdomains**:
  - [email.stvincent.ac.uk](https://www.virustotal.com/gui/domain/email.stvincent.ac.uk)
  - [ready.stvincent.ac.uk](https://www.virustotal.com/gui/domain/ready.stvincent.ac.uk)
  - [radius1.stvincent.ac.uk](https://www.virustotal.com/gui/domain/radius1.stvincent.ac.uk)
  - [portaltraining.stvincent.ac.uk](https://www.virustotal.com/gui/domain/portaltraining.stvincent.ac.uk)
  - [monitortraining.stvincent.ac.uk](https://www.virustotal.com/gui/domain/monitortraining.stvincent.ac.uk)
  - [stvincent.ac.uk](https://www.virustotal.com/gui/domain/stvincent.ac.uk)
  - [student.stvincent.ac.uk](https://www.virustotal.com/gui/domain/student.stvincent.ac.uk)
  - [staff.stvincent.ac.uk](https://www.virustotal.com/gui/domain/staff.stvincent.ac.uk)
  - [pms-4.stvincent.ac.uk](https://www.virustotal.com/gui/domain/pms-4.stvincent.ac.uk)
  - [isa5.stvincent.ac.uk](https://www.virustotal.com/gui/domain/isa5.stvincent.ac.uk)
  - [proachieve.stvincent.ac.uk](https://www.virustotal.com/gui/domain/proachieve.stvincent.ac.uk)
  - [testmoodle.stvincent.ac.uk](https://www.virustotal.com/gui/domain/testmoodle.stvincent.ac.uk)
  - [isa6.stvincent.ac.uk](https://www.virustotal.com/gui/domain/isa6.stvincent.ac.uk)
  - [pms-2b.stvincent.ac.uk](https://www.virustotal.com/gui/domain/pms-2b.stvincent.ac.uk)
  - [isa4.stvincent.ac.uk](https://www.virustotal.com/gui/domain/isa4.stvincent.ac.uk)
---
## Target (DOMAIN): [tauntons.ac.uk](https://www.virustotal.com/gui/domain/tauntons.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.219.117.84](https://www.virustotal.com/gui/ip-address/212.219.117.84) *(Date: 2019-11-28)*
- **Subdomains**:
  - [mail.tauntons.ac.uk](https://www.virustotal.com/gui/domain/mail.tauntons.ac.uk)
  - [www.tauntons.ac.uk](https://www.virustotal.com/gui/domain/www.tauntons.ac.uk)
---