# GTI Analysis Report
Generated on: 2026-07-31 13:14:29


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Target Domain:** [leyton.ac.uk](https://www.virustotal.com/gui/domain/leyton.ac.uk)  
**Report Date:** July 31, 2026  
**Assessment Verdict:** UNDETECTED / BENIGN  
**Risk Level:** LOW / NONE  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was performed on the domain [leyton.ac.uk](https://www.virustotal.com/gui/domain/leyton.ac.uk), representing Leyton Sixth Form College (an educational institution in the United Kingdom). The analysis evaluated associated infrastructure, historical IP resolution logs, subdomains, and contacting web addresses across 91 threat intelligence vendors via VirusTotal/GTI. 

The overall assessment indicates **zero security vendor detections (0/91)**, yielding a verdict of **UNDETECTED** and an overall risk severity of **NONE**. The evaluated infrastructure exhibits standard operational patterns expected of a modern UK educational institution, including administrative portals, intranet services, identity provider endpoints, and remote learning services. 

While no active malicious activity, command-and-control (C2) infrastructure, or malware distribution campaigns were identified, the domain's extensive public attack surface—encompassing identity providers, email gateways, and student/parent portals—presents potential target vectors for credential harvesting, phishing, or social engineering attacks targeting educational staff and students.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry, **no specific Threat Actors or malicious Campaigns** have been attributed to or observed leveraging [leyton.ac.uk](https://www.virustotal.com/gui/domain/leyton.ac.uk) or its subdomains. 

### Analytical Context & Attack Surface Risk
Although no direct threat actor involvement (e.g., APT groups, ransomware affiliates, or cybercrime syndicates) was detected in the primary data set, educational domains like [leyton.ac.uk](https://www.virustotal.com/gui/domain/leyton.ac.uk) are routinely targeted by threat actors utilizing generic credential harvesting campaigns, OAuth consent phishing, and Business Email Compromise (BEC). 

Specifically, key identity endpoints such as [idp.leyton.ac.uk](https://www.virustotal.com/gui/domain/idp.leyton.ac.uk) and email interfaces like [mailgate.leyton.ac.uk](https://www.virustotal.com/gui/domain/mailgate.leyton.ac.uk) are high-value targets for adversaries seeking initial access to academic networks. Continuous monitoring is recommended to ensure these legitimate services are not abused in future adversary campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Attack Surface Management (ASM):** Audit exposed subdomains—especially authentication portals such as [idp.leyton.ac.uk](https://www.virustotal.com/gui/domain/idp.leyton.ac.uk), administrative applications like [sps.leyton.ac.uk](https://www.virustotal.com/gui/domain/sps.leyton.ac.uk), and remote access tools like [mypc.leyton.ac.uk](https://www.virustotal.com/gui/domain/mypc.leyton.ac.uk)—to ensure multi-factor authentication (MFA) and strict access controls are enforced.
2. **Mail Gateway Security:** Ensure [mailgate.leyton.ac.uk](https://www.virustotal.com/gui/domain/mailgate.leyton.ac.uk) enforces strict SPF, DKIM, and DMARC policies (`p=reject`) to prevent domain spoofing in email phishing campaigns.
3. **HTTP Authentication Endpoint Monitoring:** Conduct audit logging on unique URL queries containing inline user credentials or authentication strings, such as [http://7e38a527c4ee4737bb3feaa2075b7c3c@leyton.ac.uk/?anonymous](https://www.virustotal.com/gui/url/796aac7534613c79bb5a4129d41035c29a66bbea31dfae38665472ddb4b28628), to mitigate risk from non-standard authentication methods or accidental token leakage.

### Proactive Detection Rules

#### YARA Rule Syntax
The following rule detects potential phishing HTML pages or spoofed login templates attempting to impersonate Leyton Sixth Form College portals:

```yara
rule Hunt_Educational_Phish_Leyton {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects credential harvesting pages targeting Leyton educational logins"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $brand1 = "leyton.ac.uk" ascii wide nocase
        $brand2 = "Leyton Sixth Form" ascii wide nocase
        $login1 = "type=\"password\"" ascii wide nocase
        $login2 = "name=\"passwd\"" ascii wide nocase
        $login3 = "Sign in to your account" ascii wide nocase
    condition:
        any of ($brand*) and 2 of ($login*)
}
```

### Network Blocklist Guidance
* **Malicious IP / Domain Candidates:** **None.** Blocklisting [leyton.ac.uk](https://www.virustotal.com/gui/domain/leyton.ac.uk) or associated IP addresses ([34.240.152.81](https://www.virustotal.com/gui/ip-address/34.240.152.81) and [109.233.118.173](https://www.virustotal.com/gui/ip-address/109.233.118.173)) is **NOT recommended**, as these represent benign, legitimate educational infrastructure. Blocking these indicators would cause operational disruption to legitimate academic workflows.

---

## IV. Key Threats Identified

### High / Critical Severity Threats
* **None Identified:** No malicious binaries, ransomware payloads, active C2 channels, or exploit chains were detected in relation to [leyton.ac.uk](https://www.virustotal.com/gui/domain/leyton.ac.uk).

### Medium Severity Risks (Attack Surface Exposure)
While no malicious threats exist, the public availability of key operational infrastructure subdomains exposes an expanded attack surface:
* **Identity & Authentication Services:** [idp.leyton.ac.uk](https://www.virustotal.com/gui/domain/idp.leyton.ac.uk) and [autodiscover.leyton.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.leyton.ac.uk) present exposure vectors for brute-force or password-spraying attacks.
* **Internal Application Endpoints:** Portals like [lscintranet.leyton.ac.uk](https://www.virustotal.com/gui/domain/lscintranet.leyton.ac.uk), [sps.leyton.ac.uk](https://www.virustotal.com/gui/domain/sps.leyton.ac.uk), [mypc.leyton.ac.uk](https://www.virustotal.com/gui/domain/mypc.leyton.ac.uk), and [cedar.leyton.ac.uk](https://www.virustotal.com/gui/domain/cedar.leyton.ac.uk) require strict edge application firewall (WAF) filtering to guard against web application vulnerabilities (e.g., SQLi, XSS, broken access controls).

---

## V. Undetected / Benign Observations

All inspected assets associated with [leyton.ac.uk](https://www.virustotal.com/gui/domain/leyton.ac.uk) were confirmed as undetected/benign across vendor security engines.

### 1. Evaluated Web Resources & URLs
All contacted URLs returned clean vendor assessments (0 malicious flags):
* [https://www.leyton.ac.uk/](https://www.virustotal.com/gui/url/67a724634e00abab26fd50688d78986d420c23948e9c8a325e0d18002aa58df3) (0/92 vendor detections) – Primary HTTPS Web Homepage.
* [https://leyton.ac.uk/](https://www.virustotal.com/gui/url/3382dba4ebc540ca10ce66c5cc9c7fe153fc8beea88b8c6be73a56a3b170adae) (0/92 vendor detections) – Root HTTPS Endpoint.
* [http://7e38a527c4ee4737bb3feaa2075b7c3c@leyton.ac.uk/?anonymous](https://www.virustotal.com/gui/url/796aac7534613c79bb5a4129d41035c29a66bbea31dfae38665472ddb4b28628) (0/92 vendor detections) – Anonymous/Token HTTP Request (likely automated probe or legacy service call; benign).
* [http://leyton.ac.uk/](https://www.virustotal.com/gui/url/08586d9885e5a5878e10830019d51bbabd683c69ce69a3ed4d52eebda64b8051) (0/92 vendor detections) – Standard HTTP Endpoint.
* [https://prospectus.leyton.ac.uk/](https://www.virustotal.com/gui/url/e4ac356e4feccacb8eb48184f37aa6240e03064ef9f674e9a16dc64c3c3a75ab) (0/95 vendor detections) – Public Course Prospectus Portal.
* [https://lscintranet.leyton.ac.uk/](https://www.virustotal.com/gui/url/1badde1aebf5de80af090ef95169bad2792f432bf06733ac82d9acaf7fbc11cd) (0/97 vendor detections) – Institutional Staff/Student Intranet.
* [http://www.leyton.ac.uk/](https://www.virustotal.com/gui/url/58eee7ee966ba60608a970095307fe4543a6dc0a3b7b53f1ddbffea9c9a98c8a) (0/98 vendor detections) – Standard HTTP Web Endpoint.

### 2. Infrastructure & Subdomain Mapping
The domain relies on standard cloud and hosting provider infrastructure. Historical resolutions include Amazon Web Services (AWS) infrastructure [34.240.152.81](https://www.virustotal.com/gui/ip-address/34.240.152.81) (resolved 2022-02-14) and legacy host [109.233.118.173](https://www.virustotal.com/gui/ip-address/109.233.118.173) (resolved 2016-10-10).

Discovered subdomains strictly correlate with standard academic management operations:
* **Identity & Authentication:** [idp.leyton.ac.uk](https://www.virustotal.com/gui/domain/idp.leyton.ac.uk), [autodiscover.leyton.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.leyton.ac.uk)
* **Student & Application Services:** [lscapply.leyton.ac.uk](https://www.virustotal.com/gui/domain/lscapply.leyton.ac.uk), [prospectus.leyton.ac.uk](https://www.virustotal.com/gui/domain/prospectus.leyton.ac.uk), [parentportal.leyton.ac.uk](https://www.virustotal.com/gui/domain/parentportal.leyton.ac.uk), [induction.leyton.ac.uk](https://www.virustotal.com/gui/domain/induction.leyton.ac.uk)
* **Learning & Administration Systems:** [cedar.leyton.ac.uk](https://www.virustotal.com/gui/domain/cedar.leyton.ac.uk), [lscintranet.leyton.ac.uk](https://www.virustotal.com/gui/domain/lscintranet.leyton.ac.uk), [ep.leyton.ac.uk](https://www.virustotal.com/gui/domain/ep.leyton.ac.uk), [el.leyton.ac.uk](https://www.virustotal.com/gui/domain/el.leyton.ac.uk), [heritage.leyton.ac.uk](https://www.virustotal.com/gui/domain/heritage.leyton.ac.uk)
* **IT Infrastructure & Gateways:** [mailgate.leyton.ac.uk](https://www.virustotal.com/gui/domain/mailgate.leyton.ac.uk), [sps.leyton.ac.uk](https://www.virustotal.com/gui/domain/sps.leyton.ac.uk), [mypc.leyton.ac.uk](https://www.virustotal.com/gui/domain/mypc.leyton.ac.uk)

### Conclusion
The target domain [leyton.ac.uk](https://www.virustotal.com/gui/domain/leyton.ac.uk) poses no threat to organizational environments. Security teams should maintain standard security hygiene without taking blocking actions against these indicators.

---

## Target (DOMAIN): [leyton.ac.uk](https://www.virustotal.com/gui/domain/leyton.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.leyton.ac.uk/](https://www.virustotal.com/gui/url/67a724634e00abab26fd50688d78986d420c23948e9c8a325e0d18002aa58df3) *(Verdict: 0/92 malicious)*
  - [https://leyton.ac.uk/](https://www.virustotal.com/gui/url/3382dba4ebc540ca10ce66c5cc9c7fe153fc8beea88b8c6be73a56a3b170adae) *(Verdict: 0/92 malicious)*
  - [http://7e38a527c4ee4737bb3feaa2075b7c3c@leyton.ac.uk/?anonymous](https://www.virustotal.com/gui/url/796aac7534613c79bb5a4129d41035c29a66bbea31dfae38665472ddb4b28628) *(Verdict: 0/92 malicious)*
  - [http://leyton.ac.uk/](https://www.virustotal.com/gui/url/08586d9885e5a5878e10830019d51bbabd683c69ce69a3ed4d52eebda64b8051) *(Verdict: 0/92 malicious)*
  - [https://prospectus.leyton.ac.uk/](https://www.virustotal.com/gui/url/e4ac356e4feccacb8eb48184f37aa6240e03064ef9f674e9a16dc64c3c3a75ab) *(Verdict: 0/95 malicious)*
  - [https://lscintranet.leyton.ac.uk/](https://www.virustotal.com/gui/url/1badde1aebf5de80af090ef95169bad2792f432bf06733ac82d9acaf7fbc11cd) *(Verdict: 0/97 malicious)*
  - [http://www.leyton.ac.uk/](https://www.virustotal.com/gui/url/58eee7ee966ba60608a970095307fe4543a6dc0a3b7b53f1ddbffea9c9a98c8a) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [34.240.152.81](https://www.virustotal.com/gui/ip-address/34.240.152.81) *(Date: 2022-02-14)*
  - [109.233.118.173](https://www.virustotal.com/gui/ip-address/109.233.118.173) *(Date: 2016-10-10)*
- **Subdomains**:
  - [idp.leyton.ac.uk](https://www.virustotal.com/gui/domain/idp.leyton.ac.uk)
  - [leyton.ac.uk](https://www.virustotal.com/gui/domain/leyton.ac.uk)
  - [cedar.leyton.ac.uk](https://www.virustotal.com/gui/domain/cedar.leyton.ac.uk)
  - [prospectus.leyton.ac.uk](https://www.virustotal.com/gui/domain/prospectus.leyton.ac.uk)
  - [parentportal.leyton.ac.uk](https://www.virustotal.com/gui/domain/parentportal.leyton.ac.uk)
  - [lscintranet.leyton.ac.uk](https://www.virustotal.com/gui/domain/lscintranet.leyton.ac.uk)
  - [lscapply.leyton.ac.uk](https://www.virustotal.com/gui/domain/lscapply.leyton.ac.uk)
  - [ep.leyton.ac.uk](https://www.virustotal.com/gui/domain/ep.leyton.ac.uk)
  - [mailgate.leyton.ac.uk](https://www.virustotal.com/gui/domain/mailgate.leyton.ac.uk)
  - [heritage.leyton.ac.uk](https://www.virustotal.com/gui/domain/heritage.leyton.ac.uk)
  - [autodiscover.leyton.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.leyton.ac.uk)
  - [sps.leyton.ac.uk](https://www.virustotal.com/gui/domain/sps.leyton.ac.uk)
  - [mypc.leyton.ac.uk](https://www.virustotal.com/gui/domain/mypc.leyton.ac.uk)
  - [induction.leyton.ac.uk](https://www.virustotal.com/gui/domain/induction.leyton.ac.uk)
  - [el.leyton.ac.uk](https://www.virustotal.com/gui/domain/el.leyton.ac.uk)
---