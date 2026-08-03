# GTI Analysis Report
Generated on: 2026-07-31 13:29:48


## Executive AI Risk Report (Gemini)
# Executive Cyber Threat Intelligence & Risk Report

**Target Analyzed:** [bruford.ac.uk](https://www.virustotal.com/gui/domain/bruford.ac.uk)  
**Assessment Verdict:** UNDETECTED (0/91 Security Vendors Flagged)  
**Overall Threat Severity:** NONE / LOW RISK  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the academic domain [bruford.ac.uk](https://www.virustotal.com/gui/domain/bruford.ac.uk) leveraging aggregated threat data from VirusTotal and Google Threat Intelligence (GTI). Analysis reveals that the domain and its associated subdomains, web endpoints, and historical IP resolutions currently exhibit an exemplary security posture with **0 out of 91 security vendors** flagging any malicious activity.

The infrastructure reflects a typical higher-education environment (Rose Bruford College), comprising active Single Sign-On (SSO) authentication services, virtual learning environments (VLE), enterprise mobility management, and unified communications platforms. While no malicious files, active C2 channels, or targeted malware payloads were identified during this assessment, enterprise infrastructure services—particularly identity providers such as Active Directory Federation Services (ADFS) and SAML endpoints—represent high-value targets for credential harvesting campaigns and brute-force operations.

---

## II. Threat Actors and Campaigns

Based on current threat telemetry and GTI analysis, **no explicit Threat Actors or known active Cyber Campaigns** have been associated with [bruford.ac.uk](https://www.virustotal.com/gui/domain/bruford.ac.uk) or its child assets.

### Threat Landscape Context
Although no direct threat actor mapping exists for this domain at present, educational institutions operating centralized identity federations—such as those exposed via [campusadfs.bruford.ac.uk](https://www.virustotal.com/gui/domain/campusadfs.bruford.ac.uk), [saml.bruford.ac.uk](https://www.virustotal.com/gui/domain/saml.bruford.ac.uk), and [rbc-saml.bruford.ac.uk](https://www.virustotal.com/gui/domain/rbc-saml.bruford.ac.uk)—are continuously targeted by opportunistic threat groups (e.g., initial access brokers, phishing actors, and ransomware affiliates) seeking:
1. **Credential Harvesting:** Intercepting user logins via inline phishing proxies (e.g., Evilginx2) targeting SAML and ADFS workflows.
2. **Virtual Learning Exploitation:** Hijacking access to platforms like [https://vle.bruford.ac.uk/](https://www.virustotal.com/gui/url/0d7b042994f48b0e028fd239c3ede16fd16772c57c273b5c39a573ab1426640b) for spam distribution or lateral movement.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1. **Identity & Access Management (IAM) Protection (High Priority):**
   - Enforce Phishing-Resistant Multi-Factor Authentication (FIDO2 / WebAuthn) on all SAML and ADFS endpoints, including [saml.bruford.ac.uk](https://www.virustotal.com/gui/domain/saml.bruford.ac.uk), [rbc-saml.bruford.ac.uk](https://www.virustotal.com/gui/domain/rbc-saml.bruford.ac.uk), and [campusadfs.bruford.ac.uk](https://www.virustotal.com/gui/domain/campusadfs.bruford.ac.uk).
   - Enforce strict Conditional Access Policies restricting login attempts from non-standard geographic locations or known proxy/VPN IP ranges.

2. **Network Infrastructure Monitoring (Medium Priority):**
   - Monitor connection traffic directed toward critical network administration interfaces, specifically [unifi.bruford.ac.uk](https://www.virustotal.com/gui/domain/unifi.bruford.ac.uk) and video surveillance portals such as [milestone.bruford.ac.uk](https://www.virustotal.com/gui/domain/milestone.bruford.ac.uk).
   - Ensure these administrative services are shielded behind a secure VPN or Zero Trust Network Access (ZTNA) solution and not directly exposed to the public internet.

3. **Subdomain Security Hygiene (Low Priority):**
   - Audit legacy or deprecated subdomains such as [testing.bruford.ac.uk](https://www.virustotal.com/gui/domain/testing.bruford.ac.uk), [sip.bruford.ac.uk](https://www.virustotal.com/gui/domain/sip.bruford.ac.uk), and [lyncdiscover.bruford.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.bruford.ac.uk) to prevent dangling CNAME record exploitation (subdomain hijacking).

---

### Threat Hunting YARA Rule Syntax

Since no malicious payloads were identified in the telemetry, the following detection rule has been drafted to hunt for credential harvesting kits and phishing pages attempting to spoof the institution's SAML/ADFS authentication interface.

```yara
rule Hunt_Bruford_Phishing_Landing_Page {
    meta:
        description = "Detects malicious phishing landing pages impersonating Rose Bruford College authentication services"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "https://www.virustotal.com/gui/domain/bruford.ac.uk"
    strings:
        $org_name = "Rose Bruford College" ascii wide nocase
        $domain_ref = "bruford.ac.uk" ascii wide nocase
        $auth_1 = "campusadfs.bruford.ac.uk" ascii wide nocase
        $auth_2 = "saml.bruford.ac.uk" ascii wide nocase
        
        $login_form = "type=\"password\"" ascii wide nocase
        $phish_pattern = "action=\"http" ascii wide nocase
    condition:
        uint32(0) == 0x6d74683c or uint32(0) == 0x443c2120 or
        (
            any of ($org_name, $domain_ref) and
            any of ($auth_1, $auth_2) and
            all of ($login_form, $phish_pattern)
        )
}
```

---

### Network Blocklist Candidates

> **Note:** None of the IPs or domains listed below are currently flagged as malicious. They represent legitimate assets associated with [bruford.ac.uk](https://www.virustotal.com/gui/domain/bruford.ac.uk). Blocklisting these indicators is **NOT recommended** as it will disrupt legitimate academic operations; they are provided for SIEM baseline tracking and allowlisting.

#### Domain Infrastructure for SIEM Monitoring
- Primary Domain: [bruford.ac.uk](https://www.virustotal.com/gui/domain/bruford.ac.uk)
- Email Infrastructure: [e.bruford.ac.uk](https://www.virustotal.com/gui/domain/e.bruford.ac.uk), [smtp2.bruford.ac.uk](https://www.virustotal.com/gui/domain/smtp2.bruford.ac.uk)
- Authentication Infrastructure: [saml.bruford.ac.uk](https://www.virustotal.com/gui/domain/saml.bruford.ac.uk), [rbc-saml.bruford.ac.uk](https://www.virustotal.com/gui/domain/rbc-saml.bruford.ac.uk), [campusadfs.bruford.ac.uk](https://www.virustotal.com/gui/domain/campusadfs.bruford.ac.uk), [msoid.bruford.ac.uk](https://www.virustotal.com/gui/domain/msoid.bruford.ac.uk), [enterpriseenrollment.bruford.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.bruford.ac.uk)

#### Resolved IP Addresses for Historical Correlation
- [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21) *(Resolved: 2021-08-11)*
- [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20) *(Resolved: 2021-08-11)*
- [95.131.252.182](https://www.virustotal.com/gui/ip-address/95.131.252.182) *(Resolved: 2020-01-23)*
- [194.83.197.47](https://www.virustotal.com/gui/ip-address/194.83.197.47) *(Resolved: 2019-11-21)*
- [194.83.197.45](https://www.virustotal.com/gui/ip-address/194.83.197.45) *(Resolved: 2015-02-14)*
- [194.83.197.31](https://www.virustotal.com/gui/ip-address/194.83.197.31) *(Resolved: 2013-10-12)*

---

## IV. Key Threats Identified

The threat landscape associated with [bruford.ac.uk](https://www.virustotal.com/gui/domain/bruford.ac.uk) has been evaluated across standard severity tiers.

```
+-------------------------------------------------------------------+
|                     SEVERITY BREAKDOWN TABLE                      |
+------------------+------------------------------------------------+
| Severity Level   | Assets / Findings                              |
+------------------+------------------------------------------------+
| Critical         | None Identified                                |
| High             | None Identified                                |
| Medium           | Exposed Auth & Mgmt Attack Surfaces (Inherent) |
| Low              | Legacy Subdomain Records                       |
| None             | All Analyzed File Telemetry & Web URLs         |
+------------------+------------------------------------------------+
```

### Categorized Analysis

* **Critical Severity:**  
  * **Findings:** None. No active malware, C2 communications, or compromised hosts were discovered.

* **High Severity:**  
  * **Findings:** None. No security vendors have flagged [bruford.ac.uk](https://www.virustotal.com/gui/domain/bruford.ac.uk) or any associated URL/IP.

* **Medium Severity (Inherent Attack Surface Exposure):**  
  * **Identity Portals:** Endpoints like [campusadfs.bruford.ac.uk](https://www.virustotal.com/gui/domain/campusadfs.bruford.ac.uk), [saml.bruford.ac.uk](https://www.virustotal.com/gui/domain/saml.bruford.ac.uk), and [rbc-saml.bruford.ac.uk](https://www.virustotal.com/gui/domain/rbc-saml.bruford.ac.uk) present an expanded attack surface for external authentication attacks.
  * **Network Administration Interfaces:** Dedicated endpoints like [unifi.bruford.ac.uk](https://www.virustotal.com/gui/domain/unifi.bruford.ac.uk) (Ubiquiti Network Management) and [milestone.bruford.ac.uk](https://www.virustotal.com/gui/domain/milestone.bruford.ac.uk) (Milestone VMS Video Surveillance) require strict access controls to prevent administrative compromise.

* **Low Severity:**  
  * **Subdomain Management:** Presence of development/testing subdomains such as [testing.bruford.ac.uk](https://www.virustotal.com/gui/domain/testing.bruford.ac.uk) and legacy unified communication indicators like [lyncdiscover.bruford.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.bruford.ac.uk) and [sip.bruford.ac.uk](https://www.virustotal.com/gui/domain/sip.bruford.ac.uk).

* **None (Clean Telemetry):**  
  * All checked web URLs, including [https://bruford.ac.uk/](https://www.virustotal.com/gui/url/73ff134f7d327494710d93e671408f04aabaee05867965f33c1645f8e0bb14e5), [https://www.bruford.ac.uk/](https://www.virustotal.com/gui/url/ccb4af3fd3e83f1e0778c0d399725817b482c6298849cae0b18aff567f793472), and [http://store.bruford.ac.uk/](https://www.virustotal.com/gui/url/052ac0e07a210e6b9f3bba08204abf6eafb23f668f7b834ef77e83f22bd72234), return 0 detections across all security vendors.

---

## V. Undetected/Benign Observations

Analysis of the communicated infrastructure confirms that all associated URLs, subdomains, and IP addresses act as legitimate operational components of the institution's digital ecosystem:

### Web Endpoints Evaluation
- **Main Institutional Web Pages:**  
  - [https://bruford.ac.uk/](https://www.virustotal.com/gui/url/73ff134f7d327494710d93e671408f04aabaee05867965f33c1645f8e0bb14e5) *(Verdict: 0/92 malicious)*  
  - [https://www.bruford.ac.uk/](https://www.virustotal.com/gui/url/ccb4af3fd3e83f1e0778c0d399725817b482c6298849cae0b18aff567f793472) *(Verdict: 0/93 malicious)*  
  - [http://bruford.ac.uk/](https://www.virustotal.com/gui/url/6dbf854212015a8eb27d339a930ba91a150c000c2e0b617a70491267b71aa9df) *(Verdict: 0/92 malicious)*  
  *Function:* Primary public web presence serving campus information and prospective student resources.

- **E-Commerce & Student Portals:**  
  - [http://store.bruford.ac.uk/](https://www.virustotal.com/gui/url/052ac0e07a210e6b9f3bba08204abf6eafb23f668f7b834ef77e83f22bd72234) *(Verdict: 0/95 malicious)*  
  - [https://studentlife.bruford.ac.uk/](https://www.virustotal.com/gui/url/1c4e450196fcd20cd4dfa5c74a94d166c7712e5c389c7d8a942f205ed1e4ea0c) *(Verdict: 0/97 malicious)*  
  - [https://newprofessionals.bruford.ac.uk/](https://www.virustotal.com/gui/url/4cbc9f8d63a68843daf4cd5e50f583480be922f4c921dc83514f033c5e652527) *(Verdict: 0/98 malicious)*  
  *Function:* Internal and external web utilities serving online transactions and student activities.

- **Educational Platforms:**  
  - [https://vle.bruford.ac.uk/](https://www.virustotal.com/gui/url/0d7b042994f48b0e028fd239c3ede16fd16772c57c273b5c39a573ab1426640b) *(Verdict: 0/97 malicious)*  
  *Function:* Virtual Learning Environment (e.g., Moodle/Canvas) host for coursework and academic materials.

### Enterprise Subdomain Infrastructure
- **Enterprise Messaging & Mobility:** [enterpriseenrollment.bruford.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.bruford.ac.uk), [msoid.bruford.ac.uk](https://www.virustotal.com/gui/domain/msoid.bruford.ac.uk), [e.bruford.ac.uk](https://www.virustotal.com/gui/domain/e.bruford.ac.uk), and [smtp2.bruford.ac.uk](https://www.virustotal.com/gui/domain/smtp2.bruford.ac.uk) handle Microsoft 365 identity verification and mail exchange functions.
- **Unified Communications:** [sip.bruford.ac.uk](https://www.virustotal.com/gui/domain/sip.bruford.ac.uk) and [lyncdiscover.bruford.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.bruford.ac.uk) support Skype for Business / Lync autodiscovery.
- **Internal / Facilities Services:** [psf.bruford.ac.uk](https://www.virustotal.com/gui/domain/psf.bruford.ac.uk) and [studentlife.bruford.ac.uk](https://www.virustotal.com/gui/domain/studentlife.bruford.ac.uk) support administrative software applications.

### Summary Conclusion
The analyzed domain [bruford.ac.uk](https://www.virustotal.com/gui/domain/bruford.ac.uk) currently exhibits **zero indications of compromise**. Continued adherence to standard security hygiene, routine monitoring of exposed authentication interfaces, and robust MFA enforcement remain recommended to sustain this clean operational status.

---

## Target (DOMAIN): [bruford.ac.uk](https://www.virustotal.com/gui/domain/bruford.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://bruford.ac.uk/](https://www.virustotal.com/gui/url/73ff134f7d327494710d93e671408f04aabaee05867965f33c1645f8e0bb14e5) *(Verdict: 0/92 malicious)*
  - [https://www.bruford.ac.uk/](https://www.virustotal.com/gui/url/ccb4af3fd3e83f1e0778c0d399725817b482c6298849cae0b18aff567f793472) *(Verdict: 0/93 malicious)*
  - [http://store.bruford.ac.uk/](https://www.virustotal.com/gui/url/052ac0e07a210e6b9f3bba08204abf6eafb23f668f7b834ef77e83f22bd72234) *(Verdict: 0/95 malicious)*
  - [http://bruford.ac.uk/](https://www.virustotal.com/gui/url/6dbf854212015a8eb27d339a930ba91a150c000c2e0b617a70491267b71aa9df) *(Verdict: 0/92 malicious)*
  - [https://newprofessionals.bruford.ac.uk/](https://www.virustotal.com/gui/url/4cbc9f8d63a68843daf4cd5e50f583480be922f4c921dc83514f033c5e652527) *(Verdict: 0/98 malicious)*
  - [https://studentlife.bruford.ac.uk/](https://www.virustotal.com/gui/url/1c4e450196fcd20cd4dfa5c74a94d166c7712e5c389c7d8a942f205ed1e4ea0c) *(Verdict: 0/97 malicious)*
  - [https://vle.bruford.ac.uk/](https://www.virustotal.com/gui/url/0d7b042994f48b0e028fd239c3ede16fd16772c57c273b5c39a573ab1426640b) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21) *(Date: 2021-08-11)*
  - [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20) *(Date: 2021-08-11)*
  - [95.131.252.182](https://www.virustotal.com/gui/ip-address/95.131.252.182) *(Date: 2020-01-23)*
  - [194.83.197.47](https://www.virustotal.com/gui/ip-address/194.83.197.47) *(Date: 2019-11-21)*
  - [194.83.197.45](https://www.virustotal.com/gui/ip-address/194.83.197.45) *(Date: 2015-02-14)*
  - [194.83.197.31](https://www.virustotal.com/gui/ip-address/194.83.197.31) *(Date: 2013-10-12)*
- **Subdomains**:
  - [e.bruford.ac.uk](https://www.virustotal.com/gui/domain/e.bruford.ac.uk)
  - [bruford.ac.uk](https://www.virustotal.com/gui/domain/bruford.ac.uk)
  - [rbc-saml.bruford.ac.uk](https://www.virustotal.com/gui/domain/rbc-saml.bruford.ac.uk)
  - [saml.bruford.ac.uk](https://www.virustotal.com/gui/domain/saml.bruford.ac.uk)
  - [studentlife.bruford.ac.uk](https://www.virustotal.com/gui/domain/studentlife.bruford.ac.uk)
  - [unifi.bruford.ac.uk](https://www.virustotal.com/gui/domain/unifi.bruford.ac.uk)
  - [psf.bruford.ac.uk](https://www.virustotal.com/gui/domain/psf.bruford.ac.uk)
  - [milestone.bruford.ac.uk](https://www.virustotal.com/gui/domain/milestone.bruford.ac.uk)
  - [campusadfs.bruford.ac.uk](https://www.virustotal.com/gui/domain/campusadfs.bruford.ac.uk)
  - [msoid.bruford.ac.uk](https://www.virustotal.com/gui/domain/msoid.bruford.ac.uk)
  - [testing.bruford.ac.uk](https://www.virustotal.com/gui/domain/testing.bruford.ac.uk)
  - [sip.bruford.ac.uk](https://www.virustotal.com/gui/domain/sip.bruford.ac.uk)
  - [lyncdiscover.bruford.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.bruford.ac.uk)
  - [smtp2.bruford.ac.uk](https://www.virustotal.com/gui/domain/smtp2.bruford.ac.uk)
  - [enterpriseenrollment.bruford.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.bruford.ac.uk)
---