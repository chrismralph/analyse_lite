# GTI Analysis Report
Generated on: 2026-07-31 12:51:32


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Domain Infrastructure Evaluation

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Source Telemetry:** VirusTotal / Google Threat Intelligence (GTI)

---

### I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on the web infrastructure assets associated with Bolton Sixth Form College, specifically analyzing primary domains [bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/bolton-sfc.ac.uk) and [boltonsix.ac.uk](https://www.virustotal.com/gui/domain/boltonsix.ac.uk). 

Based on multi-engine vendor scanning and infrastructure telemetry:
* **Overall Assessment**: **UNDETECTED / BENIGN (Clean)**. Across 91+ global security vendors, zero malicious indicators, malware delivery mechanisms, or active command-and-control (C2) associations were detected.
* **Attack Surface Analysis**: While all evaluated domains and subdomains returned clean verdicts, intelligence mapping revealed a well-defined public attack surface. Key infrastructure nodes include identity providers ([idp.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/idp.bolton-sfc.ac.uk)), multi-factor authentication endpoints ([mfa.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/mfa.bolton-sfc.ac.uk)), remote access infrastructure ([remote.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/remote.bolton-sfc.ac.uk)), and administrative management portals ([portal.bolton-sfc.ac.uk](https://www.virustotal.com/gui/url/85614335271e9abf46d907ca7b3b07b33d1c08004e4c8ed19179e94b6397b21a)).
* **Risk Evaluation**: The current posture represents **LOW IMMEDIATE RISK**. However, exposed authentication and remote access endpoints remain high-value targets for credential harvesting, brute-forcing, and spear-phishing campaigns tailored to the UK education sector.

---

### II. Threat Actors and Campaigns

Currently, **no threat actors or tracked adversary campaigns** are explicitly linked in GTI telemetry to [bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/bolton-sfc.ac.uk) or [boltonsix.ac.uk](https://www.virustotal.com/gui/domain/boltonsix.ac.uk). 

#### Sector-Specific Context & Threat Analysis
While no direct threat actor attribution exists for this dataset, UK academic institutions (`.ac.uk`) are continuously targeted by financially motivated threat actors (e.g., Ransomware-as-a-Service groups) and Initial Access Brokers (IABs). 

Primary threat vectors targeting this specific infrastructural composition typically involve:
1. **Adversary-in-the-Middle (AiTM) Phishing**: Threat actors deploy proxy kits (e.g., Evilginx) spoofing Single Sign-On (SSO) and Multi-Factor Authentication endpoints like [idp.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/idp.bolton-sfc.ac.uk) and [mfa.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/mfa.bolton-sfc.ac.uk) to bypass MFA and capture session tokens.
2. **Exploitation of Remote Services**: Remote connectivity portals such as [remote.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/remote.bolton-sfc.ac.uk) are continuously targeted for unauthenticated Remote Code Execution (RCE) or credential stuffing attacks.

---

### III. Actionable Summary

#### Recommended Remediation & Hardening Steps
1. **Enforce FIDO2/WebAuthn MFA**: Ensure authentication flows passing through [idp.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/idp.bolton-sfc.ac.uk) and [mfa.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/mfa.bolton-sfc.ac.uk) utilize phishing-resistant authentication methods (e.g., hardware keys or system-bound passkeys) to mitigate AiTM proxy frameworks.
2. **Attack Surface Management (ASM)**: Audit legacy or exposed subdomains such as [remote.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/remote.bolton-sfc.ac.uk), [titan.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/titan.bolton-sfc.ac.uk), and [es1000.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/es1000.bolton-sfc.ac.uk). Restrict management access behind IP allowlists or a zero-trust network access (ZTNA) model.
3. **Log & Telemetry Auditing**: Enable enhanced logging on mail endpoints like [mail.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/mail.bolton-sfc.ac.uk) and [autodiscover.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.bolton-sfc.ac.uk) to detect anomalous OAuth consent requests or mailbox rule additions.

#### Proactive Detection Rules (YARA)
Because no malicious payloads were identified in the telemetry, the following proactive YARA rule is provided to detect potential credential harvesting pages or phishing templates impersonating the target identity provider infrastructure.

```yara
rule Proactive_Educational_SSO_Phishing_Hunter {
    meta:
        description = "Detects potential credential phishing landing pages targeting identity endpoints"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Threat Intelligence Baseline"
    strings:
        $idp1 = "idp.bolton-sfc.ac.uk" ascii wide case-insensitive
        $idp2 = "mfa.bolton-sfc.ac.uk" ascii wide case-insensitive
        $html_login = "<input type=\"password\"" ascii wide case-insensitive
        $form_post = "method=\"POST\"" ascii wide case-insensitive
        $phish_kit1 = "evilginx" ascii wide case-insensitive
        $phish_kit2 = "modlishka" ascii wide case-insensitive
    condition:
        (any of ($idp*)) and (all of ($html_login, $form_post) or any of ($phish_kit*))
}
```

#### Network Blocklist Candidates
No network blocklisting is required at this time. Historical dynamic IP resolutions related to the infrastructure include:
* [168.119.121.15](https://www.virustotal.com/gui/ip-address/168.119.121.15) (Hetzner Online GmbH - Historical Resolution 2023-10-07)
* [35.197.235.12](https://www.virustotal.com/gui/ip-address/35.197.235.12) (Google Cloud Platform - Historical Resolution 2020-08-28)
* [212.219.142.145](https://www.virustotal.com/gui/ip-address/212.219.142.145) (JANET Academic Network - Historical Resolution 2019-09-28)

*Note: These IPs are clean and legitimate enterprise/academic hosters; they should **not** be blocked unless anomalous egress traffic is identified.*

---

### IV. Key Threats Identified

A thorough analysis of all submitted indicators reveals **zero active malicious files or file hashes** in the telemetry provided.

```
+-------------------------------------------------------------------+
|                     SEVERITY CATEGORIZATION                       |
+---------------------+---------------------------------------------+
| Critical Severity   | None Identified                             |
| High Severity       | None Identified                             |
| Medium Severity     | None Identified                             |
| Low / Informational | Exposure of Identity & Access Infrastructure|
+---------------------+---------------------------------------------+
```

#### Informational Risk: Exposed Authentication & Gateway Interfaces
While no malicious binaries were discovered, exposing critical internal service domains increases operational risk by facilitating target reconnaissance for threat actors:
* **Identity Management**: [idp.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/idp.bolton-sfc.ac.uk) and [mfa.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/mfa.bolton-sfc.ac.uk) provide centralized login entry points.
* **Remote Access Gateway**: [remote.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/remote.bolton-sfc.ac.uk) provides entry into internal network resources.
* **Administrative & API Infrastructure**: [b6appapi.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/b6appapi.bolton-sfc.ac.uk) and [axcms.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/axcms.bolton-sfc.ac.uk) expose web APIs and Content Management Systems (CMS), which should be routinely patched against web vulnerabilities (OWASP Top 10).

---

### V. Undetected/Benign Observations

All evaluated domains, subdomains, URLs, and IP addresses returned clean vendor verdicts across the GTI threat platform. Below is a detailed structural summary of the observed benign infrastructure:

#### 1. Primary & Secondary Domains
* [bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/bolton-sfc.ac.uk) – Vendor Detection: **0/91** (Clean primary domain).
* [boltonsix.ac.uk](https://www.virustotal.com/gui/domain/boltonsix.ac.uk) – Vendor Detection: **0/91** (Clean secondary domain alias).

#### 2. Evaluated Web Endpoints & URLs
* [http://bolton-sfc.ac.uk/](https://www.virustotal.com/gui/url/7d574cb3356a047925781de11f68d63012cff1abde7a05c6182d4764baaf0e30) – Verdict: **0/92**
* [https://bolton-sfc.ac.uk/](https://www.virustotal.com/gui/url/006ed8ff9916d694f3f305cf05d703bbb434c13661165b8a5635ee43aa4eb7fb) – Verdict: **0/92**
* [https://www.bolton-sfc.ac.uk/](https://www.virustotal.com/gui/url/012c9b37d5e7abfe211fd0cbcc4fc790a2fa6f30707e532c7b712505be97f96d) – Verdict: **0/95**
* [http://www.bolton-sfc.ac.uk/](https://www.virustotal.com/gui/url/f74de74b52d1f2f069891515f01f4b8b58154b21a915bec9b3e723ea989313b5) – Verdict: **0/95**
* [http://portal.bolton-sfc.ac.uk/](https://www.virustotal.com/gui/url/85614335271e9abf46d907ca7b3b07b33d1c08004e4c8ed19179e94b6397b21a) – Verdict: **0/97**

#### 3. Associated Subdomains Map
The following legitimate subdomains represent active services and assets operating under the organization's governance:
* **Web & Portals**: [www.boltonsix.ac.uk](https://www.virustotal.com/gui/domain/www.boltonsix.ac.uk), [applicant.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/applicant.bolton-sfc.ac.uk), [mobile.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/mobile.bolton-sfc.ac.uk), [psp.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/psp.bolton-sfc.ac.uk), [axcms.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/axcms.bolton-sfc.ac.uk)
* **Authentication & Identity**: [idp.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/idp.bolton-sfc.ac.uk), [mfa.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/mfa.bolton-sfc.ac.uk)
* **API & Remote Services**: [b6appapi.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/b6appapi.bolton-sfc.ac.uk), [remote.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/remote.bolton-sfc.ac.uk)
* **Mail & Infrastructure**: [mail.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/mail.bolton-sfc.ac.uk), [autodiscover.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.bolton-sfc.ac.uk), [utm.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/utm.bolton-sfc.ac.uk), [es1000.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/es1000.bolton-sfc.ac.uk), [ns0.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/ns0.bolton-sfc.ac.uk), [titan.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/titan.bolton-sfc.ac.uk)

#### 4. Historical IP Resolutions
* [168.119.121.15](https://www.virustotal.com/gui/ip-address/168.119.121.15) (Registered to Hetzner Online GmbH, clean reputation).
* [35.197.235.12](https://www.virustotal.com/gui/ip-address/35.197.235.12) (Registered to Google Cloud Platform, clean reputation).
* [212.219.142.145](https://www.virustotal.com/gui/ip-address/212.219.142.145) (Registered to JANET Academic Network UK, clean reputation).

**Conclusion**: The targeted assets display no indications of current or historical malicious compromise within the evaluated dataset. Threat management should focus on perimeter hygiene, ongoing monitoring of SSO endpoints, and robust credential defense mechanisms.

---

## Target (DOMAIN): [bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/bolton-sfc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://bolton-sfc.ac.uk/](https://www.virustotal.com/gui/url/7d574cb3356a047925781de11f68d63012cff1abde7a05c6182d4764baaf0e30) *(Verdict: 0/92 malicious)*
  - [https://bolton-sfc.ac.uk/](https://www.virustotal.com/gui/url/006ed8ff9916d694f3f305cf05d703bbb434c13661165b8a5635ee43aa4eb7fb) *(Verdict: 0/92 malicious)*
  - [https://www.bolton-sfc.ac.uk/](https://www.virustotal.com/gui/url/012c9b37d5e7abfe211fd0cbcc4fc790a2fa6f30707e532c7b712505be97f96d) *(Verdict: 0/95 malicious)*
  - [http://www.bolton-sfc.ac.uk/](https://www.virustotal.com/gui/url/f74de74b52d1f2f069891515f01f4b8b58154b21a915bec9b3e723ea989313b5) *(Verdict: 0/95 malicious)*
  - [http://portal.bolton-sfc.ac.uk/](https://www.virustotal.com/gui/url/85614335271e9abf46d907ca7b3b07b33d1c08004e4c8ed19179e94b6397b21a) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [168.119.121.15](https://www.virustotal.com/gui/ip-address/168.119.121.15) *(Date: 2023-10-07)*
  - [35.197.235.12](https://www.virustotal.com/gui/ip-address/35.197.235.12) *(Date: 2020-08-28)*
  - [212.219.142.145](https://www.virustotal.com/gui/ip-address/212.219.142.145) *(Date: 2019-09-28)*
- **Subdomains**:
  - [applicant.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/applicant.bolton-sfc.ac.uk)
  - [bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/bolton-sfc.ac.uk)
  - [mobile.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/mobile.bolton-sfc.ac.uk)
  - [b6appapi.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/b6appapi.bolton-sfc.ac.uk)
  - [idp.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/idp.bolton-sfc.ac.uk)
  - [psp.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/psp.bolton-sfc.ac.uk)
  - [mfa.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/mfa.bolton-sfc.ac.uk)
  - [utm.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/utm.bolton-sfc.ac.uk)
  - [autodiscover.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.bolton-sfc.ac.uk)
  - [mail.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/mail.bolton-sfc.ac.uk)
  - [axcms.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/axcms.bolton-sfc.ac.uk)
  - [es1000.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/es1000.bolton-sfc.ac.uk)
  - [ns0.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/ns0.bolton-sfc.ac.uk)
  - [remote.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/remote.bolton-sfc.ac.uk)
  - [titan.bolton-sfc.ac.uk](https://www.virustotal.com/gui/domain/titan.bolton-sfc.ac.uk)
---
## Target (DOMAIN): [boltonsix.ac.uk](https://www.virustotal.com/gui/domain/boltonsix.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.boltonsix.ac.uk](https://www.virustotal.com/gui/domain/www.boltonsix.ac.uk)
---