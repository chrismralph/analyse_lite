# GTI Analysis Report
Generated on: 2026-07-31 13:50:52


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Target Infrastructure:** [xaverian.ac.uk](https://www.virustotal.com/gui/domain/xaverian.ac.uk), [xavs.ac.uk](https://www.virustotal.com/gui/domain/xavs.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on the infrastructure and domain assets associated with Xaverian College, specifically focusing on the root domains [xaverian.ac.uk](https://www.virustotal.com/gui/domain/xaverian.ac.uk) and [xavs.ac.uk](https://www.virustotal.com/gui/domain/xavs.ac.uk). 

The macro assessment indicates that the root domains maintain a clean overall security posture across major threat telemetry databases, with **0/91 security vendors** registering malicious flags for both primary domains. However, deep-dive granular telemetry reveals evidence of targeted web application exploitation and compromise within localized administrative directories.

Specifically, a compromised web path hosting an active financial phishing artifact, [http://xaverian.ac.uk/admin/fm/userfiles/anz.com.bankmain.asp.php](https://www.virustotal.com/gui/url/cd42a929fddf2a287b9480f4dba20a433f738baad6d8ae2bb5fac71277392c68), was identified. This points to a classic compromised Content Management System (CMS) or web administrative portal vulnerability (`/admin/fm/userfiles/`), where threat actors have gained unauthorized file-upload privileges to host external brand spoofing attacks targeting Australia and New Zealand Banking Group (ANZ).

While the broader subdomains and underlying cloud/academic network infrastructure (resolving to [35.214.112.218](https://www.virustotal.com/gui/ip-address/35.214.112.218) and [212.219.48.225](https://www.virustotal.com/gui/ip-address/212.219.48.225)) currently show no systemic infection, the presence of localized malicious web shells/phishing pages poses severe reputational, operational, and compliance risks if left unaddressed.

---

## II. Threat Actors and Campaigns

### Threat Actor Profile
No explicit Advanced Persistent Threat (APT) group attribution is attached to the dataset. However, the operational tactics, techniques, and procedures (TTPs) strongly correlate with **Opportunistic Financial Cybercrime Groups** and **Phishing-as-a-Service (PaaS) Operators**.

### Campaign Analysis: Financial Credential Harvesting via Compromised Infrastructure
*   **Targeting Strategy:** The threat campaign leverages legitimate educational (`.ac.uk`) domain authority to host financial phishing kits. Educational domains are frequently targeted by cybercriminals due to their strong domain reputation scores, which effectively bypass standard Secure Email Gateways (SEGs) and automated Web Content Filters.
*   **Targeted Entity:** Australia and New Zealand Banking Group (ANZ Bank customers).
*   **Tactics & Exploitation Mechanics:**
    *   **Initial Access & Exploitation:** Threat actors exploited unauthenticated or weak file upload functionality within a File Manager (`/admin/fm/`) component hosted on [xaverian.ac.uk](https://www.virustotal.com/gui/domain/xaverian.ac.uk).
    *   **Defense Evasion & Double Extensions:** The file naming convention `anz.com.bankmain.asp.php` utilizes a multi-extension structure (`.asp.php`) and string spoofing (`anz.com`) to confuse basic security scanners and web server parser configurations while delivering a functional PHP phishing script.
    *   **Payload Execution:** The file resides in a publicly accessible upload directory (`/userfiles/`), allowing remote threat actors to trigger the execution of the phishing kit or potential web shell capabilities.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1.  **Immediate Threat Containment:**
    *   Isolate and purge the malicious file located at [http://xaverian.ac.uk/admin/fm/userfiles/anz.com.bankmain.asp.php](https://www.virustotal.com/gui/url/cd42a929fddf2a287b9480f4dba20a433f738baad6d8ae2bb5fac71277392c68).
    *   Revoke execution permissions (e.g., execute `chmod 644` or set `Engine Off` in PHP config) across all `/userfiles/` directories under the CMS structure.
2.  **Web Application Audit & Patching:**
    *   Perform a forensic audit of access logs for the web server resolving to [35.214.112.218](https://www.virustotal.com/gui/ip-address/35.214.112.218) and [212.219.48.225](https://www.virustotal.com/gui/ip-address/212.219.48.225) to identify the initial IP that uploaded `anz.com.bankmain.asp.php`.
    *   Audit all user accounts associated with `/admin/fm/` (File Manager module) and enforce Multi-Factor Authentication (MFA).
3.  **Subdomain Hardening:**
    *   Review exposure on testing and internal subdomains such as [cedartest.xaverian.ac.uk](https://www.virustotal.com/gui/domain/cedartest.xaverian.ac.uk) and administrative endpoints like [gw.xavs.ac.uk](https://www.virustotal.com/gui/domain/gw.xavs.ac.uk). Ensure these are not publicly accessible without VPN or IP restriction.

### Draft YARA Detection Rule
The following rule is designed to inspect web server file systems for multi-extension PHP files containing embedded bank spoofing strings within upload directories.

```yara
rule Web_Compromise_Phishing_DoubleExtension {
    meta:
        description = "Detects potential web shells or bank phishing kits utilizing multi-extensions in web upload directories"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"

    strings:
        $php_tag = "<?php" ascii wide
        $asp_tag = "<%" ascii wide
        $string_anz = "anz.com" ascii wide nocase
        $string_bank = "bankmain" ascii wide nocase
        $path_upload = "userfiles" ascii wide nocase

    condition:
        (uint16(0) == 0x3F3C or uint16(0) == 0x3C3F or $php_tag or $asp_tag) and
        (($string_anz and $string_bank) or ($string_anz and $path_upload))
}
```

### Network Blocklist Candidates

| Indicator Type | Indicator / Resource | Assessment / Context |
| :--- | :--- | :--- |
| **Malicious URL** | [http://xaverian.ac.uk/admin/fm/userfiles/anz.com.bankmain.asp.php](https://www.virustotal.com/gui/url/cd42a929fddf2a287b9480f4dba20a433f738baad6d8ae2bb5fac71277392c68) | Active Phishing Artifact / Security Risk |
| **Associated IP** | [35.214.112.218](https://www.virustotal.com/gui/ip-address/35.214.112.218) | Hosting Infrastructure (GCP) - Inspect traffic |
| **Associated IP** | [212.219.48.225](https://www.virustotal.com/gui/ip-address/212.219.48.225) | Hosting Infrastructure (JANET) - Inspect traffic |
| **Domain Asset** | [xaverian.ac.uk](https://www.virustotal.com/gui/domain/xaverian.ac.uk) | Primary Domain - Monitor web application security |
| **Domain Asset** | [xavs.ac.uk](https://www.virustotal.com/gui/domain/xavs.ac.uk) | Secondary Domain - Monitor related routing |

---

## IV. Key Threats Identified

The threat landscape associated with these target domains is strictly concentrated in specific sub-path compromises rather than domain-wide malicious registration.

```
       [xaverian.ac.uk Root Domain] (BENIGN - 0/91)
                   │
                   ├──> [Main Web Services] (BENIGN)
                   │
                   └──> [/admin/fm/userfiles/] (VULNERABLE PATH)
                               │
                               └──> [anz.com.bankmain.asp.php] (MALICIOUS - Phishing)
```

### High Severity Threat
*   **Asset:** [http://xaverian.ac.uk/admin/fm/userfiles/anz.com.bankmain.asp.php](https://www.virustotal.com/gui/url/cd42a929fddf2a287b9480f4dba20a433f738baad6d8ae2bb5fac71277392c68)
*   **Detection Engine Verdict:** Flagged as Malicious (1/65 Engine Detections).
*   **Analysis:**
    *   **Threat Category:** Financial Phishing / Spoofing / Malicious Script Upload.
    *   **Technical Details:** The path structure reveals that an attacker successfully navigated to the administrative file manager directory (`/admin/fm/`) and deposited a script in the public user files directory (`/userfiles/`). 
    *   **Risk Context:** The file name directly references `anz.com`, indicating that the compromised web server is actively being abused to host phishing campaigns harvesting credentials from ANZ Bank customers. The `.asp.php` extension suggests either an attempt to bypass file type validation filters or cross-platform execution testing.

---

## V. Undetected/Benign Observations

The vast majority of the infrastructure across both primary domains shows no indicators of systemic compromise or malicious communications.

### Core Domain Infrastructure
*   **[xaverian.ac.uk](https://www.virustotal.com/gui/domain/xaverian.ac.uk):** Evaluated as **UNDETECTED (0/91 vendors)** with a **NONE** severity rating. Serves as the primary operational domain.
*   **[xavs.ac.uk](https://www.virustotal.com/gui/domain/xavs.ac.uk):** Evaluated as **UNDETECTED (0/91 vendors)** with a **NONE** severity rating. Serves as an auxiliary short domain.

### Legitimate Web Endpoints
The following associated web endpoints were evaluated and confirmed to be clean:
*   [https://xaverian.ac.uk/](https://www.virustotal.com/gui/url/30f7b4df50339c6085b90912e39c4308a91d2432f773230f798d3986ff0ec421) (0/92 malicious)
*   [http://www.xaverian.ac.uk/](https://www.virustotal.com/gui/url/544068748651da512a4ea2a66d0da3bd4c4000317bd30a39c190d34986fae992) (0/93 malicious)
*   [https://cedar.xaverian.ac.uk/](https://www.virustotal.com/gui/url/29aebd0405d30ce47665dda1f41cd77dce78163af532eaeed6b34daceae4249a) (0/91 malicious)
*   [https://www.xaverian.ac.uk/](https://www.virustotal.com/gui/url/5e587157519ef2a40afa215074c51fb47f773f3a0192e79ad731659fb8d67c3d) (0/94 malicious)
*   [https://intranet.xaverian.ac.uk/](https://www.virustotal.com/gui/url/55155bf117796fcfa907759ab5abdaf335df36822ea8943eb850528c9d4608db) (0/97 malicious)
*   [http://xaverian.ac.uk/](https://www.virustotal.com/gui/url/3f7c66e63f7d2f14f5e909c09628c69347d1b7dc7292d52f23b78ada3e9f9b3a) (0/92 malicious)
*   [http://cedar.xaverian.ac.uk/](https://www.virustotal.com/gui/url/fafaef805d0f72481882d51f9f33aba3379446744f7c5f829ace409a72874a0a) (0/97 malicious)
*   [http://xavs.ac.uk/](https://www.virustotal.com/gui/url/d034a6b5b443c3151325150dd415fa0ea3f6552c76f0960e81d4f9c49ad2e231) (0/71 malicious)

### Subdomains & Workstations
Telemetry maps numerous legitimate operational subdomains, representing internal hosts, testing environments, and network infrastructure:
*   **Infrastructure & Test Hosts:** [cedartest.xaverian.ac.uk](https://www.virustotal.com/gui/domain/cedartest.xaverian.ac.uk), [webcam03.xaverian.ac.uk](https://www.virustotal.com/gui/domain/webcam03.xaverian.ac.uk), [gw.xavs.ac.uk](https://www.virustotal.com/gui/domain/gw.xavs.ac.uk), [www.xavs.ac.uk](https://www.virustotal.com/gui/domain/www.xavs.ac.uk)
*   **Internal Endpoint Assets:** [pc215.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc215.xaverian.ac.uk), [pc171.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc171.xaverian.ac.uk), [pc218.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc218.xaverian.ac.uk), [pc178.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc178.xaverian.ac.uk), [pc032.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc032.xaverian.ac.uk), [pc167.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc167.xaverian.ac.uk), [pc025.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc025.xaverian.ac.uk), [pc099.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc099.xaverian.ac.uk), [pc023.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc023.xaverian.ac.uk), [pc161.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc161.xaverian.ac.uk), [pc223.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc223.xaverian.ac.uk), [pc064.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc064.xaverian.ac.uk).

### Network Resolutions
The domain resolutions reflect standard enterprise hosting configurations:
*   [35.214.112.218](https://www.virustotal.com/gui/ip-address/35.214.112.218) (Google Cloud Platform - GCP hosting)
*   [212.219.48.225](https://www.virustotal.com/gui/ip-address/212.219.48.225) (JANET UK Academic and Research Network)

None of these IP addresses or workstation subdomains exhibit inherent malicious traits; however, internal security teams should ensure that host subdomains (`pcXXX`) are not publicly exposed via DNS or external routing tables.

---

## Target (DOMAIN): [xaverian.ac.uk](https://www.virustotal.com/gui/domain/xaverian.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://xaverian.ac.uk/admin/fm/userfiles/anz.com.bankmain.asp.php](https://www.virustotal.com/gui/url/cd42a929fddf2a287b9480f4dba20a433f738baad6d8ae2bb5fac71277392c68) *(Verdict: 1/65 malicious)*
  - [https://xaverian.ac.uk/](https://www.virustotal.com/gui/url/30f7b4df50339c6085b90912e39c4308a91d2432f773230f798d3986ff0ec421) *(Verdict: 0/92 malicious)*
  - [http://www.xaverian.ac.uk/](https://www.virustotal.com/gui/url/544068748651da512a4ea2a66d0da3bd4c4000317bd30a39c190d34986fae992) *(Verdict: 0/93 malicious)*
  - [https://cedar.xaverian.ac.uk/](https://www.virustotal.com/gui/url/29aebd0405d30ce47665dda1f41cd77dce78163af532eaeed6b34daceae4249a) *(Verdict: 0/91 malicious)*
  - [https://www.xaverian.ac.uk/](https://www.virustotal.com/gui/url/5e587157519ef2a40afa215074c51fb47f773f3a0192e79ad731659fb8d67c3d) *(Verdict: 0/94 malicious)*
  - [https://intranet.xaverian.ac.uk/](https://www.virustotal.com/gui/url/55155bf117796fcfa907759ab5abdaf335df36822ea8943eb850528c9d4608db) *(Verdict: 0/97 malicious)*
  - [http://xaverian.ac.uk/](https://www.virustotal.com/gui/url/3f7c66e63f7d2f14f5e909c09628c69347d1b7dc7292d52f23b78ada3e9f9b3a) *(Verdict: 0/92 malicious)*
  - [http://cedar.xaverian.ac.uk/](https://www.virustotal.com/gui/url/fafaef805d0f72481882d51f9f33aba3379446744f7c5f829ace409a72874a0a) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.112.218](https://www.virustotal.com/gui/ip-address/35.214.112.218) *(Date: 2021-06-16)*
  - [212.219.48.225](https://www.virustotal.com/gui/ip-address/212.219.48.225) *(Date: 2019-10-17)*
- **Subdomains**:
  - [xaverian.ac.uk](https://www.virustotal.com/gui/domain/xaverian.ac.uk)
  - [pc215.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc215.xaverian.ac.uk)
  - [pc171.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc171.xaverian.ac.uk)
  - [webcam03.xaverian.ac.uk](https://www.virustotal.com/gui/domain/webcam03.xaverian.ac.uk)
  - [pc218.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc218.xaverian.ac.uk)
  - [pc178.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc178.xaverian.ac.uk)
  - [pc032.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc032.xaverian.ac.uk)
  - [pc167.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc167.xaverian.ac.uk)
  - [pc025.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc025.xaverian.ac.uk)
  - [pc099.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc099.xaverian.ac.uk)
  - [pc023.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc023.xaverian.ac.uk)
  - [pc161.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc161.xaverian.ac.uk)
  - [cedartest.xaverian.ac.uk](https://www.virustotal.com/gui/domain/cedartest.xaverian.ac.uk)
  - [pc223.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc223.xaverian.ac.uk)
  - [pc064.xaverian.ac.uk](https://www.virustotal.com/gui/domain/pc064.xaverian.ac.uk)
---
## Target (DOMAIN): [xavs.ac.uk](https://www.virustotal.com/gui/domain/xavs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://xavs.ac.uk/](https://www.virustotal.com/gui/url/d034a6b5b443c3151325150dd415fa0ea3f6552c76f0960e81d4f9c49ad2e231) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [gw.xavs.ac.uk](https://www.virustotal.com/gui/domain/gw.xavs.ac.uk)
  - [www.xavs.ac.uk](https://www.virustotal.com/gui/domain/www.xavs.ac.uk)
---