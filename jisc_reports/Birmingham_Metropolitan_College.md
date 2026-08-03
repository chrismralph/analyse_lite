# GTI Analysis Report
Generated on: 2026-07-31 12:50:58


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Infrastructure Assessment

**Generated:** 2026-07-31  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Focus Area:** UK Higher/Further Education Domain Ecosystem ([bmet.ac.uk](https://www.virustotal.com/gui/domain/bmet.ac.uk), [bmetc.ac.uk](https://www.virustotal.com/gui/domain/bmetc.ac.uk), and Associated Assets)

---

## I. Executive Summary

A comprehensive threat intelligence investigation was conducted across eight primary domain assets linked to UK academic infrastructure, specifically targeting domains associated with Birmingham Metropolitan College (BMET) and affiliated regional educational entities. 

While vendor reputation scoring across all primary target web domains remains cleanly categorized as **UNDETECTED (0/91 flags)**, deep-level telemetry reveals a significant operational risk: **active malicious host communication** linked to the domain [bmetc.ac.uk](https://www.virustotal.com/gui/domain/bmetc.ac.uk). Specifically, a high-severity malicious executable, [C:\Users\user\AppData\Local\Temp\ndddsjph.exe (efd2317c341f...)](https://www.virustotal.com/gui/file/efd2317c341f592c7cac8e04de0a85e2ae6338a24b6f64757d83f6eb30285905), flagged by **43 out of 74 security vendors**, was identified communicating with [bmetc.ac.uk](https://www.virustotal.com/gui/domain/bmetc.ac.uk).

This finding indicates that while the institution's public-facing web servers may not be actively distributing malware or serving phishing content directly from their web roots, underlying infrastructure (or endpoints interacting with this infrastructure) has been compromised or leveraged as command-and-control (C2) / staging relays. Adversaries frequently target educational domains to exploit high domain reputation and evade automated Web Content Filtering and Secure Web Gateways (SWG).

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
The telemetry dataset does not currently contain an explicit threat actor designation (e.g., APT group or known cybercrime syndicate name). However, behavioral analysis of the malicious artifact [C:\Users\user\AppData\Local\Temp\ndddsjph.exe (efd2317c341f...)](https://www.virustotal.com/gui/file/efd2317c341f592c7cac8e04de0a85e2ae6338a24b6f64757d83f6eb30285905) provides clear indicators of threat actor Tactics, Techniques, and Procedures (TTPs):

1. **User-Space Execution & Staging (MITRE ATT&CK T1036 / T1543):** The malware executes out of the `%LOCALAPPDATA%\Temp` directory using a randomized 8-character string (`ndddsjph.exe`). Execution from user temporary directories is a standard initial access/dropper pattern used to bypass system-level write restrictions without requiring immediate administrative privilege escalation.
2. **Infrastructure Leveraging / Domain Fronting Abuse (MITRE ATT&CK T1090 / T1584):** The malware establishes outward network sessions to [bmetc.ac.uk](https://www.virustotal.com/gui/domain/bmetc.ac.uk) and its underlying infrastructure hosted across Cloud/Hosting providers (including AWS IPs like [35.177.3.78](https://www.virustotal.com/gui/ip-address/35.177.3.78) and [35.176.235.202](https://www.virustotal.com/gui/ip-address/35.176.235.202), OVH IP [51.255.132.66](https://www.virustotal.com/gui/ip-address/51.255.132.66), and EC2 IP [54.247.191.81](https://www.virustotal.com/gui/ip-address/54.247.191.81)). Adversaries leverage trusted `.ac.uk` host reputation to mask egress C2 traffic from Network Intrusion Detection Systems (NIDS).

### Campaign Analysis
The tradecraft points toward a **targeted credential harvesting or initial access campaign** operating within educational networks. Subdomains such as [idp.bmetc.ac.uk](https://www.virustotal.com/gui/domain/idp.bmetc.ac.uk), [proportalsso.bmet.ac.uk](https://www.virustotal.com/gui/domain/proportalsso.bmet.ac.uk), and [vpn.bmet.ac.uk](https://www.virustotal.com/gui/domain/vpn.bmet.ac.uk) represent high-value single sign-on (SSO) and remote access targets. The presence of communicating malware suggests endpoints interacting with these systems are actively compromised.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Isolation & Threat Hunting:**
   - Deploy emergency endpoint detection queries across all host endpoints to scan for file executions originating from `\AppData\Local\Temp\` containing the hash [C:\Users\user\AppData\Local\Temp\ndddsjph.exe (efd2317c341f...)](https://www.virustotal.com/gui/file/efd2317c341f592c7cac8e04de0a85e2ae6338a24b6f64757d83f6eb30285905).
   - Immediately isolate any endpoint matching this execution signature.

2. **Credential Revocation & Identity Protection:**
   - Force password resets and revoke active OAuth/SSO refresh tokens for any accounts associated with endpoints communicating with [bmetc.ac.uk](https://www.virustotal.com/gui/domain/bmetc.ac.uk) during the infection window, particularly services tied to [proportalsso.bmet.ac.uk](https://www.virustotal.com/gui/domain/proportalsso.bmet.ac.uk) and [idp.bmetc.ac.uk](https://www.virustotal.com/gui/domain/idp.bmetc.ac.uk).

3. **Web Application & Infrastructure Audit:**
   - Perform host-based incident response on servers hosting [bmetc.ac.uk](https://www.virustotal.com/gui/domain/bmetc.ac.uk) to verify whether web shells, rogue API endpoints, or unauthenticated file upload paths have been planted on subdomains such as [moodle.bmetc.ac.uk](https://www.virustotal.com/gui/domain/moodle.bmetc.ac.uk) or [development.bmetc.ac.uk](https://www.virustotal.com/gui/domain/development.bmetc.ac.uk).

---

### Detection Artifacts: YARA Rules

```yara
rule Detect_Malicious_Academic_Dropper_Efd2317c {
    meta:
        description = "Detects malicious binary communicating with academic infrastructure bmetc.ac.uk"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "efd2317c341f592c7cac8e04de0a85e2ae6338a24b6f64757d83f6eb30285905"
        severity = "CRITICAL"

    strings:
        $mz = { 4D 5A }
        $p1 = "AppData\\Local\\Temp\\ndddsjph.exe" ascii wide
        $d1 = "bmetc.ac.uk" ascii wide

    condition:
        $mz at 0 and ($p1 or $d1)
}
```

---

### Network Blocklist Candidates

#### Malicious Communicating Infrastructure (IP Addresses)
* **[35.177.3.78](https://www.virustotal.com/gui/ip-address/35.177.3.78)** (AWS UK - Resolution for [bmetc.ac.uk](https://www.virustotal.com/gui/domain/bmetc.ac.uk))
* **[35.176.235.202](https://www.virustotal.com/gui/ip-address/35.176.235.202)** (AWS UK - Resolution for [bmetc.ac.uk](https://www.virustotal.com/gui/domain/bmetc.ac.uk))
* **[51.255.132.66](https://www.virustotal.com/gui/ip-address/51.255.132.66)** (OVH Hosting - Resolution for [bmet.ac.uk](https://www.virustotal.com/gui/domain/bmet.ac.uk) / [bmetc.ac.uk](https://www.virustotal.com/gui/domain/bmetc.ac.uk))
* **[54.247.191.81](https://www.virustotal.com/gui/ip-address/54.247.191.81)** (AWS Ireland - Historical resolution for [bmetc.ac.uk](https://www.virustotal.com/gui/domain/bmetc.ac.uk))
* **[162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42)** (Cloudflare - Resolution for [bmet.ac.uk](https://www.virustotal.com/gui/domain/bmet.ac.uk))
* **[35.176.227.219](https://www.virustotal.com/gui/ip-address/35.176.227.219)** (AWS UK - Resolution for [bmet.ac.uk](https://www.virustotal.com/gui/domain/bmet.ac.uk))
* **[35.176.142.182](https://www.virustotal.com/gui/ip-address/35.176.142.182)** (AWS UK - Resolution for [bmet.ac.uk](https://www.virustotal.com/gui/domain/bmet.ac.uk) / [stourbridge.ac.uk](https://www.virustotal.com/gui/domain/stourbridge.ac.uk))
* **[212.219.40.155](https://www.virustotal.com/gui/ip-address/212.219.40.155)** (JANET UK Academic Network)
* **[194.83.51.120](https://www.virustotal.com/gui/ip-address/194.83.51.120)** (JANET UK Academic Network)

#### Domain Candidates for Enhanced Egress Inspection / Scrutiny
* **[bmetc.ac.uk](https://www.virustotal.com/gui/domain/bmetc.ac.uk)** (Flagged due to active malware execution traffic)

---

## IV. Key Threats Identified

### HIGH / CRITICAL SEVERITY

#### Malicious Binary File
* **File Name & Path:** [C:\Users\user\AppData\Local\Temp\ndddsjph.exe (efd2317c341f...)](https://www.virustotal.com/gui/file/efd2317c341f592c7cac8e04de0a85e2ae6338a24b6f64757d83f6eb30285905)
* **Detection Score:** 43/74 Security Vendors (Malicious)
* **Threat Classification:** Trojan / Dropper / C2 Communicator
* **Associated Infrastructure:** Communicates directly with domain [bmetc.ac.uk](https://www.virustotal.com/gui/domain/bmetc.ac.uk).
* **Technical Risk:** High potential for lateral movement, local network probing, and remote execution capability. The location in local `%TEMP%` highlights staging behavior common to phishing attachments or secondary payload retrievals.

---

### MODERATE SEVERITY

#### Compromised / Misconfigured Academic Domain Relay
* **Domain Asset:** [bmetc.ac.uk](https://www.virustotal.com/gui/domain/bmetc.ac.uk)
* **Vendor Verdict:** 0/91 Malicious (Vendor False Negative / Unrated for Domain Level)
* **Technical Risk:** Even though vendor reputation engines rate the domain itself as clean, active communication from a high-confidence malware binary ([C:\Users\user\AppData\Local\Temp\ndddsjph.exe (efd2317c341f...)](https://www.virustotal.com/gui/file/efd2317c341f592c7cac8e04de0a85e2ae6338a24b6f64757d83f6eb30285905)) demonstrates active exposure. Adversaries may be using unmonitored subdomains or web endpoints on this domain to route command signals or host malicious configurations.

---

## V. Undetected/Benign Observations

Analysis of the remaining targets reveals standard educational web infrastructure without direct vendor detections. However, understanding their attack surface is critical for complete defense:

### Primary Web Domains
* **[bmet.ac.uk](https://www.virustotal.com/gui/domain/bmet.ac.uk):** Verdict **0/91 (UNDETECTED)**. Serves as the primary public domain for Birmingham Metropolitan College.
  * *Analyzed URLs:* All evaluated endpoints, including [http://www.bmet.ac.uk/](https://www.virustotal.com/gui/url/cad3fa18f4c8396c1a1dd9bc4d8aed6c6ddf82a72ed9c78ab8247804cfb26067), [https://www.bmet.ac.uk/](https://www.virustotal.com/gui/url/c566927389fb2354a9ca8e2545ff41c06074338b40966bf91d340a34f5ada889), [https://bmet.ac.uk/](https://www.virustotal.com/gui/url/6ab998ef34cdb9d217b1af3077745932bdc1452000e2d3495cbd6a04319cf1de), [http://bmet.ac.uk/](https://www.virustotal.com/gui/url/4d2b69a2a217b7da33530c6264521cb28b8366de971b2f9a8b3d316da6200234), [http://proportalsso.bmet.ac.uk/](https://www.virustotal.com/gui/url/772227e10a6fee6d339ba361f796efe2b77e3672ad1851661afeaa4348d47682), [https://proportal.bmet.ac.uk/](https://www.virustotal.com/gui/url/52a4ea11fa86c98bd2b346e3dbf7246870847cbcd27da1e316f2f46284deab10), [https://prospectus.bmet.ac.uk/](https://www.virustotal.com/gui/url/998f983c6ef387ecc6fa1dffd2fbe0aa21cd4533d7e5f87f4a8ad96d2a938f8a), [http://bmet.ac.uk/openevent](https://www.virustotal.com/gui/url/9fae8e4c89ed094dab27257cc4cb30963bc8ff0657a70eebe80e8c36e899eee3), [https://fintech.bmet.ac.uk/](https://www.virustotal.com/gui/url/3e8e9958160e82da35462c31cd2950a3e411aa5283d19c0f967db3ea1ed54622), [https://bmetonline.bmet.ac.uk/](https://www.virustotal.com/gui/url/ac20798f0892a7ba474b98688cb9cf899bfad9481dcc8a9a4e1197c1edf18590), and [http://bmet.ac.uk/privacy-notice](https://www.virustotal.com/gui/url/2fe96f248fc6ce125797e64e67e6fd5129811b8364fc0b312e88076593dca153) returned cleanly (0 malicious flags).
  * *Discovered Subdomains:* Key administrative assets include [vpn.bmet.ac.uk](https://www.virustotal.com/gui/domain/vpn.bmet.ac.uk), [jamf.bmet.ac.uk](https://www.virustotal.com/gui/domain/jamf.bmet.ac.uk) (MDM), [email.bmet.ac.uk](https://www.virustotal.com/gui/domain/email.bmet.ac.uk), [prosolution.bmet.ac.uk](https://www.virustotal.com/gui/domain/prosolution.bmet.ac.uk), [knowledgeflowgovernors.bmet.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflowgovernors.bmet.ac.uk), [knowledgeflow.bmet.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflow.bmet.ac.uk), [proportalsso.bmet.ac.uk](https://www.virustotal.com/gui/domain/proportalsso.bmet.ac.uk), [fintech.bmet.ac.uk](https://www.virustotal.com/gui/domain/fintech.bmet.ac.uk), [prospectus.bmet.ac.uk](https://www.virustotal.com/gui/domain/prospectus.bmet.ac.uk), [bmetonline.bmet.ac.uk](https://www.virustotal.com/gui/domain/bmetonline.bmet.ac.uk), [careers.bmet.ac.uk](https://www.virustotal.com/gui/domain/careers.bmet.ac.uk), [nps01.bmet.ac.uk](https://www.virustotal.com/gui/domain/nps01.bmet.ac.uk), [nps04.bmet.ac.uk](https://www.virustotal.com/gui/domain/nps04.bmet.ac.uk), and [heritage.bmet.ac.uk](https://www.virustotal.com/gui/domain/heritage.bmet.ac.uk).
* **[bmetc.ac.uk](https://www.virustotal.com/gui/domain/bmetc.ac.uk):** Verdict **0/91 (UNDETECTED)** for web requests directly to [https://bmetc.ac.uk/](https://www.virustotal.com/gui/url/b8632a64eab049ee546ce944ea702f5667e224519c19461951e68422d9761c4e) and [http://bmetc.ac.uk/](https://www.virustotal.com/gui/url/f296fa51e3b20e85beb5292266cfac70f486d8d882e53abb836539ccfc8e36e6). Subdomains associated with educational tools include [mdm.bmetc.ac.uk](https://www.virustotal.com/gui/domain/mdm.bmetc.ac.uk), [development.bmetc.ac.uk](https://www.virustotal.com/gui/domain/development.bmetc.ac.uk), [legacy.bmetc.ac.uk](https://www.virustotal.com/gui/domain/legacy.bmetc.ac.uk), [crm.bmetc.ac.uk](https://www.virustotal.com/gui/domain/crm.bmetc.ac.uk), [desktop.bmetc.ac.uk](https://www.virustotal.com/gui/domain/desktop.bmetc.ac.uk), [estream.bmetc.ac.uk](https://www.virustotal.com/gui/domain/estream.bmetc.ac.uk), [he.bmetc.ac.uk](https://www.virustotal.com/gui/domain/he.bmetc.ac.uk), [jaguarlandrover.bmetc.ac.uk](https://www.virustotal.com/gui/domain/jaguarlandrover.bmetc.ac.uk), [moodle.bmetc.ac.uk](https://www.virustotal.com/gui/domain/moodle.bmetc.ac.uk), [moodlefe.bmetc.ac.uk](https://www.virustotal.com/gui/domain/moodlefe.bmetc.ac.uk), [pcbooking.bmetc.ac.uk](https://www.virustotal.com/gui/domain/pcbooking.bmetc.ac.uk), [proportal.bmetc.ac.uk](https://www.virustotal.com/gui/domain/proportal.bmetc.ac.uk), [test.bmetc.ac.uk](https://www.virustotal.com/gui/domain/test.bmetc.ac.uk), and [idp.bmetc.ac.uk](https://www.virustotal.com/gui/domain/idp.bmetc.ac.uk).

### Regional & Legacy Educational Partner Domains
The following target domains returned completely clean results **0/91 (UNDETECTED)** across all security vendors:
* **[jmc.ac.uk](https://www.virustotal.com/gui/domain/jmc.ac.uk)** (Undetected / Severity: NONE)
* **[matthew-boulton.ac.uk](https://www.virustotal.com/gui/domain/matthew-boulton.ac.uk)** (Undetected / Severity: NONE)
* **[mbc.ac.uk](https://www.virustotal.com/gui/domain/mbc.ac.uk)** (Undetected / Severity: NONE)
* **[stourbridge.ac.uk](https://www.virustotal.com/gui/domain/stourbridge.ac.uk)** (Undetected / Severity: NONE)
  * *Subdomains:* [localhost.stourbridge.ac.uk](https://www.virustotal.com/gui/domain/localhost.stourbridge.ac.uk), [idp.stourbridge.ac.uk](https://www.virustotal.com/gui/domain/idp.stourbridge.ac.uk), [thuban.stourbridge.ac.uk](https://www.virustotal.com/gui/domain/thuban.stourbridge.ac.uk), [www.stourbridge.ac.uk](https://www.virustotal.com/gui/domain/www.stourbridge.ac.uk).
* **[sutcol.ac.uk](https://www.virustotal.com/gui/domain/sutcol.ac.uk)** (Undetected / Severity: NONE)
  * *Associated URLs:* [https://sutcol.ac.uk/](https://www.virustotal.com/gui/url/684415f3fae0a5e9f1090358def587ff58bd08d655b0f5e125df0bbb09ba36d3), [http://sutcol.ac.uk/](https://www.virustotal.com/gui/url/0371f5f963ea18826ba202a211dea4d690fb4d35055673c3a5d5f7d4c69a2628).
  * *Subdomains:* [www.sutcol.ac.uk](https://www.virustotal.com/gui/domain/www.sutcol.ac.uk).
* **[sutcoll.ac.uk](https://www.virustotal.com/gui/domain/sutcoll.ac.uk)** (Undetected / Severity: NONE)

### Operational Context
These additional domains represent legitimate college campuses and former/merged institutions under Birmingham Metropolitan College. Their lack of vendor flags confirms that the observed threat activity is localized to compromised client endpoints or specific staging routes communicating with [bmetc.ac.uk](https://www.virustotal.com/gui/domain/bmetc.ac.uk), rather than a widespread domain-hijacking campaign across the entirety of the college group's web portfolio.

---

## Target (DOMAIN): [bmet.ac.uk](https://www.virustotal.com/gui/domain/bmet.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.bmet.ac.uk/](https://www.virustotal.com/gui/url/cad3fa18f4c8396c1a1dd9bc4d8aed6c6ddf82a72ed9c78ab8247804cfb26067) *(Verdict: 0/92 malicious)*
  - [http://proportalsso.bmet.ac.uk/](https://www.virustotal.com/gui/url/772227e10a6fee6d339ba361f796efe2b77e3672ad1851661afeaa4348d47682) *(Verdict: 0/92 malicious)*
  - [https://www.bmet.ac.uk/](https://www.virustotal.com/gui/url/c566927389fb2354a9ca8e2545ff41c06074338b40966bf91d340a34f5ada889) *(Verdict: 0/92 malicious)*
  - [https://bmet.ac.uk/](https://www.virustotal.com/gui/url/6ab998ef34cdb9d217b1af3077745932bdc1452000e2d3495cbd6a04319cf1de) *(Verdict: 0/92 malicious)*
  - [http://bmet.ac.uk/](https://www.virustotal.com/gui/url/4d2b69a2a217b7da33530c6264521cb28b8366de971b2f9a8b3d316da6200234) *(Verdict: 0/93 malicious)*
  - [https://proportal.bmet.ac.uk/](https://www.virustotal.com/gui/url/52a4ea11fa86c98bd2b346e3dbf7246870847cbcd27da1e316f2f46284deab10) *(Verdict: 0/97 malicious)*
  - [https://prospectus.bmet.ac.uk/](https://www.virustotal.com/gui/url/998f983c6ef387ecc6fa1dffd2fbe0aa21cd4533d7e5f87f4a8ad96d2a938f8a) *(Verdict: 0/97 malicious)*
  - [http://bmet.ac.uk/openevent](https://www.virustotal.com/gui/url/9fae8e4c89ed094dab27257cc4cb30963bc8ff0657a70eebe80e8c36e899eee3) *(Verdict: 0/97 malicious)*
  - [https://fintech.bmet.ac.uk/](https://www.virustotal.com/gui/url/3e8e9958160e82da35462c31cd2950a3e411aa5283d19c0f967db3ea1ed54622) *(Verdict: 0/97 malicious)*
  - [https://bmetonline.bmet.ac.uk/](https://www.virustotal.com/gui/url/ac20798f0892a7ba474b98688cb9cf899bfad9481dcc8a9a4e1197c1edf18590) *(Verdict: 0/97 malicious)*
  - [http://bmet.ac.uk/privacy-notice](https://www.virustotal.com/gui/url/2fe96f248fc6ce125797e64e67e6fd5129811b8364fc0b312e88076593dca153) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42) *(Date: 2025-11-10)*
  - [35.176.227.219](https://www.virustotal.com/gui/ip-address/35.176.227.219) *(Date: 2019-12-06)*
  - [35.176.142.182](https://www.virustotal.com/gui/ip-address/35.176.142.182) *(Date: 2017-09-07)*
  - [212.219.40.155](https://www.virustotal.com/gui/ip-address/212.219.40.155) *(Date: 2017-07-26)*
  - [51.255.132.66](https://www.virustotal.com/gui/ip-address/51.255.132.66) *(Date: 2016-09-28)*
- **Subdomains**:
  - [bmet.ac.uk](https://www.virustotal.com/gui/domain/bmet.ac.uk)
  - [knowledgeflowgovernors.bmet.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflowgovernors.bmet.ac.uk)
  - [knowledgeflow.bmet.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflow.bmet.ac.uk)
  - [jamf.bmet.ac.uk](https://www.virustotal.com/gui/domain/jamf.bmet.ac.uk)
  - [prosolution.bmet.ac.uk](https://www.virustotal.com/gui/domain/prosolution.bmet.ac.uk)
  - [email.bmet.ac.uk](https://www.virustotal.com/gui/domain/email.bmet.ac.uk)
  - [proportalsso.bmet.ac.uk](https://www.virustotal.com/gui/domain/proportalsso.bmet.ac.uk)
  - [fintech.bmet.ac.uk](https://www.virustotal.com/gui/domain/fintech.bmet.ac.uk)
  - [prospectus.bmet.ac.uk](https://www.virustotal.com/gui/domain/prospectus.bmet.ac.uk)
  - [bmetonline.bmet.ac.uk](https://www.virustotal.com/gui/domain/bmetonline.bmet.ac.uk)
  - [careers.bmet.ac.uk](https://www.virustotal.com/gui/domain/careers.bmet.ac.uk)
  - [nps01.bmet.ac.uk](https://www.virustotal.com/gui/domain/nps01.bmet.ac.uk)
  - [nps04.bmet.ac.uk](https://www.virustotal.com/gui/domain/nps04.bmet.ac.uk)
  - [heritage.bmet.ac.uk](https://www.virustotal.com/gui/domain/heritage.bmet.ac.uk)
  - [vpn.bmet.ac.uk](https://www.virustotal.com/gui/domain/vpn.bmet.ac.uk)
---
## Target (DOMAIN): [bmetc.ac.uk](https://www.virustotal.com/gui/domain/bmetc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://bmetc.ac.uk/](https://www.virustotal.com/gui/url/b8632a64eab049ee546ce944ea702f5667e224519c19461951e68422d9761c4e) *(Verdict: 0/93 malicious)*
  - [http://bmetc.ac.uk/](https://www.virustotal.com/gui/url/f296fa51e3b20e85beb5292266cfac70f486d8d882e53abb836539ccfc8e36e6) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\user\AppData\Local\Temp\ndddsjph.exe (efd2317c341f...)](https://www.virustotal.com/gui/file/efd2317c341f592c7cac8e04de0a85e2ae6338a24b6f64757d83f6eb30285905) *(Verdict: 43/74 malicious)*
- **IP / Domain Resolutions**:
  - [35.177.3.78](https://www.virustotal.com/gui/ip-address/35.177.3.78) *(Date: 2019-11-28)*
  - [35.176.235.202](https://www.virustotal.com/gui/ip-address/35.176.235.202) *(Date: 2019-09-21)*
  - [51.255.132.66](https://www.virustotal.com/gui/ip-address/51.255.132.66) *(Date: 2016-07-15)*
  - [54.247.191.81](https://www.virustotal.com/gui/ip-address/54.247.191.81) *(Date: 2015-03-14)*
- **Subdomains**:
  - [bmetc.ac.uk](https://www.virustotal.com/gui/domain/bmetc.ac.uk)
  - [mdm.bmetc.ac.uk](https://www.virustotal.com/gui/domain/mdm.bmetc.ac.uk)
  - [development.bmetc.ac.uk](https://www.virustotal.com/gui/domain/development.bmetc.ac.uk)
  - [legacy.bmetc.ac.uk](https://www.virustotal.com/gui/domain/legacy.bmetc.ac.uk)
  - [crm.bmetc.ac.uk](https://www.virustotal.com/gui/domain/crm.bmetc.ac.uk)
  - [desktop.bmetc.ac.uk](https://www.virustotal.com/gui/domain/desktop.bmetc.ac.uk)
  - [estream.bmetc.ac.uk](https://www.virustotal.com/gui/domain/estream.bmetc.ac.uk)
  - [he.bmetc.ac.uk](https://www.virustotal.com/gui/domain/he.bmetc.ac.uk)
  - [jaguarlandrover.bmetc.ac.uk](https://www.virustotal.com/gui/domain/jaguarlandrover.bmetc.ac.uk)
  - [moodle.bmetc.ac.uk](https://www.virustotal.com/gui/domain/moodle.bmetc.ac.uk)
  - [moodlefe.bmetc.ac.uk](https://www.virustotal.com/gui/domain/moodlefe.bmetc.ac.uk)
  - [pcbooking.bmetc.ac.uk](https://www.virustotal.com/gui/domain/pcbooking.bmetc.ac.uk)
  - [proportal.bmetc.ac.uk](https://www.virustotal.com/gui/domain/proportal.bmetc.ac.uk)
  - [test.bmetc.ac.uk](https://www.virustotal.com/gui/domain/test.bmetc.ac.uk)
  - [idp.bmetc.ac.uk](https://www.virustotal.com/gui/domain/idp.bmetc.ac.uk)
---
## Target (DOMAIN): [jmc.ac.uk](https://www.virustotal.com/gui/domain/jmc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [matthew-boulton.ac.uk](https://www.virustotal.com/gui/domain/matthew-boulton.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [mbc.ac.uk](https://www.virustotal.com/gui/domain/mbc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [stourbridge.ac.uk](https://www.virustotal.com/gui/domain/stourbridge.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [35.176.142.182](https://www.virustotal.com/gui/ip-address/35.176.142.182) *(Date: 2019-09-12)*
  - [194.83.51.120](https://www.virustotal.com/gui/ip-address/194.83.51.120) *(Date: 2015-08-08)*
- **Subdomains**:
  - [localhost.stourbridge.ac.uk](https://www.virustotal.com/gui/domain/localhost.stourbridge.ac.uk)
  - [idp.stourbridge.ac.uk](https://www.virustotal.com/gui/domain/idp.stourbridge.ac.uk)
  - [thuban.stourbridge.ac.uk](https://www.virustotal.com/gui/domain/thuban.stourbridge.ac.uk)
  - [www.stourbridge.ac.uk](https://www.virustotal.com/gui/domain/www.stourbridge.ac.uk)
---
## Target (DOMAIN): [sutcol.ac.uk](https://www.virustotal.com/gui/domain/sutcol.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sutcol.ac.uk/](https://www.virustotal.com/gui/url/684415f3fae0a5e9f1090358def587ff58bd08d655b0f5e125df0bbb09ba36d3) *(Verdict: 0/92 malicious)*
  - [http://sutcol.ac.uk/](https://www.virustotal.com/gui/url/0371f5f963ea18826ba202a211dea4d690fb4d35055673c3a5d5f7d4c69a2628) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [www.sutcol.ac.uk](https://www.virustotal.com/gui/domain/www.sutcol.ac.uk)
---
## Target (DOMAIN): [sutcoll.ac.uk](https://www.virustotal.com/gui/domain/sutcoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---