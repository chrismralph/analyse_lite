# GTI Analysis Report
Generated on: 2026-07-31 13:03:26


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Focus Infrastructure:** UK Higher/Further Education Sector Assets ([efigroup.ac.uk](https://www.virustotal.com/gui/domain/efigroup.ac.uk), [efitraining.ac.uk](https://www.virustotal.com/gui/domain/efitraining.ac.uk), [fashionretail.ac.uk](https://www.virustotal.com/gui/domain/fashionretail.ac.uk), [fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/fashionretailacademy.ac.uk), [fra.ac.uk](https://www.virustotal.com/gui/domain/fra.ac.uk))

---

## I. Executive Summary

A comprehensive threat intelligence audit was conducted on five primary domain assets and their associated infrastructure tied to the Fashion Retail Academy and EFI Group academic ecosystem. This assessment analyzed multi-source telemetry from VirusTotal and Google Threat Intelligence (GTI), evaluating domain security posture, communicating subdomains, historical IP resolutions, and associated URLs.

### Key Takeaways:
* **Overall Threat Assessment Verdict:** **UNDETECTED / CLEAN** across all evaluated targets. Zero out of 91+ security vendors flagged any target domain or associated endpoint as malicious.
* **Overall Severity:** **NONE**. There is no active evidence of malware distribution, command-and-control (C2) activity, or ongoing phishing campaigns leveraging these domains.
* **Attack Surface Analysis:** Although no active malicious activity was detected, the infrastructure exposes critical organizational functions to the public internet, including Shibboleth single sign-on ([shib.fra.ac.uk](https://www.virustotal.com/gui/domain/shib.fra.ac.uk)), virtual private network endpoints ([vpn.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/vpn.fashionretailacademy.ac.uk)), Remote Desktop Services ([frards.fra.ac.uk](https://www.virustotal.com/gui/domain/frards.fra.ac.uk), [remote.fra.ac.uk](https://www.virustotal.com/gui/domain/remote.fra.ac.uk)), and legacy testing/development portals ([portaldev.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/portaldev.fashionretailacademy.ac.uk), [remsintegrationtest.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/remsintegrationtest.fashionretailacademy.ac.uk)).

---

## II. Threat Actors and Campaigns

Based on current dataset telemetry:
* **Attributed Threat Actors:** **None**. No Advanced Persistent Threat (APT) groups or financially motivated threat groups (e.g., ransomware affiliates, initial access brokers) were linked to these domain assets or IP addresses in the dataset.
* **Attributed Campaigns:** **None**. No active malicious campaigns, brand impersonation vectors, or spear-phishing operations targeting or originating from these assets were observed.

### Contextual Threat Intelligence Note:
Academic `.ac.uk` domains represent high-value targets for threat actors seeking user credentials and institutional network access. Common threats facing this vertical include:
1. **Credential Harvesting:** Adversaries target Shibboleth/SSO login portals (such as [shib.fra.ac.uk](https://www.virustotal.com/gui/domain/shib.fra.ac.uk) and [account.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/account.fashionretailacademy.ac.uk)) using adversary-in-the-middle (AitM) phishing frameworks (e.g., Evilginx).
2. **Initial Access via Remote Services:** Publicly accessible Remote Desktop Protocol (RDP) gateways (such as [frards.fra.ac.uk](https://www.virustotal.com/gui/domain/frards.fra.ac.uk) and [remote.fra.ac.uk](https://www.virustotal.com/gui/domain/remote.fra.ac.uk)) are routinely probed by automated scanners seeking unpatched vulnerabilities or weak brute-forced credentials.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps:
1. **Secure Identity & Remote Access Gateway Infrastructure:**
   * Mandate robust Multi-Factor Authentication (MFA), prioritizing FIDO2/WebAuthn phishing-resistant mechanisms across [shib.fra.ac.uk](https://www.virustotal.com/gui/domain/shib.fra.ac.uk) and [account.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/account.fashionretailacademy.ac.uk).
   * Restrict access to remote gateway subdomains like [frards.fra.ac.uk](https://www.virustotal.com/gui/domain/frards.fra.ac.uk), [remote.fra.ac.uk](https://www.virustotal.com/gui/domain/remote.fra.ac.uk), and [vpn.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/vpn.fashionretailacademy.ac.uk) via IP whitelisting or conditional access policies, ensuring RDP endpoints are behind secure gateways.
2. **Decommission/Isolate Test & Legacy Assets:**
   * Audit public exposure for development and legacy endpoints such as [portaldev.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/portaldev.fashionretailacademy.ac.uk), [remsintegrationtest.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/remsintegrationtest.fashionretailacademy.ac.uk), and [oldwebsite.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/oldwebsite.fashionretailacademy.ac.uk). Restrict public internet connectivity to these subdomains.
3. **Enforce HTTPS Redirects:**
   * Ensure HTTP traffic across endpoints like [http://www.efigroup.ac.uk/](https://www.virustotal.com/gui/url/3d1b43d47073eedbb7b5d6bbd275b5c779776c1f00634517bbb98e6d2cdcfc00), [http://efitraining.ac.uk/](https://www.virustotal.com/gui/url/704baaff5264b288f38c876f77c0d0f28cba7dc0224944e3908e7268bc97c32a), and [http://fra.ac.uk/](https://www.virustotal.com/gui/url/31791c32038512eb7ffc393238675ec7f212474e2a4e404ae635d77d4cda6079) automatically redirects to secure HTTPS connections with HSTS enabled.

### YARA Detection Syntax
Below is a draft YARA rule designed to monitor web server logs, landing pages, or incoming payloads attempting to harvest credentials or impersonate the target academic domains.

```yara
rule Academic_Credential_Phishing_Impersonation {
    meta:
        description = "Detects phishing content or suspicious web pages attempting brand impersonation of target academic institutions"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $brand1 = "Fashion Retail Academy" ascii wide nocase
        $brand2 = "EFI Group" ascii wide nocase
        $domain1 = "fashionretailacademy.ac.uk" ascii wide nocase
        $domain2 = "fra.ac.uk" ascii wide nocase
        $domain3 = "efigroup.ac.uk" ascii wide nocase
        
        $login1 = "type=\"password\"" ascii wide nocase
        $login2 = "Shibboleth" ascii wide nocase
        $login3 = "Sign in to your account" ascii wide nocase
    condition:
        any of ($brand*) and any of ($domain*) and 1 of ($login*)
}
```

### Network Blocklist & Allowlist Candidates
* **Malicious Network Blocklist:** None at this time. All queried domain targets and resolving IP addresses are non-malicious.
* **Infrastructure Monitoring / Whitelist Candidates:**
  * [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107) (Hosting infrastructure for [efigroup.ac.uk](https://www.virustotal.com/gui/domain/efigroup.ac.uk))
  * [191.235.176.12](https://www.virustotal.com/gui/ip-address/191.235.176.12) (Primary Microsoft Azure cloud infrastructure hosting multiple subdomains across [fashionretail.ac.uk](https://www.virustotal.com/gui/domain/fashionretail.ac.uk), [fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/fashionretailacademy.ac.uk), and [fra.ac.uk](https://www.virustotal.com/gui/domain/fra.ac.uk))
  * [20.50.64.15](https://www.virustotal.com/gui/ip-address/20.50.64.15) (Microsoft Azure cloud infrastructure for [fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/fashionretailacademy.ac.uk))
  * [194.154.20.3](https://www.virustotal.com/gui/ip-address/194.154.20.3) (Legacy IP resolution associated with [fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/fashionretailacademy.ac.uk))

---

## IV. Key Threats Identified

### Malicious File Analysis:
* **Critical / High / Medium Severity Files:** **Zero (0)** malicious files or file hashes were present in the target telemetry.

### Categorized Operational Risk Assessment:

```
+-----------------------------------------------------------------------------------+
| Severity | Asset / Vector                       | Risk Assessment                 |
+----------+--------------------------------------+---------------------------------+
| Critical | None Identified                      | N/A                             |
| High     | None Identified                      | N/A                             |
| Medium   | Remote Access & Identity Subdomains  | External exposure of RDP/VPN    |
| Low      | Plaintext HTTP Web Endpoints         | Risk of MITM on cleartext HTTP  |
+-----------------------------------------------------------------------------------+
```

1. **Medium Risk — Exposure of Remote Access Infrastructure:**
   * Assets: [vpn.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/vpn.fashionretailacademy.ac.uk), [frards.fra.ac.uk](https://www.virustotal.com/gui/domain/frards.fra.ac.uk), [remote.fra.ac.uk](https://www.virustotal.com/gui/domain/remote.fra.ac.uk), [shib.fra.ac.uk](https://www.virustotal.com/gui/domain/shib.fra.ac.uk), [account.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/account.fashionretailacademy.ac.uk)
   * Impact: Exposure of internal portals and remote access entry points elevates risk of brute-force, password-spraying, and zero-day exploitation targeting VPN/RDP software.

2. **Low Risk — Unencrypted HTTP Protocol Communication:**
   * Assets: [http://www.efigroup.ac.uk/](https://www.virustotal.com/gui/url/3d1b43d47073eedbb7b5d6bbd275b5c779776c1f00634517bbb98e6d2cdcfc00), [http://efigroup.ac.uk/](https://www.virustotal.com/gui/url/cdd30cbee8c5f223f5fe6804ac62d697c50fbd1f77fb073b6f964a3179645376), [http://efitraining.ac.uk/](https://www.virustotal.com/gui/url/704baaff5264b288f38c876f77c0d0f28cba7dc0224944e3908e7268bc97c32a), [http://www.fashionretailacademy.ac.uk/](https://www.virustotal.com/gui/url/cf608c50d97bb56d4b0b102bdef036a0829f7ba9d8326b6db8a52759369698c8), [http://fashionretailacademy.ac.uk/](https://www.virustotal.com/gui/url/ee3e0a8c17250868d73d496d003f2052404c7f245436c387ba402ce491ce5b2a), [http://www.fra.ac.uk/](https://www.virustotal.com/gui/url/04594fe40c687e7822d8eaede595a25e1e21c3735dee1054de128d5fbe27c319), [http://fra.ac.uk/](https://www.virustotal.com/gui/url/31791c32038512eb7ffc393238675ec7f212474e2a4e404ae635d77d4cda6079), [http://library.fra.ac.uk/](https://www.virustotal.com/gui/url/f0dbe4b202afd27e057a4f0022894f4c09a1dc433dc51afada74127a72cdaff3)
   * Impact: Unencrypted HTTP endpoints are susceptible to adversary-in-the-middle attacks if HTTPS redirect rules or HTTP Strict Transport Security (HSTS) headers are omitted.

---

## V. Undetected/Benign Observations

All assets evaluated returned a **0-detection verdict** across all security vendors. Below is the breakdown of the analyzed domain groups and infrastructure:

### 1. Primary Target Domain: [efigroup.ac.uk](https://www.virustotal.com/gui/domain/efigroup.ac.uk)
* **Verdict:** 0/91 vendors (UNDETECTED)
* **Communicating Infrastructure & URLs:**
  * [http://www.efigroup.ac.uk/](https://www.virustotal.com/gui/url/3d1b43d47073eedbb7b5d6bbd275b5c779776c1f00634517bbb98e6d2cdcfc00) (0/92)
  * [http://efigroup.ac.uk/](https://www.virustotal.com/gui/url/cdd30cbee8c5f223f5fe6804ac62d697c50fbd1f77fb073b6f964a3179645376) (0/98)
  * [https://www.efigroup.ac.uk/](https://www.virustotal.com/gui/url/684a1fe23ef44d53121e8fb9fdd1fa2ce67f9936c6b5f6ea48ef97f0ba509194) (0/97)
  * [https://efigroup.ac.uk/](https://www.virustotal.com/gui/url/e51b857c81d465bc6df148b8016619021edd3e58a420bf83e2d335a3f31fafa4) (0/96)
* **Subdomains:** [www.efigroup.ac.uk](https://www.virustotal.com/gui/domain/www.efigroup.ac.uk)
* **IP Resolutions:** [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107)

### 2. Primary Target Domain: [efitraining.ac.uk](https://www.virustotal.com/gui/domain/efitraining.ac.uk)
* **Verdict:** 0/91 vendors (UNDETECTED)
* **Communicating URLs:**
  * [http://efitraining.ac.uk/](https://www.virustotal.com/gui/url/704baaff5264b288f38c876f77c0d0f28cba7dc0224944e3908e7268bc97c32a) (0/92)

### 3. Primary Target Domain: [fashionretail.ac.uk](https://www.virustotal.com/gui/domain/fashionretail.ac.uk)
* **Verdict:** 0/91 vendors (UNDETECTED)
* **IP Resolutions:** [191.235.176.12](https://www.virustotal.com/gui/ip-address/191.235.176.12)
* **Subdomains & Functional Purpose:**
  * Mail Infrastructure: [mail.fashionretail.ac.uk](https://www.virustotal.com/gui/domain/mail.fashionretail.ac.uk), [webmail.fashionretail.ac.uk](https://www.virustotal.com/gui/domain/webmail.fashionretail.ac.uk), [imap.fashionretail.ac.uk](https://www.virustotal.com/gui/domain/imap.fashionretail.ac.uk), [pop.fashionretail.ac.uk](https://www.virustotal.com/gui/domain/pop.fashionretail.ac.uk)
  * Web Web Host: [www.fashionretail.ac.uk](https://www.virustotal.com/gui/domain/www.fashionretail.ac.uk)

### 4. Primary Target Domain: [fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/fashionretailacademy.ac.uk)
* **Verdict:** 0/91 vendors (UNDETECTED)
* **Communicating URLs:**
  * [https://www.fashionretailacademy.ac.uk/](https://www.virustotal.com/gui/url/d167b2809673f577e87b02636ca2be992656524784541e8dd4227998abd09979) (0/92)
  * [https://fashionretailacademy.ac.uk/](https://www.virustotal.com/gui/url/b805f46230d8e47caadaa29e76ea599239560d55148871ddef56ee6f1576091c) (0/92)
  * [http://www.fashionretailacademy.ac.uk/](https://www.virustotal.com/gui/url/cf608c50d97bb56d4b0b102bdef036a0829f7ba9d8326b6db8a52759369698c8) (0/92)
  * [http://fashionretailacademy.ac.uk/](https://www.virustotal.com/gui/url/ee3e0a8c17250868d73d496d003f2052404c7f245436c387ba402ce491ce5b2a) (0/92)
  * [https://coursematcher.fashionretailacademy.ac.uk/](https://www.virustotal.com/gui/url/e07de065236db9cbe07236251f183b13e6fc57bc53369ca9364442682738c9bf) (0/98)
  * [https://account.fashionretailacademy.ac.uk/](https://www.virustotal.com/gui/url/a7fa470aa512e9463a5be20a2a50e865a83bee0fc790eadc81d8b6a15f848664) (0/97)
* **IP Resolutions:** [20.50.64.15](https://www.virustotal.com/gui/ip-address/20.50.64.15), [191.235.176.12](https://www.virustotal.com/gui/ip-address/191.235.176.12), [194.154.20.3](https://www.virustotal.com/gui/ip-address/194.154.20.3)
* **Subdomains:**
  * Authentication / Accounts: [account.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/account.fashionretailacademy.ac.uk), [account2.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/account2.fashionretailacademy.ac.uk)
  * Remote Access: [vpn.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/vpn.fashionretailacademy.ac.uk)
  * Portals / Web Applications: [fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/fashionretailacademy.ac.uk), [web.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/web.fashionretailacademy.ac.uk), [business.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/business.fashionretailacademy.ac.uk), [coursematcher.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/coursematcher.fashionretailacademy.ac.uk), [apply.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/apply.fashionretailacademy.ac.uk), [applications.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/applications.fashionretailacademy.ac.uk), [fashioningthefuture.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/fashioningthefuture.fashionretailacademy.ac.uk), [mypc.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/mypc.fashionretailacademy.ac.uk)
  * DNS Infrastructure: [ns1.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/ns1.fashionretailacademy.ac.uk)
  * Testing / Legacy: [portaldev.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/portaldev.fashionretailacademy.ac.uk), [oldwebsite.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/oldwebsite.fashionretailacademy.ac.uk), [remsintegrationtest.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/remsintegrationtest.fashionretailacademy.ac.uk)

### 5. Primary Target Domain: [fra.ac.uk](https://www.virustotal.com/gui/domain/fra.ac.uk)
* **Verdict:** 0/91 vendors (UNDETECTED)
* **Communicating URLs:**
  * [http://www.fra.ac.uk/](https://www.virustotal.com/gui/url/04594fe40c687e7822d8eaede595a25e1e21c3735dee1054de128d5fbe27c319) (0/91)
  * [http://fra.ac.uk/](https://www.virustotal.com/gui/url/31791c32038512eb7ffc393238675ec7f212474e2a4e404ae635d77d4cda6079) (0/95)
  * [http://library.fra.ac.uk/](https://www.virustotal.com/gui/url/f0dbe4b202afd27e057a4f0022894f4c09a1dc433dc51afada74127a72cdaff3) (0/98)
* **IP Resolutions:** [191.235.176.12](https://www.virustotal.com/gui/ip-address/191.235.176.12)
* **Subdomains:**
  * Authentication / SSO: [shib.fra.ac.uk](https://www.virustotal.com/gui/domain/shib.fra.ac.uk), [secure.fra.ac.uk](https://www.virustotal.com/gui/domain/secure.fra.ac.uk)
  * Remote Desktop / Management: [frards.fra.ac.uk](https://www.virustotal.com/gui/domain/frards.fra.ac.uk), [remote.fra.ac.uk](https://www.virustotal.com/gui/domain/remote.fra.ac.uk), [da.fra.ac.uk](https://www.virustotal.com/gui/domain/da.fra.ac.uk)
  * APIs / Services: [portalapi.fra.ac.uk](https://www.virustotal.com/gui/domain/portalapi.fra.ac.uk), [printing.fra.ac.uk](https://www.virustotal.com/gui/domain/printing.fra.ac.uk), [pcut.fra.ac.uk](https://www.virustotal.com/gui/domain/pcut.fra.ac.uk), [cube2.fra.ac.uk](https://www.virustotal.com/gui/domain/cube2.fra.ac.uk), [view.fra.ac.uk](https://www.virustotal.com/gui/domain/view.fra.ac.uk), [heri.fra.ac.uk](https://www.virustotal.com/gui/domain/heri.fra.ac.uk)
  * Library Systems: [library.fra.ac.uk](https://www.virustotal.com/gui/domain/library.fra.ac.uk), [library-intra.fra.ac.uk](https://www.virustotal.com/gui/domain/library-intra.fra.ac.uk)
  * General Web Assets: [fra.ac.uk](https://www.virustotal.com/gui/domain/fra.ac.uk), [www.fra.ac.uk](https://www.virustotal.com/gui/domain/www.fra.ac.uk)

---

## Target (DOMAIN): [efigroup.ac.uk](https://www.virustotal.com/gui/domain/efigroup.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.efigroup.ac.uk/](https://www.virustotal.com/gui/url/3d1b43d47073eedbb7b5d6bbd275b5c779776c1f00634517bbb98e6d2cdcfc00) *(Verdict: 0/92 malicious)*
  - [http://efigroup.ac.uk/](https://www.virustotal.com/gui/url/cdd30cbee8c5f223f5fe6804ac62d697c50fbd1f77fb073b6f964a3179645376) *(Verdict: 0/98 malicious)*
  - [https://www.efigroup.ac.uk/](https://www.virustotal.com/gui/url/684a1fe23ef44d53121e8fb9fdd1fa2ce67f9936c6b5f6ea48ef97f0ba509194) *(Verdict: 0/97 malicious)*
  - [https://efigroup.ac.uk/](https://www.virustotal.com/gui/url/e51b857c81d465bc6df148b8016619021edd3e58a420bf83e2d335a3f31fafa4) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107) *(Date: 2024-05-23)*
- **Subdomains**:
  - [www.efigroup.ac.uk](https://www.virustotal.com/gui/domain/www.efigroup.ac.uk)
---
## Target (DOMAIN): [efitraining.ac.uk](https://www.virustotal.com/gui/domain/efitraining.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://efitraining.ac.uk/](https://www.virustotal.com/gui/url/704baaff5264b288f38c876f77c0d0f28cba7dc0224944e3908e7268bc97c32a) *(Verdict: 0/92 malicious)*
---
## Target (DOMAIN): [fashionretail.ac.uk](https://www.virustotal.com/gui/domain/fashionretail.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [191.235.176.12](https://www.virustotal.com/gui/ip-address/191.235.176.12) *(Date: 2019-11-30)*
- **Subdomains**:
  - [imap.fashionretail.ac.uk](https://www.virustotal.com/gui/domain/imap.fashionretail.ac.uk)
  - [webmail.fashionretail.ac.uk](https://www.virustotal.com/gui/domain/webmail.fashionretail.ac.uk)
  - [www.fashionretail.ac.uk](https://www.virustotal.com/gui/domain/www.fashionretail.ac.uk)
  - [pop.fashionretail.ac.uk](https://www.virustotal.com/gui/domain/pop.fashionretail.ac.uk)
  - [mail.fashionretail.ac.uk](https://www.virustotal.com/gui/domain/mail.fashionretail.ac.uk)
---
## Target (DOMAIN): [fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/fashionretailacademy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.fashionretailacademy.ac.uk/](https://www.virustotal.com/gui/url/d167b2809673f577e87b02636ca2be992656524784541e8dd4227998abd09979) *(Verdict: 0/92 malicious)*
  - [https://fashionretailacademy.ac.uk/](https://www.virustotal.com/gui/url/b805f46230d8e47caadaa29e76ea599239560d55148871ddef56ee6f1576091c) *(Verdict: 0/92 malicious)*
  - [http://www.fashionretailacademy.ac.uk/](https://www.virustotal.com/gui/url/cf608c50d97bb56d4b0b102bdef036a0829f7ba9d8326b6db8a52759369698c8) *(Verdict: 0/92 malicious)*
  - [http://fashionretailacademy.ac.uk/](https://www.virustotal.com/gui/url/ee3e0a8c17250868d73d496d003f2052404c7f245436c387ba402ce491ce5b2a) *(Verdict: 0/92 malicious)*
  - [https://coursematcher.fashionretailacademy.ac.uk/](https://www.virustotal.com/gui/url/e07de065236db9cbe07236251f183b13e6fc57bc53369ca9364442682738c9bf) *(Verdict: 0/98 malicious)*
  - [https://account.fashionretailacademy.ac.uk/](https://www.virustotal.com/gui/url/a7fa470aa512e9463a5be20a2a50e865a83bee0fc790eadc81d8b6a15f848664) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [20.50.64.15](https://www.virustotal.com/gui/ip-address/20.50.64.15) *(Date: 2022-02-16)*
  - [191.235.176.12](https://www.virustotal.com/gui/ip-address/191.235.176.12) *(Date: 2019-11-25)*
  - [194.154.20.3](https://www.virustotal.com/gui/ip-address/194.154.20.3) *(Date: 2014-11-21)*
- **Subdomains**:
  - [account2.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/account2.fashionretailacademy.ac.uk)
  - [fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/fashionretailacademy.ac.uk)
  - [web.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/web.fashionretailacademy.ac.uk)
  - [account.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/account.fashionretailacademy.ac.uk)
  - [business.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/business.fashionretailacademy.ac.uk)
  - [coursematcher.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/coursematcher.fashionretailacademy.ac.uk)
  - [portaldev.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/portaldev.fashionretailacademy.ac.uk)
  - [oldwebsite.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/oldwebsite.fashionretailacademy.ac.uk)
  - [fashioningthefuture.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/fashioningthefuture.fashionretailacademy.ac.uk)
  - [mypc.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/mypc.fashionretailacademy.ac.uk)
  - [remsintegrationtest.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/remsintegrationtest.fashionretailacademy.ac.uk)
  - [vpn.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/vpn.fashionretailacademy.ac.uk)
  - [apply.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/apply.fashionretailacademy.ac.uk)
  - [ns1.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/ns1.fashionretailacademy.ac.uk)
  - [applications.fashionretailacademy.ac.uk](https://www.virustotal.com/gui/domain/applications.fashionretailacademy.ac.uk)
---
## Target (DOMAIN): [fra.ac.uk](https://www.virustotal.com/gui/domain/fra.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.fra.ac.uk/](https://www.virustotal.com/gui/url/04594fe40c687e7822d8eaede595a25e1e21c3735dee1054de128d5fbe27c319) *(Verdict: 0/91 malicious)*
  - [http://fra.ac.uk/](https://www.virustotal.com/gui/url/31791c32038512eb7ffc393238675ec7f212474e2a4e404ae635d77d4cda6079) *(Verdict: 0/95 malicious)*
  - [http://library.fra.ac.uk/](https://www.virustotal.com/gui/url/f0dbe4b202afd27e057a4f0022894f4c09a1dc433dc51afada74127a72cdaff3) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [191.235.176.12](https://www.virustotal.com/gui/ip-address/191.235.176.12) *(Date: 2019-09-23)*
- **Subdomains**:
  - [printing.fra.ac.uk](https://www.virustotal.com/gui/domain/printing.fra.ac.uk)
  - [pcut.fra.ac.uk](https://www.virustotal.com/gui/domain/pcut.fra.ac.uk)
  - [portalapi.fra.ac.uk](https://www.virustotal.com/gui/domain/portalapi.fra.ac.uk)
  - [cube2.fra.ac.uk](https://www.virustotal.com/gui/domain/cube2.fra.ac.uk)
  - [view.fra.ac.uk](https://www.virustotal.com/gui/domain/view.fra.ac.uk)
  - [fra.ac.uk](https://www.virustotal.com/gui/domain/fra.ac.uk)
  - [frards.fra.ac.uk](https://www.virustotal.com/gui/domain/frards.fra.ac.uk)
  - [secure.fra.ac.uk](https://www.virustotal.com/gui/domain/secure.fra.ac.uk)
  - [remote.fra.ac.uk](https://www.virustotal.com/gui/domain/remote.fra.ac.uk)
  - [heri.fra.ac.uk](https://www.virustotal.com/gui/domain/heri.fra.ac.uk)
  - [shib.fra.ac.uk](https://www.virustotal.com/gui/domain/shib.fra.ac.uk)
  - [da.fra.ac.uk](https://www.virustotal.com/gui/domain/da.fra.ac.uk)
  - [library-intra.fra.ac.uk](https://www.virustotal.com/gui/domain/library-intra.fra.ac.uk)
  - [library.fra.ac.uk](https://www.virustotal.com/gui/domain/library.fra.ac.uk)
  - [www.fra.ac.uk](https://www.virustotal.com/gui/domain/www.fra.ac.uk)
---