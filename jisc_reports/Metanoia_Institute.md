# GTI Analysis Report
Generated on: 2026-07-31 13:19:15


## Executive AI Risk Report (Gemini)
# Executive Risk Report

**Target Domain:** [metanoia.ac.uk](https://www.virustotal.com/gui/domain/metanoia.ac.uk)  
**Report Date:** 2026-07-31  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [metanoia.ac.uk](https://www.virustotal.com/gui/domain/metanoia.ac.uk), associated with Metanoia Institute (a UK higher education/academic institution). The automated intelligence analysis across 91 security vendor engines returned a verdict of **UNDETECTED** with a threat severity of **NONE** (0/91 vendors flagging malicious activity).

Although no active malware campaigns, malicious file drops, or malicious URL detections are directly associated with [metanoia.ac.uk](https://www.virustotal.com/gui/domain/metanoia.ac.uk), intelligence correlation reveals **20 unique file assets** (primarily favicons and web icons) shared across lookalike or correlated web properties. These assets present potential exposure to brand impersonation, credential harvesting, or typosquatting campaigns targeting academic personnel and students. Furthermore, public exposure of administrative and infrastructure endpoints (e.g., [remote.metanoia.ac.uk](https://www.virustotal.com/gui/domain/remote.metanoia.ac.uk), [payments.metanoia.ac.uk](https://www.virustotal.com/gui/domain/payments.metanoia.ac.uk), and [moodle.metanoia.ac.uk](https://www.virustotal.com/gui/domain/moodle.metanoia.ac.uk)) highlights a broad attack surface that requires continuous monitoring and perimeter hardening.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
At the time of analysis, no threat actors (APTs or cybercrime groups) have been explicitly attributed to [metanoia.ac.uk](https://www.virustotal.com/gui/domain/metanoia.ac.uk) or its subdomains within available Google Threat Intelligence (GTI) telemetry. 

### Campaign Context & Sector Risk
While no targeted campaigns were identified in the immediate dataset, academic and higher education infrastructure (`.ac.uk`) remains a high-value target for various threat actor profiles:
* **Credential Harvesting & Spear-Phishing:** Threat actors frequently leverage compromised academic webmail portals (such as [webmail.metanoia.ac.uk](https://www.virustotal.com/gui/domain/webmail.metanoia.ac.uk)) and learning management systems like [moodle.metanoia.ac.uk](https://www.virustotal.com/gui/domain/moodle.metanoia.ac.uk) to hijack legitimate infrastructure for sending spam or stealing single sign-on (SSO) credentials.
* **Lookalike & Favicon Impersonation:** The identification of 20 correlated favicon file hashes indicates that threat actors or web crawlers have indexed the institutional web identity. Favicon hashes are routinely harvested by threat actors to build cloned phishing kits targeting educational portals.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Attack Surface Management (ASM):**
   * Review access controls and exposure on external management interfaces, specifically [remote.metanoia.ac.uk](https://www.virustotal.com/gui/domain/remote.metanoia.ac.uk), [ftp.metanoia.ac.uk](https://www.virustotal.com/gui/domain/ftp.metanoia.ac.uk), and [staging.metanoia.ac.uk](https://www.virustotal.com/gui/domain/staging.metanoia.ac.uk). Ensure staging environments are non-public or behind strict IP access control lists (ACLs).
2. **Favicon & Brand Impersonation Monitoring:**
   * Implement automated threat intelligence monitoring using the favicon hash signature of [metanoia.ac.uk](https://www.virustotal.com/gui/domain/metanoia.ac.uk) to detect third-party lookalike domains deploying identical visual assets for phishing.
3. **Multi-Factor Authentication (MFA) Audit:**
   * Enforce phishing-resistant MFA across all public-facing services, particularly [webmail.metanoia.ac.uk](https://www.virustotal.com/gui/domain/webmail.metanoia.ac.uk), [mail.metanoia.ac.uk](https://www.virustotal.com/gui/domain/mail.metanoia.ac.uk), and [payments.metanoia.ac.uk](https://www.virustotal.com/gui/domain/payments.metanoia.ac.uk).

### Draft YARA Rules
The following draft YARA rule is designed to assist SOC and Incident Response teams in identifying potential phishing kits, landing pages, or dropped files containing references to the domain identity and communication endpoints.

```yara
rule Detect_Metanoia_Domain_Identity_Artifacts {
    meta:
        description = "Detects web page templates, phishing kits, or documents containing domain indicators for metanoia.ac.uk"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"

    strings:
        $domain_main = "metanoia.ac.uk" ascii wide nocase
        $domain_moodle = "moodle.metanoia.ac.uk" ascii wide nocase
        $domain_remote = "remote.metanoia.ac.uk" ascii wide nocase
        $email_ref = "duncan.steed@metanoia.ac.uk" ascii wide nocase

    condition:
        any of ($domain_*) or $email_ref
}
```

### Network Blocklist Candidates

#### Historical & Associated IP Addresses
* [52.30.211.253](https://www.virustotal.com/gui/ip-address/52.30.211.253) *(Observed: 2019-12-09 - AWS Infrastructure)*
* [93.191.26.19](https://www.virustotal.com/gui/ip-address/93.191.26.19) *(Observed: 2016-09-23)*
* [213.146.154.34](https://www.virustotal.com/gui/ip-address/213.146.154.34) *(Observed: 2015-06-30)*

#### Core Domain Infrastructure (Monitor for Anomalous Traffic)
* [metanoia.ac.uk](https://www.virustotal.com/gui/domain/metanoia.ac.uk)
* [staging.metanoia.ac.uk](https://www.virustotal.com/gui/domain/staging.metanoia.ac.uk)
* [enterpriseenrollment.metanoia.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.metanoia.ac.uk)
* [events.metanoia.ac.uk](https://www.virustotal.com/gui/domain/events.metanoia.ac.uk)
* [lyncdiscover.metanoia.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.metanoia.ac.uk)
* [mail.metanoia.ac.uk](https://www.virustotal.com/gui/domain/mail.metanoia.ac.uk)
* [webmail.metanoia.ac.uk](https://www.virustotal.com/gui/domain/webmail.metanoia.ac.uk)
* [mirep.metanoia.ac.uk](https://www.virustotal.com/gui/domain/mirep.metanoia.ac.uk)
* [ftp.metanoia.ac.uk](https://www.virustotal.com/gui/domain/ftp.metanoia.ac.uk)
* [payments.metanoia.ac.uk](https://www.virustotal.com/gui/domain/payments.metanoia.ac.uk)
* [moodle.metanoia.ac.uk](https://www.virustotal.com/gui/domain/moodle.metanoia.ac.uk)
* [remote.metanoia.ac.uk](https://www.virustotal.com/gui/domain/remote.metanoia.ac.uk)
* [site.metanoia.ac.uk](https://www.virustotal.com/gui/domain/site.metanoia.ac.uk)
* [www.metanoia.ac.uk](https://www.virustotal.com/gui/domain/www.metanoia.ac.uk)

---

## IV. Key Threats Identified

### Malicious File Severity Analysis

* **Critical Severity:** None identified.
* **High Severity:** None identified.
* **Medium Severity:** None identified.
* **Low / Informational Severity:** None flagged directly as malicious. 

All files and URLs associated with [metanoia.ac.uk](https://www.virustotal.com/gui/domain/metanoia.ac.uk) currently exhibit clean vendor scores across GTI security partners.

---

## V. Undetected/Benign Observations

### Correlated Lookalike Sites (Same Favicon Hashes)
The domain shares image/favicon assets across 20 identified file hashes. These assets are categorized as benign web icons belonging to the target entity, but serve as primary tracking vectors for identifying brand cloning and lookalike domain registration:

1. [524d5cf7fa50a631662b48420b937edccfd7b4d3094f2c8dde01c1307c664840](https://www.virustotal.com/gui/file/524d5cf7fa50a631662b48420b937edccfd7b4d3094f2c8dde01c1307c664840)
2. [efcabea647da5ded2dd201373889890aea1060ff2656fbbe90a8045c89e98aea](https://www.virustotal.com/gui/file/efcabea647da5ded2dd201373889890aea1060ff2656fbbe90a8045c89e98aea)
3. [42b802e3bf0faf4eceaf26a20e2da1a0be5f237ecd63119dfde451d9fd1dec08](https://www.virustotal.com/gui/file/42b802e3bf0faf4eceaf26a20e2da1a0be5f237ecd63119dfde451d9fd1dec08)
4. [1be8761d7979be2bec1a7e1b2af3027eae6e16fc80654732a792db7efeb1eb7b](https://www.virustotal.com/gui/file/1be8761d7979be2bec1a7e1b2af3027eae6e16fc80654732a792db7efeb1eb7b)
5. [08be2d0c9b9500117307b2862537adcd716024870ba7121218294f3aab3cf407](https://www.virustotal.com/gui/file/08be2d0c9b9500117307b2862537adcd716024870ba7121218294f3aab3cf407)
6. [2711f388163ef2477064a744d5f224f9e97bbec91061e4587d8e4ef160110b4a](https://www.virustotal.com/gui/file/2711f388163ef2477064a744d5f224f9e97bbec91061e4587d8e4ef160110b4a)
7. [9c72fa65e561060e4f53ff669c41ea4d1773f29ce3c64af2dccd23ae2a6c0f12](https://www.virustotal.com/gui/file/9c72fa65e561060e4f53ff669c41ea4d1773f29ce3c64af2dccd23ae2a6c0f12)
8. [79746e5a64434ef976b04cb49e0f7fd3fb6f454c1d0faf6bc33484eb138fc69f](https://www.virustotal.com/gui/file/79746e5a64434ef976b04cb49e0f7fd3fb6f454c1d0faf6bc33484eb138fc69f)
9. [27ded5dfaf8af974a59f706573228dfe4d3564c82bdcda02dde515102fd00617](https://www.virustotal.com/gui/file/27ded5dfaf8af974a59f706573228dfe4d3564c82bdcda02dde515102fd00617)
10. [5fc180aa9b59d9fb63c132c1c175e8a8837c75d31ede7b82740691ef258e3e74](https://www.virustotal.com/gui/file/5fc180aa9b59d9fb63c132c1c175e8a8837c75d31ede7b82740691ef258e3e74)
11. [5ccc8e4f8eaefe8ab7cfa8ffd25dda56775e60e7150a98c7eb5511c97ae6d0f1](https://www.virustotal.com/gui/file/5ccc8e4f8eaefe8ab7cfa8ffd25dda56775e60e7150a98c7eb5511c97ae6d0f1)
12. [c499bf9a0a383381de6d79f8983077f9883f201e4359d6618e3f6aa92fe4e8a4](https://www.virustotal.com/gui/file/c499bf9a0a383381de6d79f8983077f9883f201e4359d6618e3f6aa92fe4e8a4)
13. [7b693ae3d27d0c41eeec119fd028617a233985c2fb3493d5ca6682de72fdde9c](https://www.virustotal.com/gui/file/7b693ae3d27d0c41eeec119fd028617a233985c2fb3493d5ca6682de72fdde9c)
14. [99bdf61a3898f42ae6f6c1eebed8df0c865cac1b4cdec3fb1894350acf241553](https://www.virustotal.com/gui/file/99bdf61a3898f42ae6f6c1eebed8df0c865cac1b4cdec3fb1894350acf241553)
15. [13e905b623ce95c53cea7d67285c0b39a4422b98c7024513afe8793fff87b642](https://www.virustotal.com/gui/file/13e905b623ce95c53cea7d67285c0b39a4422b98c7024513afe8793fff87b642)
16. [ca76fbd5e12841642042c4d7d13e06ea60c6427fc8f8239337ae4d926e701a9e](https://www.virustotal.com/gui/file/ca76fbd5e12841642042c4d7d13e06ea60c6427fc8f8239337ae4d926e701a9e)
17. [c3a8019cb758cecd38b9686371655cf8b1d40acd41a701beb056b1c57282b112](https://www.virustotal.com/gui/file/c3a8019cb758cecd38b9686371655cf8b1d40acd41a701beb056b1c57282b112)
18. [486d059408d0ecc759705e4148de63a45a76e56d8bc9994984441d0ed9b6e8e6](https://www.virustotal.com/gui/file/486d059408d0ecc759705e4148de63a45a76e56d8bc9994984441d0ed9b6e8e6)
19. [4d4bcfaaaf28600c7a543580f2651e1e55530c76bca545e51404f91a4872a35d](https://www.virustotal.com/gui/file/4d4bcfaaaf28600c7a543580f2651e1e55530c76bca545e51404f91a4872a35d)
20. [d3ad0bbba8a055772fc8ab4e2693c8fba8adca01024e775dd79375a7b04e7c02](https://www.virustotal.com/gui/file/d3ad0bbba8a055772fc8ab4e2693c8fba8adca01024e775dd79375a7b04e7c02)

### Evaluated Web Infrastructure URLs
All evaluated associated URLs maintain clean detection scores (0 malicious detections across security engines):
* [http://www.metanoia.ac.uk/](https://www.virustotal.com/gui/url/ec074c9c2f4ecd6b092f6947ff8a88c966f80ab64c755b7414073cdc7c411700) *(0/92 malicious)*
* [http://metanoia.ac.uk/](https://www.virustotal.com/gui/url/a3d64757652bdfdb9da668b6890931956b7912b7af81a9269616143c4dc7bc68) *(0/92 malicious)*
* [http://events.metanoia.ac.uk/](https://www.virustotal.com/gui/url/cec069221319606fe592cec18d254696a485c9991db1583663f139225e76f9e8) *(0/91 malicious)*
* [http://moodle.metanoia.ac.uk/](https://www.virustotal.com/gui/url/759c0893318babb164dff836c5a6caf5a0151dae6baeff9b9cea85353e00cc9b) *(0/95 malicious)*
* [https://www.metanoia.ac.uk/](https://www.virustotal.com/gui/url/4390f197e7cefef419a00fdeb244336ef699ebbcd9fa83deb88bf362bef10676) *(0/95 malicious)*
* [https://metanoia.ac.uk/](https://www.virustotal.com/gui/url/a749481621bf4166c0eb146342f0b908a90d8363999ba41e7776b6f377156f1c) *(0/92 malicious)*
* [https://mirep.metanoia.ac.uk/](https://www.virustotal.com/gui/url/8c83d4dfb4b30bfc124f4ba0a457599dc040593ea9994d8c4f6f3a652061e1d1) *(0/96 malicious)*
* [https://metanoia.ac.uk/researchacademy22/](https://www.virustotal.com/gui/url/0a34879187091246eb9a7ef059224770a95eb7f30462cf8af055fd00b486f82b) *(0/90 malicious)*
* [http://mailto:duncan.steed@metanoia.ac.uk/](https://www.virustotal.com/gui/url/0332a4ab47a39ec5413be208b5582422db0f7825062e794f4340c869d069db85) *(0/89 malicious)*

**Analyst Conclusion:** The target environment demonstrates a benign posture. Security controls should remain focused on routine external perimeter hygiene, preventing administrative endpoint exposure, and proactively tracking domain typosquatting.

---

## Target (DOMAIN): [metanoia.ac.uk](https://www.virustotal.com/gui/domain/metanoia.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [524d5cf7fa50a631662b48420b937edccfd7b4d3094f2c8dde01c1307c664840](https://www.virustotal.com/gui/file/524d5cf7fa50a631662b48420b937edccfd7b4d3094f2c8dde01c1307c664840) (Type: FILE)
  - [efcabea647da5ded2dd201373889890aea1060ff2656fbbe90a8045c89e98aea](https://www.virustotal.com/gui/file/efcabea647da5ded2dd201373889890aea1060ff2656fbbe90a8045c89e98aea) (Type: FILE)
  - [42b802e3bf0faf4eceaf26a20e2da1a0be5f237ecd63119dfde451d9fd1dec08](https://www.virustotal.com/gui/file/42b802e3bf0faf4eceaf26a20e2da1a0be5f237ecd63119dfde451d9fd1dec08) (Type: FILE)
  - [1be8761d7979be2bec1a7e1b2af3027eae6e16fc80654732a792db7efeb1eb7b](https://www.virustotal.com/gui/file/1be8761d7979be2bec1a7e1b2af3027eae6e16fc80654732a792db7efeb1eb7b) (Type: FILE)
  - [08be2d0c9b9500117307b2862537adcd716024870ba7121218294f3aab3cf407](https://www.virustotal.com/gui/file/08be2d0c9b9500117307b2862537adcd716024870ba7121218294f3aab3cf407) (Type: FILE)
  - [2711f388163ef2477064a744d5f224f9e97bbec91061e4587d8e4ef160110b4a](https://www.virustotal.com/gui/file/2711f388163ef2477064a744d5f224f9e97bbec91061e4587d8e4ef160110b4a) (Type: FILE)
  - [9c72fa65e561060e4f53ff669c41ea4d1773f29ce3c64af2dccd23ae2a6c0f12](https://www.virustotal.com/gui/file/9c72fa65e561060e4f53ff669c41ea4d1773f29ce3c64af2dccd23ae2a6c0f12) (Type: FILE)
  - [79746e5a64434ef976b04cb49e0f7fd3fb6f454c1d0faf6bc33484eb138fc69f](https://www.virustotal.com/gui/file/79746e5a64434ef976b04cb49e0f7fd3fb6f454c1d0faf6bc33484eb138fc69f) (Type: FILE)
  - [27ded5dfaf8af974a59f706573228dfe4d3564c82bdcda02dde515102fd00617](https://www.virustotal.com/gui/file/27ded5dfaf8af974a59f706573228dfe4d3564c82bdcda02dde515102fd00617) (Type: FILE)
  - [5fc180aa9b59d9fb63c132c1c175e8a8837c75d31ede7b82740691ef258e3e74](https://www.virustotal.com/gui/file/5fc180aa9b59d9fb63c132c1c175e8a8837c75d31ede7b82740691ef258e3e74) (Type: FILE)
  - [5ccc8e4f8eaefe8ab7cfa8ffd25dda56775e60e7150a98c7eb5511c97ae6d0f1](https://www.virustotal.com/gui/file/5ccc8e4f8eaefe8ab7cfa8ffd25dda56775e60e7150a98c7eb5511c97ae6d0f1) (Type: FILE)
  - [c499bf9a0a383381de6d79f8983077f9883f201e4359d6618e3f6aa92fe4e8a4](https://www.virustotal.com/gui/file/c499bf9a0a383381de6d79f8983077f9883f201e4359d6618e3f6aa92fe4e8a4) (Type: FILE)
  - [7b693ae3d27d0c41eeec119fd028617a233985c2fb3493d5ca6682de72fdde9c](https://www.virustotal.com/gui/file/7b693ae3d27d0c41eeec119fd028617a233985c2fb3493d5ca6682de72fdde9c) (Type: FILE)
  - [99bdf61a3898f42ae6f6c1eebed8df0c865cac1b4cdec3fb1894350acf241553](https://www.virustotal.com/gui/file/99bdf61a3898f42ae6f6c1eebed8df0c865cac1b4cdec3fb1894350acf241553) (Type: FILE)
  - [13e905b623ce95c53cea7d67285c0b39a4422b98c7024513afe8793fff87b642](https://www.virustotal.com/gui/file/13e905b623ce95c53cea7d67285c0b39a4422b98c7024513afe8793fff87b642) (Type: FILE)
  - [ca76fbd5e12841642042c4d7d13e06ea60c6427fc8f8239337ae4d926e701a9e](https://www.virustotal.com/gui/file/ca76fbd5e12841642042c4d7d13e06ea60c6427fc8f8239337ae4d926e701a9e) (Type: FILE)
  - [c3a8019cb758cecd38b9686371655cf8b1d40acd41a701beb056b1c57282b112](https://www.virustotal.com/gui/file/c3a8019cb758cecd38b9686371655cf8b1d40acd41a701beb056b1c57282b112) (Type: FILE)
  - [486d059408d0ecc759705e4148de63a45a76e56d8bc9994984441d0ed9b6e8e6](https://www.virustotal.com/gui/file/486d059408d0ecc759705e4148de63a45a76e56d8bc9994984441d0ed9b6e8e6) (Type: FILE)
  - [4d4bcfaaaf28600c7a543580f2651e1e55530c76bca545e51404f91a4872a35d](https://www.virustotal.com/gui/file/4d4bcfaaaf28600c7a543580f2651e1e55530c76bca545e51404f91a4872a35d) (Type: FILE)
  - [d3ad0bbba8a055772fc8ab4e2693c8fba8adca01024e775dd79375a7b04e7c02](https://www.virustotal.com/gui/file/d3ad0bbba8a055772fc8ab4e2693c8fba8adca01024e775dd79375a7b04e7c02) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.metanoia.ac.uk/](https://www.virustotal.com/gui/url/ec074c9c2f4ecd6b092f6947ff8a88c966f80ab64c755b7414073cdc7c411700) *(Verdict: 0/92 malicious)*
  - [http://metanoia.ac.uk/](https://www.virustotal.com/gui/url/a3d64757652bdfdb9da668b6890931956b7912b7af81a9269616143c4dc7bc68) *(Verdict: 0/92 malicious)*
  - [http://events.metanoia.ac.uk/](https://www.virustotal.com/gui/url/cec069221319606fe592cec18d254696a485c9991db1583663f139225e76f9e8) *(Verdict: 0/91 malicious)*
  - [http://moodle.metanoia.ac.uk/](https://www.virustotal.com/gui/url/759c0893318babb164dff836c5a6caf5a0151dae6baeff9b9cea85353e00cc9b) *(Verdict: 0/95 malicious)*
  - [https://www.metanoia.ac.uk/](https://www.virustotal.com/gui/url/4390f197e7cefef419a00fdeb244336ef699ebbcd9fa83deb88bf362bef10676) *(Verdict: 0/95 malicious)*
  - [https://metanoia.ac.uk/](https://www.virustotal.com/gui/url/a749481621bf4166c0eb146342f0b908a90d8363999ba41e7776b6f377156f1c) *(Verdict: 0/92 malicious)*
  - [https://mirep.metanoia.ac.uk/](https://www.virustotal.com/gui/url/8c83d4dfb4b30bfc124f4ba0a457599dc040593ea9994d8c4f6f3a652061e1d1) *(Verdict: 0/96 malicious)*
  - [https://metanoia.ac.uk/researchacademy22/](https://www.virustotal.com/gui/url/0a34879187091246eb9a7ef059224770a95eb7f30462cf8af055fd00b486f82b) *(Verdict: 0/90 malicious)*
  - [http://mailto:duncan.steed@metanoia.ac.uk/](https://www.virustotal.com/gui/url/0332a4ab47a39ec5413be208b5582422db0f7825062e794f4340c869d069db85) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [52.30.211.253](https://www.virustotal.com/gui/ip-address/52.30.211.253) *(Date: 2019-12-09)*
  - [93.191.26.19](https://www.virustotal.com/gui/ip-address/93.191.26.19) *(Date: 2016-09-23)*
  - [213.146.154.34](https://www.virustotal.com/gui/ip-address/213.146.154.34) *(Date: 2015-06-30)*
- **Subdomains**:
  - [staging.metanoia.ac.uk](https://www.virustotal.com/gui/domain/staging.metanoia.ac.uk)
  - [enterpriseenrollment.metanoia.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.metanoia.ac.uk)
  - [events.metanoia.ac.uk](https://www.virustotal.com/gui/domain/events.metanoia.ac.uk)
  - [metanoia.ac.uk](https://www.virustotal.com/gui/domain/metanoia.ac.uk)
  - [lyncdiscover.metanoia.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.metanoia.ac.uk)
  - [mail.metanoia.ac.uk](https://www.virustotal.com/gui/domain/mail.metanoia.ac.uk)
  - [webmail.metanoia.ac.uk](https://www.virustotal.com/gui/domain/webmail.metanoia.ac.uk)
  - [mirep.metanoia.ac.uk](https://www.virustotal.com/gui/domain/mirep.metanoia.ac.uk)
  - [ftp.metanoia.ac.uk](https://www.virustotal.com/gui/domain/ftp.metanoia.ac.uk)
  - [payments.metanoia.ac.uk](https://www.virustotal.com/gui/domain/payments.metanoia.ac.uk)
  - [moodle.metanoia.ac.uk](https://www.virustotal.com/gui/domain/moodle.metanoia.ac.uk)
  - [remote.metanoia.ac.uk](https://www.virustotal.com/gui/domain/remote.metanoia.ac.uk)
  - [site.metanoia.ac.uk](https://www.virustotal.com/gui/domain/site.metanoia.ac.uk)
  - [www.metanoia.ac.uk](https://www.virustotal.com/gui/domain/www.metanoia.ac.uk)
---