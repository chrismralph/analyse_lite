# GTI Analysis Report
Generated on: 2026-07-31 12:55:15


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Generated:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Target Entities:** [bisa.ac.uk](https://www.virustotal.com/gui/domain/bisa.ac.uk), [internationalstudies.ac.uk](https://www.virustotal.com/gui/domain/internationalstudies.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted targeting the primary domain infrastructure for the British International Studies Association, specifically [bisa.ac.uk](https://www.virustotal.com/gui/domain/bisa.ac.uk) and the secondary domain [internationalstudies.ac.uk](https://www.virustotal.com/gui/domain/internationalstudies.ac.uk). Across 91 security vendors, both domain names currently carry an overall verdict of **UNDETECTED** with a **NONE** severity level. 

Despite the clean vendor reputation, granular intelligence reveals specific hygiene and infrastructure management risks. Key observations include:
1. **Attack Surface Exposure:** Multiple non-production, development, and testing subdomains are publicly resolvable (e.g., [dev.bisa.ac.uk](https://www.virustotal.com/gui/domain/dev.bisa.ac.uk), [test.bisa.ac.uk](https://www.virustotal.com/gui/domain/test.bisa.ac.uk), [drupal.bisa.ac.uk](https://www.virustotal.com/gui/domain/drupal.bisa.ac.uk), and [mailcatcher.bisa.ac.uk](https://www.virustotal.com/gui/domain/mailcatcher.bisa.ac.uk)).
2. **Insecure Transmission Protocols:** Active unencrypted HTTP endpoints exist, including sensitive portals such as [http://bisa.ac.uk/user/login](https://www.virustotal.com/gui/url/3901bcf0a40364d3df82e2b8948dd98992d789bf2e3a0fa5862590f1c99026fc).
3. **Favicon Infrastructure Correlation:** Three distinct correlated file artifacts ([fdfacf3a35e589544fcecfa910f852e7fc0c13fc8a8c33a067e822866fa40c76](https://www.virustotal.com/gui/file/fdfacf3a35e589544fcecfa910f852e7fc0c13fc8a8c33a067e822866fa40c76), [90118af37b497dda2a695759ec6164ed13491c04683c559e4edde14cfd2dc061](https://www.virustotal.com/gui/file/90118af37b497dda2a695759ec6164ed13491c04683c559e4edde14cfd2dc061), and [8e2dc081ab46ff341b0bd04fdd344e57245278e321fb7129fb6092f011572085](https://www.virustotal.com/gui/file/8e2dc081ab46ff341b0bd04fdd344e57245278e321fb7129fb6092f011572085)) share exact favicon icon hashes with [bisa.ac.uk](https://www.virustotal.com/gui/domain/bisa.ac.uk), presenting potential spoofing or brand-impersonation indicators.

---

## II. Threat Actors and Campaigns

Currently, no specific Advanced Persistent Threat (APT) groups, active adversary organizations, or named malware campaigns are directly tied to [bisa.ac.uk](https://www.virustotal.com/gui/domain/bisa.ac.uk) or [internationalstudies.ac.uk](https://www.virustotal.com/gui/domain/internationalstudies.ac.uk) in security telemetry.

However, threat actors routinely monitor educational and research association infrastructure for exposed CMS instances (e.g., Drupal) and staging setups to establish operational relay nodes or launch credential harvesting campaigns. The presence of exact favicon hashes linked to standalone files ([fdfacf3a35e589544fcecfa910f852e7fc0c13fc8a8c33a067e822866fa40c76](https://www.virustotal.com/gui/file/fdfacf3a35e589544fcecfa910f852e7fc0c13fc8a8c33a067e822866fa40c76), [90118af37b497dda2a695759ec6164ed13491c04683c559e4edde14cfd2dc061](https://www.virustotal.com/gui/file/90118af37b497dda2a695759ec6164ed13491c04683c559e4edde14cfd2dc061), and [8e2dc081ab46ff341b0bd04fdd344e57245278e321fb7129fb6092f011572085](https://www.virustotal.com/gui/file/8e2dc081ab46ff341b0bd04fdd344e57245278e321fb7129fb6092f011572085)) suggests potential asset reuse in external environments or site cloning activities typical of phishing prep work.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Decommission/Restrict Development Assets:** Immediately review public accessibility for non-production subdomains like [dev.bisa.ac.uk](https://www.virustotal.com/gui/domain/dev.bisa.ac.uk), [test.bisa.ac.uk](https://www.virustotal.com/gui/domain/test.bisa.ac.uk), [stage.bisa.ac.uk](https://www.virustotal.com/gui/domain/stage.bisa.ac.uk), and [mailcatcher.bisa.ac.uk](https://www.virustotal.com/gui/domain/mailcatcher.bisa.ac.uk). Apply IP whitelisting or place them behind internal VPN authentication.
2. **Enforce HTTPS Redirects:** Enforce strict HSTS policies to redirect all unencrypted HTTP authentication attempts, such as [http://bisa.ac.uk/user/login](https://www.virustotal.com/gui/url/3901bcf0a40364d3df82e2b8948dd98992d789bf2e3a0fa5862590f1c99026fc), directly to TLS/SSL endpoints.
3. **Monitor Favicon Hash Re-use:** Implement threat hunting queries looking for external domains serving the visual assets identified in the correlated lookalike file hashes.

### YARA Rule Syntax
The following YARA rule is drafted to hunt for and flag files sharing identical signature attributes or hashes correlated with the target domain's favicon assets:

```yara
rule ThreatIntel_Favicon_Correlated_Assets {
    meta:
        description = "Detects files correlated with target domain favicon assets and potential site clones"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $hash1 = "fdfacf3a35e589544fcecfa910f852e7fc0c13fc8a8c33a067e822866fa40c76" ascii wide
        $hash2 = "90118af37b497dda2a695759ec6164ed13491c04683c559e4edde14cfd2dc061" ascii wide
        $hash3 = "8e2dc081ab46ff341b0bd04fdd344e57245278e321fb7129fb6092f011572085" ascii wide
    condition:
        any of them
}
```

### Network Blocklist Candidates
*Note: The following legacy historical IP resolutions and unencrypted endpoints should be monitored for anomalous traffic or restricted in network defense boundary rules.*

* **Legacy/Historical Resolution IPs:**
  * [185.199.222.71](https://www.virustotal.com/gui/ip-address/185.199.222.71)
  * [46.43.2.27](https://www.virustotal.com/gui/ip-address/46.43.2.27)
  * [46.43.14.120](https://www.virustotal.com/gui/ip-address/46.43.14.120)
  * [162.13.143.192](https://www.virustotal.com/gui/ip-address/162.13.143.192)
  * [79.125.5.91](https://www.virustotal.com/gui/ip-address/79.125.5.91)
* **High-Risk Unencrypted Endpoints (Require Mandatory TLS Enforcement):**
  * [http://bisa.ac.uk/user/login](https://www.virustotal.com/gui/url/3901bcf0a40364d3df82e2b8948dd98992d789bf2e3a0fa5862590f1c99026fc)
  * [http://www.bisa.ac.uk/](https://www.virustotal.com/gui/url/3383b8b0674a2b1e15f164257d8b11222a23af86cbb7828043e062eda13a3953)
  * [http://bisa.ac.uk/](https://www.virustotal.com/gui/url/884e01b2584cde5c2af006e1207b729c40482b85b505d28ecfef024de6cbd095)
  * [http://conference.bisa.ac.uk/](https://www.virustotal.com/gui/url/75a704d0fe9eeeec4fa0a9af7336691685d9e2df397c450b35b9124be6e5e2ab)
  * [http://virtualconference.bisa.ac.uk/](https://www.virustotal.com/gui/url/ee11fca0c0dff8aca0c180bfb8f85e8337c790876ef06d3aedbc570467ad58e6)

---

## IV. Key Threats Identified

Although no active malware binaries were detected in direct connection with the domain infrastructure, several threat vectors and file artifacts require ongoing security monitoring:

### Moderate Risk: Favicon-Correlated Lookalike Artifacts
Three files match the specific Favicon hash belonging to [bisa.ac.uk](https://www.virustotal.com/gui/domain/bisa.ac.uk):
* [fdfacf3a35e589544fcecfa910f852e7fc0c13fc8a8c33a067e822866fa40c76](https://www.virustotal.com/gui/file/fdfacf3a35e589544fcecfa910f852e7fc0c13fc8a8c33a067e822866fa40c76)
* [90118af37b497dda2a695759ec6164ed13491c04683c559e4edde14cfd2dc061](https://www.virustotal.com/gui/file/90118af37b497dda2a695759ec6164ed13491c04683c559e4edde14cfd2dc061)
* [8e2dc081ab46ff341b0bd04fdd344e57245278e321fb7129fb6092f011572085](https://www.virustotal.com/gui/file/8e2dc081ab46ff341b0bd04fdd344e57245278e321fb7129fb6092f011572085)

*Threat Analysis:* While favicons are public web resources, identical hash correlations can occur when external phishing engines, credential harvesting kits, or unauthorized mirrored instances rip web content directly from target web applications. These hashes should be cross-checked against threat intelligence repositories for emerging brand-impersonation sites.

### Low/Hygiene Risk: Cleartext Authentication & Verbose Subdomains
* **Credential Exposure Vector:** The endpoint [http://bisa.ac.uk/user/login](https://www.virustotal.com/gui/url/3901bcf0a40364d3df82e2b8948dd98992d789bf2e3a0fa5862590f1c99026fc) allows connection via HTTP. Transmitting authentication material over cleartext leaves users vulnerable to Adversary-in-the-Middle (AiTM) sniffing or injection attacks on untrusted networks.
* **Sensitive Staging Infrastructure:** The exposure of subdomains like [drupal.bisa.ac.uk](https://www.virustotal.com/gui/domain/drupal.bisa.ac.uk) (revealing underlying CMS technology) and [mailcatcher.bisa.ac.uk](https://www.virustotal.com/gui/domain/mailcatcher.bisa.ac.uk) (potentially exposing email testing interfaces) provides threat actors with valuable discovery details for targeted exploitation.

---

## V. Undetected/Benign Observations

Analysis of the broad dataset confirms that the core web infrastructure maintains a clean reputation across public vendor platforms:

### Primary Domains & Clean Status
* **[bisa.ac.uk](https://www.virustotal.com/gui/domain/bisa.ac.uk):** Scanned across 91 security engines with 0 flags (**UNDETECTED**).
* **[internationalstudies.ac.uk](https://www.virustotal.com/gui/domain/internationalstudies.ac.uk):** Scanned across 91 security engines with 0 flags (**UNDETECTED**).

### Legitimate Functional Subdomains
The following discovered subdomains represent legitimate institutional operations, conference portals, and underlying backend services:
* **Academic/Conference Services:** [conference.bisa.ac.uk](https://www.virustotal.com/gui/domain/conference.bisa.ac.uk), [virtualconference.bisa.ac.uk](https://www.virustotal.com/gui/domain/virtualconference.bisa.ac.uk), [indico1.bisa.ac.uk](https://www.virustotal.com/gui/domain/indico1.bisa.ac.uk), [indico2.bisa.ac.uk](https://www.virustotal.com/gui/domain/indico2.bisa.ac.uk).
* **User & Operational Services:** [mybisa.bisa.ac.uk](https://www.virustotal.com/gui/domain/mybisa.bisa.ac.uk), [assets.bisa.ac.uk](https://www.virustotal.com/gui/domain/assets.bisa.ac.uk), [archive.bisa.ac.uk](https://www.virustotal.com/gui/domain/archive.bisa.ac.uk), [web1.bisa.ac.uk](https://www.virustotal.com/gui/domain/web1.bisa.ac.uk), [production.bisa.ac.uk](https://www.virustotal.com/gui/domain/production.bisa.ac.uk), [ftp.bisa.ac.uk](https://www.virustotal.com/gui/domain/ftp.bisa.ac.uk).

### Encrypted Active URLs
Verified HTTPS endpoints exhibit clean vendor detection (0 malicious flags):
* [https://www.bisa.ac.uk/](https://www.virustotal.com/gui/url/a24e2cd18dd7c51c9ac08c58d6eda98874b6f3546e895520bced68b198159eb6) (0/92)
* [https://conference.bisa.ac.uk/](https://www.virustotal.com/gui/url/d77785c60abc47c0bc1abcfef44a090de999f7a42bfd17f215c02f49f92a4373) (0/93)
* [https://bisa.ac.uk/](https://www.virustotal.com/gui/url/11414caf3ee4b8820ee09e2bb64f7a7eba74cc429799acd3182f7029b22df932) (0/93)

**Summary Conclusion:** While the organization maintains a clean threat posture without active malware infections, hardening the external attack surface by restricting development subdomains and enforcing end-to-end TLS encryption remains recommended to prevent potential exploitation.

---

## Target (DOMAIN): [bisa.ac.uk](https://www.virustotal.com/gui/domain/bisa.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [fdfacf3a35e589544fcecfa910f852e7fc0c13fc8a8c33a067e822866fa40c76](https://www.virustotal.com/gui/file/fdfacf3a35e589544fcecfa910f852e7fc0c13fc8a8c33a067e822866fa40c76) (Type: FILE)
  - [90118af37b497dda2a695759ec6164ed13491c04683c559e4edde14cfd2dc061](https://www.virustotal.com/gui/file/90118af37b497dda2a695759ec6164ed13491c04683c559e4edde14cfd2dc061) (Type: FILE)
  - [8e2dc081ab46ff341b0bd04fdd344e57245278e321fb7129fb6092f011572085](https://www.virustotal.com/gui/file/8e2dc081ab46ff341b0bd04fdd344e57245278e321fb7129fb6092f011572085) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.bisa.ac.uk/](https://www.virustotal.com/gui/url/a24e2cd18dd7c51c9ac08c58d6eda98874b6f3546e895520bced68b198159eb6) *(Verdict: 0/92 malicious)*
  - [https://conference.bisa.ac.uk/](https://www.virustotal.com/gui/url/d77785c60abc47c0bc1abcfef44a090de999f7a42bfd17f215c02f49f92a4373) *(Verdict: 0/93 malicious)*
  - [https://bisa.ac.uk/](https://www.virustotal.com/gui/url/11414caf3ee4b8820ee09e2bb64f7a7eba74cc429799acd3182f7029b22df932) *(Verdict: 0/93 malicious)*
  - [http://www.bisa.ac.uk/](https://www.virustotal.com/gui/url/3383b8b0674a2b1e15f164257d8b11222a23af86cbb7828043e062eda13a3953) *(Verdict: 0/95 malicious)*
  - [http://bisa.ac.uk/user/login](https://www.virustotal.com/gui/url/3901bcf0a40364d3df82e2b8948dd98992d789bf2e3a0fa5862590f1c99026fc) *(Verdict: 0/94 malicious)*
  - [http://bisa.ac.uk/](https://www.virustotal.com/gui/url/884e01b2584cde5c2af006e1207b729c40482b85b505d28ecfef024de6cbd095) *(Verdict: 0/93 malicious)*
  - [http://conference.bisa.ac.uk/](https://www.virustotal.com/gui/url/75a704d0fe9eeeec4fa0a9af7336691685d9e2df397c450b35b9124be6e5e2ab) *(Verdict: 0/98 malicious)*
  - [http://virtualconference.bisa.ac.uk/](https://www.virustotal.com/gui/url/ee11fca0c0dff8aca0c180bfb8f85e8337c790876ef06d3aedbc570467ad58e6) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [185.199.222.71](https://www.virustotal.com/gui/ip-address/185.199.222.71) *(Date: 2023-06-15)*
  - [46.43.2.27](https://www.virustotal.com/gui/ip-address/46.43.2.27) *(Date: 2020-02-12)*
  - [46.43.14.120](https://www.virustotal.com/gui/ip-address/46.43.14.120) *(Date: 2019-07-28)*
  - [162.13.143.192](https://www.virustotal.com/gui/ip-address/162.13.143.192) *(Date: 2017-09-27)*
  - [79.125.5.91](https://www.virustotal.com/gui/ip-address/79.125.5.91) *(Date: 2014-07-27)*
- **Subdomains**:
  - [mailcatcher.bisa.ac.uk](https://www.virustotal.com/gui/domain/mailcatcher.bisa.ac.uk)
  - [dev.bisa.ac.uk](https://www.virustotal.com/gui/domain/dev.bisa.ac.uk)
  - [indico2.bisa.ac.uk](https://www.virustotal.com/gui/domain/indico2.bisa.ac.uk)
  - [virtualconference.bisa.ac.uk](https://www.virustotal.com/gui/domain/virtualconference.bisa.ac.uk)
  - [indico1.bisa.ac.uk](https://www.virustotal.com/gui/domain/indico1.bisa.ac.uk)
  - [web1.bisa.ac.uk](https://www.virustotal.com/gui/domain/web1.bisa.ac.uk)
  - [test.bisa.ac.uk](https://www.virustotal.com/gui/domain/test.bisa.ac.uk)
  - [ftp.bisa.ac.uk](https://www.virustotal.com/gui/domain/ftp.bisa.ac.uk)
  - [production.bisa.ac.uk](https://www.virustotal.com/gui/domain/production.bisa.ac.uk)
  - [stage.bisa.ac.uk](https://www.virustotal.com/gui/domain/stage.bisa.ac.uk)
  - [drupal.bisa.ac.uk](https://www.virustotal.com/gui/domain/drupal.bisa.ac.uk)
  - [assets.bisa.ac.uk](https://www.virustotal.com/gui/domain/assets.bisa.ac.uk)
  - [mybisa.bisa.ac.uk](https://www.virustotal.com/gui/domain/mybisa.bisa.ac.uk)
  - [archive.bisa.ac.uk](https://www.virustotal.com/gui/domain/archive.bisa.ac.uk)
  - [conference.bisa.ac.uk](https://www.virustotal.com/gui/domain/conference.bisa.ac.uk)
---
## Target (DOMAIN): [internationalstudies.ac.uk](https://www.virustotal.com/gui/domain/internationalstudies.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---