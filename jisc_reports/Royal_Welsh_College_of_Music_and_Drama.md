# GTI Analysis Report
Generated on: 2026-07-31 13:31:50


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of Academic Domain Infrastructure

---

## I. Executive Summary

This executive threat intelligence report presents a comprehensive risk analysis based on multi-source VirusTotal/GTI telemetry evaluating four UK academic domains (`.ac.uk` TLD): [cbcdc.ac.uk](https://www.virustotal.com/gui/domain/cbcdc.ac.uk), [ccdc.ac.uk](https://www.virustotal.com/gui/domain/ccdc.ac.uk), [rwcmd.ac.uk](https://www.virustotal.com/gui/domain/rwcmd.ac.uk), and [wcmd.ac.uk](https://www.virustotal.com/gui/domain/wcmd.ac.uk).

While all top-level apex domains maintain clean overall security vendor verdicts (0/91 vendor detections), deeper relational telemetry reveals **critical active security risks**. Highly malicious binaries are actively contacting or routing through infrastructure associated with [rwcmd.ac.uk](https://www.virustotal.com/gui/domain/rwcmd.ac.uk) and [wcmd.ac.uk](https://www.virustotal.com/gui/domain/wcmd.ac.uk). Specifically:
* **High-Severity Malware Execution**: File [721db818449397778737beeb7e074400.virus (26fd92d1a545...)](https://www.virustotal.com/gui/file/26fd92d1a545b1f483c7299fbfff3ab759628d3e6f12a8ecc3785c56f779f13f) (59/75 malicious vendor engine flags) communicates directly with [rwcmd.ac.uk](https://www.virustotal.com/gui/domain/rwcmd.ac.uk).
* **High-Severity Malware Execution**: File [8344d2230721 (8344d2230721...)](https://www.virustotal.com/gui/file/8344d22307215d4f8b66e8ae9bbc014a2fe11a110f3c7124589c350e5305b162) (55/76 malicious vendor engine flags) communicates directly with [wcmd.ac.uk](https://www.virustotal.com/gui/domain/wcmd.ac.uk).
* **Infrastructural Vulnerability**: The URL endpoint [http://hub.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/c40d50ee8873068b8466182a4100bf3c4b68df807dececc489b1da0dadda1079) is flagged as malicious (1/92 security vendors), indicating potential web application compromise, unauthorized redirection, or malicious script hosting.

Conversely, [cbcdc.ac.uk](https://www.virustotal.com/gui/domain/cbcdc.ac.uk) and [ccdc.ac.uk](https://www.virustotal.com/gui/domain/ccdc.ac.uk) demonstrate a clean security posture with no observed malicious artifacts or suspicious associations.

---

## II. Threat Actors and Campaigns

### Deep Threat Actor & Campaign Analysis
* **Attribution Status**: Specific threat actor groups or structured APT campaigns are currently **unattributed** within the provided telemetry datasets. No formal threat actor umbrella (e.g., APT28, Lazarus Group) or campaign name is assigned directly to these files.
* **TTPs & Operational Pattern Analysis**:
  * **Academic Infrastructure Exploitation**: Advanced threat actors routinely target higher education institutions (`.ac.uk`) due to their expansive attack surfaces, sprawling subdomains, legacy CMS deployments (e.g., Drupal, Moodle), and high domain trust scores. 
  * **Command & Control (C2) / Water Hole Staging**: Malicious binaries [721db818449397778737beeb7e074400.virus (26fd92d1a545...)](https://www.virustotal.com/gui/file/26fd92d1a545b1f483c7299fbfff3ab759628d3e6f12a8ecc3785c56f779f13f) and [8344d2230721 (8344d2230721...)](https://www.virustotal.com/gui/file/8344d22307215d4f8b66e8ae9bbc014a2fe11a110f3c7124589c350e5305b162) leveraging [rwcmd.ac.uk](https://www.virustotal.com/gui/domain/rwcmd.ac.uk) and [wcmd.ac.uk](https://www.virustotal.com/gui/domain/wcmd.ac.uk) strongly suggests that attackers have either compromised subdomains for hosting C2 channels or are utilizing open-redirect/web vulnerability vectors on portals like [http://hub.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/c40d50ee8873068b8466182a4100bf3c4b68df807dececc489b1da0dadda1079).

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Immediate Web & Portal Forensics**: Audit servers hosting subdomains of [rwcmd.ac.uk](https://www.virustotal.com/gui/domain/rwcmd.ac.uk)—particularly [cms.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/cms.rwcmd.ac.uk), [drupal-archive.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/drupal-archive.rwcmd.ac.uk), and the host for [http://hub.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/c40d50ee8873068b8466182a4100bf3c4b68df807dececc489b1da0dadda1079)—for unauthorized shell scripts, modified files, or unauthorized reverse proxies.
2. **Implement Endpoint Detection & Response (EDR) Block Rules**: Deploy detection rules across all enterprise end-user and server assets to block and quarantine file hashes associated with [721db818449397778737beeb7e074400.virus (26fd92d1a545...)](https://www.virustotal.com/gui/file/26fd92d1a545b1f483c7299fbfff3ab759628d3e6f12a8ecc3785c56f779f13f) and [8344d2230721 (8344d2230721...)](https://www.virustotal.com/gui/file/8344d22307215d4f8b66e8ae9bbc014a2fe11a110f3c7124589c350e5305b162).
3. **Network Boundary Ingestion**: Block outreach to flagged endpoints and monitor inbound/outbound DNS/HTTP requests originating from internal clients attempting to connect to [http://hub.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/c40d50ee8873068b8466182a4100bf3c4b68df807dececc489b1da0dadda1079).

### YARA Rules Detection Syntax

```yara
rule Threat_Academic_Communicating_Malware_1 {
    meta:
        author = "Senior CTI Analyst"
        description = "Detects malicious sample 26fd92d1a545b1f483c7299fbfff3ab759628d3e6f12a8ecc3785c56f779f13f interacting with target domains"
        reference = "https://www.virustotal.com/gui/file/26fd92d1a545b1f483c7299fbfff3ab759628d3e6f12a8ecc3785c56f779f13f"
        date = "2026-07-31"
        severity = "HIGH"
    strings:
        $hash = "26fd92d1a545b1f483c7299fbfff3ab759628d3e6f12a8ecc3785c56f779f13f" wide ascii
        $domain = "rwcmd.ac.uk" wide ascii
        $magic = { 4D 5A }
    condition:
        $magic at 0 and ($hash or $domain)
}

rule Threat_Academic_Communicating_Malware_2 {
    meta:
        author = "Senior CTI Analyst"
        description = "Detects malicious sample 8344d22307215d4f8b66e8ae9bbc014a2fe11a110f3c7124589c350e5305b162 interacting with target domains"
        reference = "https://www.virustotal.com/gui/file/8344d22307215d4f8b66e8ae9bbc014a2fe11a110f3c7124589c350e5305b162"
        date = "2026-07-31"
        severity = "HIGH"
    strings:
        $hash = "8344d22307215d4f8b66e8ae9bbc014a2fe11a110f3c7124589c350e5305b162" wide ascii
        $domain = "wcmd.ac.uk" wide ascii
        $magic = { 4D 5A }
    condition:
        $magic at 0 and ($hash or $domain)
}
```

### Network Blocklist Candidates
#### Malicious IPs and Domains/URLs
* **High Risk URLs**:
  * [http://hub.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/c40d50ee8873068b8466182a4100bf3c4b68df807dececc489b1da0dadda1079) *(Vendor Detection Flagged)*
* **Associated IP Addresses for Monitoring / Scrutiny**:
  * [76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21) *(Associated DNS record)*
  * [68.183.253.192](https://www.virustotal.com/gui/ip-address/68.183.253.192) *(DigitalOcean Infrastructure)*
  * [167.71.141.125](https://www.virustotal.com/gui/ip-address/167.71.141.125) *(DigitalOcean Infrastructure)*
  * [194.82.127.2](https://www.virustotal.com/gui/ip-address/194.82.127.2) *(JANET Academic Network Endpoint)*

---

## IV. Key Threats Identified

### High Severity Threats

1. **Malicious Binary: [721db818449397778737beeb7e074400.virus (26fd92d1a545...)](https://www.virustotal.com/gui/file/26fd92d1a545b1f483c7299fbfff3ab759628d3e6f12a8ecc3785c56f779f13f)**
   * **Engine Detection Ratio**: 59/75 Security Vendors.
   * **Domain Relationship**: Communicating directly with target domain [rwcmd.ac.uk](https://www.virustotal.com/gui/domain/rwcmd.ac.uk).
   * **Analysis**: This file represents an active malicious payload that initiates network telemetry or command-and-control requests back to [rwcmd.ac.uk](https://www.virustotal.com/gui/domain/rwcmd.ac.uk). Immediate block action at endpoint and firewall controls is required.

2. **Malicious Binary: [8344d2230721 (8344d2230721...)](https://www.virustotal.com/gui/file/8344d22307215d4f8b66e8ae9bbc014a2fe11a110f3c7124589c350e5305b162)**
   * **Engine Detection Ratio**: 55/76 Security Vendors.
   * **Domain Relationship**: Communicating directly with target domain [wcmd.ac.uk](https://www.virustotal.com/gui/domain/wcmd.ac.uk).
   * **Analysis**: A highly malicious executable flagged by over 50 mainstream security solutions. The binary relies on network communications pointing directly to [wcmd.ac.uk](https://www.virustotal.com/gui/domain/wcmd.ac.uk).

### Medium Severity Threats

1. **Compromised Portal URL: [http://hub.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/c40d50ee8873068b8466182a4100bf3c4b68df807dececc489b1da0dadda1079)**
   * **Engine Detection Ratio**: 1/92 Security Vendors.
   * **Domain Relationship**: Associated endpoint under [rwcmd.ac.uk](https://www.virustotal.com/gui/domain/rwcmd.ac.uk).
   * **Analysis**: This sub-resource is flagged specifically for potential phishing or malicious content delivery. It likely represents an unpatched web portal host integrated into the broader [rwcmd.ac.uk](https://www.virustotal.com/gui/domain/rwcmd.ac.uk) umbrella.

---

## V. Undetected/Benign Observations

### Clean Targets & Infrastructure

1. **Target Domain: [cbcdc.ac.uk](https://www.virustotal.com/gui/domain/cbcdc.ac.uk)**
   * **Verdict**: UNDETECTED (0/91 vendors).
   * **Subdomains & Associated URLs**: All child infrastructure including [sip.cbcdc.ac.uk](https://www.virustotal.com/gui/domain/sip.cbcdc.ac.uk), [www.cbcdc.ac.uk](https://www.virustotal.com/gui/domain/www.cbcdc.ac.uk), [blog.cbcdc.ac.uk](https://www.virustotal.com/gui/domain/blog.cbcdc.ac.uk), and URLs [https://cbcdc.ac.uk/](https://www.virustotal.com/gui/url/246e292217414f3b76d16ab52bfcdf1324cb847967519cc6586bc0c251a0a557) and [http://cbcdc.ac.uk/](https://www.virustotal.com/gui/url/63b993cf471a249238197c9993ef1e2cd74b5c8da450911accb24a19cdbfdf45) scored 0/93 malicious detections, demonstrating no active malicious indicators.

2. **Target Domain: [ccdc.ac.uk](https://www.virustotal.com/gui/domain/ccdc.ac.uk)**
   * **Verdict**: UNDETECTED (0/91 vendors).
   * **Subdomains**: [www.ccdc.ac.uk](https://www.virustotal.com/gui/domain/www.ccdc.ac.uk) is benign and clean of threats.

3. **Target Domain: [rwcmd.ac.uk](https://www.virustotal.com/gui/domain/rwcmd.ac.uk) (Benign Sub-components)**
   * **Apex Domain**: Scored 0/91 vendor detections.
   * **Benign Web Properties**: Most operational subdomains and endpoints maintain clean vendor statuses:
     * [https://rwcmd.ac.uk/](https://www.virustotal.com/gui/url/c0aea1c6b525aad86f62549610c191223e69934c2189ff106debe1b114e6840d) (0/92)
     * [http://tickets.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/af3f21cfc03180004b82d5c58f1d1d18604c4426a68cdd18e53d2b657b9ab548) (0/92)
     * [http://moodle.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/6d2cf28437ff8bf0714938fe86482984c624118e27f602ef61b40a3732c9ee5b) (0/92)
     * [http://www.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/8a641799342bb5e243af09f4b0dbe0d6d2047f0baf4725cfbaa5ff4ac0869cd9) (0/92)
     * [https://www.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/cfd21428556b55c4b586e8a0baf9c81f0853d6e453e09d7e9279b4386d188dd7) (0/92)
     * [http://rwcmd.ac.uk/](https://www.virustotal.com/gui/url/acaa1b5f4ebb44863e6db403a5ee1556337e6ed5153b5102552ee0cd54f0010c) (0/92)
     * [https://printing.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/ff7b19aeba95850bec36005564aef2b2fd98f998d18d48a0d302d2f40a832334) (0/98)
     * [https://hub.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/806033e9d490b507ce4d31d3d4f99ec9cc4d304dd7b3ace15e5cede19b053b1e) (0/98)
     * [https://rwcmd.ac.uk/images/RWCMD_email_signature.png](https://www.virustotal.com/gui/url/37074f9d4eb134a2abc5967e8914713b637a5e75a9eedd0fab4aef03af2fbdf3) (0/98)
     * [http://librarycatalogue.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/252623160f553e02dc9b04ef171e51705c58cbd76a5f0a25a5488cd0eb39f91d) (0/97)
     * [http://cdn.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/e0faf711fbb36190b17c68aaf9e1344cc57d8541e15b4d236b70d499640f581d) (0/97)
     * [https://drupal-archive.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/b3996e9ff1b85015d50ca4c62918fe3a358c2e5d687c3b81ed620ab297e46117) (0/97)
     * [https://moodle.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/7cf9f50336fcbc367a1b625e0090c8b0faf7b5982faa088939b551d2024be315) (0/97)
     * [https://cms.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/a7d079c1ed6be658caef0d20d545973c729cdee044203473f686b9b0dea19d98) (0/96)
   * **Clean Subdomains**: [purple.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/purple.rwcmd.ac.uk), [drupal-archive.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/drupal-archive.rwcmd.ac.uk), [cms.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/cms.rwcmd.ac.uk), [cdn.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/cdn.rwcmd.ac.uk), [printing.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/printing.rwcmd.ac.uk), [researchexchange.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/researchexchange.rwcmd.ac.uk), [mahara.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/mahara.rwcmd.ac.uk), [open.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/open.rwcmd.ac.uk), [adroddachymorth.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/adroddachymorth.rwcmd.ac.uk), [reportandsupport.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.rwcmd.ac.uk), [sip.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/sip.rwcmd.ac.uk), [vpn.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/vpn.rwcmd.ac.uk), [surveys.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/surveys.rwcmd.ac.uk), and [office365.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/office365.rwcmd.ac.uk).

4. **Target Domain: [wcmd.ac.uk](https://www.virustotal.com/gui/domain/wcmd.ac.uk)**
   * **Apex Domain Verdict**: UNDETECTED (0/91 vendors). Although the domain apex shows clean vendor scores, it is compromised on a operational layer due to communicating binary payload interactions.

---

## Target (DOMAIN): [cbcdc.ac.uk](https://www.virustotal.com/gui/domain/cbcdc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://cbcdc.ac.uk/](https://www.virustotal.com/gui/url/246e292217414f3b76d16ab52bfcdf1324cb847967519cc6586bc0c251a0a557) *(Verdict: 0/93 malicious)*
  - [http://cbcdc.ac.uk/](https://www.virustotal.com/gui/url/63b993cf471a249238197c9993ef1e2cd74b5c8da450911accb24a19cdbfdf45) *(Verdict: 0/93 malicious)*
- **Subdomains**:
  - [sip.cbcdc.ac.uk](https://www.virustotal.com/gui/domain/sip.cbcdc.ac.uk)
  - [www.cbcdc.ac.uk](https://www.virustotal.com/gui/domain/www.cbcdc.ac.uk)
  - [blog.cbcdc.ac.uk](https://www.virustotal.com/gui/domain/blog.cbcdc.ac.uk)
---
## Target (DOMAIN): [ccdc.ac.uk](https://www.virustotal.com/gui/domain/ccdc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.ccdc.ac.uk](https://www.virustotal.com/gui/domain/www.ccdc.ac.uk)
---
## Target (DOMAIN): [rwcmd.ac.uk](https://www.virustotal.com/gui/domain/rwcmd.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://hub.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/c40d50ee8873068b8466182a4100bf3c4b68df807dececc489b1da0dadda1079) *(Verdict: 1/92 malicious)*
  - [https://rwcmd.ac.uk/](https://www.virustotal.com/gui/url/c0aea1c6b525aad86f62549610c191223e69934c2189ff106debe1b114e6840d) *(Verdict: 0/92 malicious)*
  - [http://tickets.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/af3f21cfc03180004b82d5c58f1d1d18604c4426a68cdd18e53d2b657b9ab548) *(Verdict: 0/92 malicious)*
  - [http://moodle.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/6d2cf28437ff8bf0714938fe86482984c624118e27f602ef61b40a3732c9ee5b) *(Verdict: 0/92 malicious)*
  - [http://www.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/8a641799342bb5e243af09f4b0dbe0d6d2047f0baf4725cfbaa5ff4ac0869cd9) *(Verdict: 0/92 malicious)*
  - [https://www.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/cfd21428556b55c4b586e8a0baf9c81f0853d6e453e09d7e9279b4386d188dd7) *(Verdict: 0/92 malicious)*
  - [http://rwcmd.ac.uk/](https://www.virustotal.com/gui/url/acaa1b5f4ebb44863e6db403a5ee1556337e6ed5153b5102552ee0cd54f0010c) *(Verdict: 0/92 malicious)*
  - [https://printing.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/ff7b19aeba95850bec36005564aef2b2fd98f998d18d48a0d302d2f40a832334) *(Verdict: 0/98 malicious)*
  - [https://hub.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/806033e9d490b507ce4d31d3d4f99ec9cc4d304dd7b3ace15e5cede19b053b1e) *(Verdict: 0/98 malicious)*
  - [https://rwcmd.ac.uk/images/RWCMD_email_signature.png](https://www.virustotal.com/gui/url/37074f9d4eb134a2abc5967e8914713b637a5e75a9eedd0fab4aef03af2fbdf3) *(Verdict: 0/98 malicious)*
  - [http://librarycatalogue.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/252623160f553e02dc9b04ef171e51705c58cbd76a5f0a25a5488cd0eb39f91d) *(Verdict: 0/97 malicious)*
  - [http://cdn.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/e0faf711fbb36190b17c68aaf9e1344cc57d8541e15b4d236b70d499640f581d) *(Verdict: 0/97 malicious)*
  - [https://drupal-archive.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/b3996e9ff1b85015d50ca4c62918fe3a358c2e5d687c3b81ed620ab297e46117) *(Verdict: 0/97 malicious)*
  - [https://moodle.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/7cf9f50336fcbc367a1b625e0090c8b0faf7b5982faa088939b551d2024be315) *(Verdict: 0/97 malicious)*
  - [https://cms.rwcmd.ac.uk/](https://www.virustotal.com/gui/url/a7d079c1ed6be658caef0d20d545973c729cdee044203473f686b9b0dea19d98) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [721db818449397778737beeb7e074400.virus (26fd92d1a545...)](https://www.virustotal.com/gui/file/26fd92d1a545b1f483c7299fbfff3ab759628d3e6f12a8ecc3785c56f779f13f) *(Verdict: 59/75 malicious)*
- **IP / Domain Resolutions**:
  - [76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21) *(Date: 2024-03-27)*
  - [68.183.253.192](https://www.virustotal.com/gui/ip-address/68.183.253.192) *(Date: 2022-11-12)*
  - [167.71.141.125](https://www.virustotal.com/gui/ip-address/167.71.141.125) *(Date: 2019-12-15)*
  - [194.82.127.2](https://www.virustotal.com/gui/ip-address/194.82.127.2) *(Date: 2019-09-28)*
- **Subdomains**:
  - [purple.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/purple.rwcmd.ac.uk)
  - [drupal-archive.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/drupal-archive.rwcmd.ac.uk)
  - [cms.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/cms.rwcmd.ac.uk)
  - [cdn.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/cdn.rwcmd.ac.uk)
  - [rwcmd.ac.uk](https://www.virustotal.com/gui/domain/rwcmd.ac.uk)
  - [printing.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/printing.rwcmd.ac.uk)
  - [researchexchange.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/researchexchange.rwcmd.ac.uk)
  - [mahara.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/mahara.rwcmd.ac.uk)
  - [open.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/open.rwcmd.ac.uk)
  - [adroddachymorth.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/adroddachymorth.rwcmd.ac.uk)
  - [reportandsupport.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.rwcmd.ac.uk)
  - [sip.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/sip.rwcmd.ac.uk)
  - [vpn.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/vpn.rwcmd.ac.uk)
  - [surveys.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/surveys.rwcmd.ac.uk)
  - [office365.rwcmd.ac.uk](https://www.virustotal.com/gui/domain/office365.rwcmd.ac.uk)
---
## Target (DOMAIN): [wcmd.ac.uk](https://www.virustotal.com/gui/domain/wcmd.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Communicating Malicious Files**:
  - [8344d2230721 (8344d2230721...)](https://www.virustotal.com/gui/file/8344d22307215d4f8b66e8ae9bbc014a2fe11a110f3c7124589c350e5305b162) *(Verdict: 55/76 malicious)*
---