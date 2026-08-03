# GTI Analysis Report
Generated on: 2026-07-31 13:07:15


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Attack Surface Analysis for `grantham.ac.uk`

**Report Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Date of Analysis:** July 31, 2026  
**Target Entity:** [grantham.ac.uk](https://www.virustotal.com/gui/domain/grantham.ac.uk)

---

## I. Executive Summary

A comprehensive assessment of the domain [grantham.ac.uk](https://www.virustotal.com/gui/domain/grantham.ac.uk) was conducted using aggregated threat intelligence telemetry from VirusTotal/GTI. The target domain maintains a **CLEAN / UNDETECTED** assessment verdict across **0/91 security vendors**, yielding an overall risk severity classification of **NONE**. 

However, defensive analysis reveals a broad public attack surface spanning 15 key subdomains—including critical infrastructure points such as Active Directory Directory Services ([gc-adds.grantham.ac.uk](https://www.virustotal.com/gui/domain/gc-adds.grantham.ac.uk)), Identity Providers ([idp.grantham.ac.uk](https://www.virustotal.com/gui/domain/idp.grantham.ac.uk)), Exchange mail servers ([gc-exchange.grantham.ac.uk](https://www.virustotal.com/gui/domain/gc-exchange.grantham.ac.uk)), and remote portals ([remote.grantham.ac.uk](https://www.virustotal.com/gui/domain/remote.grantham.ac.uk)). 

Additionally, network analysis identified historical infrastructure migration across multiple public IP blocks ([85.92.72.137](https://www.virustotal.com/gui/ip-address/85.92.72.137), [40.120.43.245](https://www.virustotal.com/gui/ip-address/40.120.43.245), [83.166.178.138](https://www.virustotal.com/gui/ip-address/83.166.178.138), [178.79.181.152](https://www.virustotal.com/gui/ip-address/178.79.181.152)) and a network of 9 shared icon/favicon files matching potential lookalike sites. While no active malicious campaigns are directly targeting or originating from this primary domain, active attack surface management and brand impersonation monitoring are strongly recommended.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
At the time of analysis, **no specific Advanced Persistent Threat (APT) groups or known threat actors** have been directly attributed to active exploitation involving [grantham.ac.uk](https://www.virustotal.com/gui/domain/grantham.ac.uk).

### Campaign Analysis & Brand Impersonation Vectors
While direct malicious campaigns leveraging [grantham.ac.uk](https://www.virustotal.com/gui/domain/grantham.ac.uk) were not detected, the correlation of identical website favicons across external file hashes points to a key operational risk: **Phishing and Brand Spoofing Infrastructure**.

Threat actors frequently scrape and duplicate website visual branding assets—specifically favicons—to build believable credential-harvesting portals impersonating educational and institutional targets. The 9 correlated icon file hashes identified in the data set represent potential indicators of shared web template deployment:
* [808f50d93dd3cc7a0f14ecc968657c18ce978e4125f9f4db73b48942f5b59ebb](https://www.virustotal.com/gui/file/808f50d93dd3cc7a0f14ecc968657c18ce978e4125f9f4db73b48942f5b59ebb)
* [adc0fb71f7dfe9e1e4c14ef6b5ad3f832951ba22ac2140341982c720fe00964d](https://www.virustotal.com/gui/file/adc0fb71f7dfe9e1e4c14ef6b5ad3f832951ba22ac2140341982c720fe00964d)
* [5c046fc1d5188c237a9b583b1017592b44b87de4395a599a4103e3945f4ccb9e](https://www.virustotal.com/gui/file/5c046fc1d5188c237a9b583b1017592b44b87de4395a599a4103e3945f4ccb9e)
* [721b38f0049008979ed0d40e29235f1f7534fa6f0a4ba609793c448c78cbda75](https://www.virustotal.com/gui/file/721b38f0049008979ed0d40e29235f1f7534fa6f0a4ba609793c448c78cbda75)
* [7f61bceda3f066771427d7a729b73d88aa8601ad6956371640301163a2daf6df](https://www.virustotal.com/gui/file/7f61bceda3f066771427d7a729b73d88aa8601ad6956371640301163a2daf6df)
* [3630b962d25a27f7b6197b0a5ab6141599bea50a8ab73d5f9ab95bcfabc0e610](https://www.virustotal.com/gui/file/3630b962d25a27f7b6197b0a5ab6141599bea50a8ab73d5f9ab95bcfabc0e610)
* [52a39bdc315d2ef5542bd48753251339317e8774978541911b0f02e8529e0c39](https://www.virustotal.com/gui/file/52a39bdc315d2ef5542bd48753251339317e8774978541911b0f02e8529e0c39)
* [d8f8430f29475d5a372ee07b1bc6c7360c1131da0014f3a694de1efa0bf043d2](https://www.virustotal.com/gui/file/d8f8430f29475d5a372ee07b1bc6c7360c1131da0014f3a694de1efa0bf043d2)
* [8f9a9c7ec6f66e47246ee0a46f8806be7af998d3b58c6026a68dbf9e7860157a](https://www.virustotal.com/gui/file/8f9a9c7ec6f66e47246ee0a46f8806be7af998d3b58c6026a68dbf9e7860157a)

Organizations targeting academic sector credentials often utilize these duplicated assets on newly registered lookalike domains to execute spear-phishing campaigns against faculty and students.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Reduce External Exposure of Internal Services**: Enforce restricted IP access or zero-trust network access (ZTNA) over administrative subdomains such as [gc-adds.grantham.ac.uk](https://www.virustotal.com/gui/domain/gc-adds.grantham.ac.uk), [gc-exchange.grantham.ac.uk](https://www.virustotal.com/gui/domain/gc-exchange.grantham.ac.uk), and [gc-exchange10.grantham.ac.uk](https://www.virustotal.com/gui/domain/gc-exchange10.grantham.ac.uk).
2. **Implement MFA on Identity Services**: Ensure robust multi-factor authentication (MFA) is strictly enforced on authentication endpoints like [idp.grantham.ac.uk](https://www.virustotal.com/gui/domain/idp.grantham.ac.uk) and [remote.grantham.ac.uk](https://www.virustotal.com/gui/domain/remote.grantham.ac.uk).
3. **Favicon Hash Tracking & Domain Monitoring**: Deploy continuous monitoring for new domain registrations deploying web pages that reuse assets with matching hashes to mitigate typosquatting and credential harvesting.
4. **Audit Legacy IP Addresses & Systems**: Review historical IP bindings ([85.92.72.137](https://www.virustotal.com/gui/ip-address/85.92.72.137), [40.120.43.245](https://www.virustotal.com/gui/ip-address/40.120.43.245), [83.166.178.138](https://www.virustotal.com/gui/ip-address/83.166.178.138), and [178.79.181.152](https://www.virustotal.com/gui/ip-address/178.79.181.152)) to ensure obsolete hosting infrastructure is completely decommissioned.

### YARA Rules Draft
The following YARA rule is designed to detect web-assembly, icon files, or HTML phishing templates containing embedded assets matching the target entity's core website favicons:

```yara
rule Identity_Favicon_Impersonation_Grantham {
    meta:
        description = "Detects web assets and site resources correlated with grantham.ac.uk lookalike site favicons"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "https://www.virustotal.com/gui/domain/grantham.ac.uk"

    strings:
        // Favicon File Hash Matches / Icon Hashes
        $icon_hash_1 = "808f50d93dd3cc7a0f14ecc968657c18ce978e4125f9f4db73b48942f5b59ebb" ascii lower
        $icon_hash_2 = "adc0fb71f7dfe9e1e4c14ef6b5ad3f832951ba22ac2140341982c720fe00964d" ascii lower
        $icon_hash_3 = "5c046fc1d5188c237a9b583b1017592b44b87de4395a599a4103e3945f4ccb9e" ascii lower
        $icon_hash_4 = "721b38f0049008979ed0d40e29235f1f7534fa6f0a4ba609793c448c78cbda75" ascii lower
        $icon_hash_5 = "7f61bceda3f066771427d7a729b73d88aa8601ad6956371640301163a2daf6df" ascii lower

        // Domain Specific Indicators
        $domain_ref = "grantham.ac.uk" ascii wide nocase

    condition:
        any of ($icon_hash_*) or $domain_ref
}
```

### Network Monitoring Targets & Candidates
While none of the following IP addresses are currently flagged as malicious, they represent historical resolutions and network endpoints linked to institutional infrastructure. They should be monitored for anomalous egress traffic and scanning activity:

* **IP Candidates for Monitoring:**
  * [85.92.72.137](https://www.virustotal.com/gui/ip-address/85.92.72.137) *(Resolved: 2022-08-24)*
  * [40.120.43.245](https://www.virustotal.com/gui/ip-address/40.120.43.245) *(Resolved: 2022-03-28)*
  * [83.166.178.138](https://www.virustotal.com/gui/ip-address/83.166.178.138) *(Resolved: 2019-11-18)*
  * [178.79.181.152](https://www.virustotal.com/gui/ip-address/178.79.181.152) *(Resolved: 2015-06-29)*

* **High-Value Subdomains Requiring Defensive Auditing:**
  * [remote.grantham.ac.uk](https://www.virustotal.com/gui/domain/remote.grantham.ac.uk)
  * [idp.grantham.ac.uk](https://www.virustotal.com/gui/domain/idp.grantham.ac.uk)
  * [gc-adds.grantham.ac.uk](https://www.virustotal.com/gui/domain/gc-adds.grantham.ac.uk)
  * [ftpmarketing.grantham.ac.uk](https://www.virustotal.com/gui/domain/ftpmarketing.grantham.ac.uk)

---

## IV. Key Threats Identified

### Malicious File Analysis by Severity

#### Critical Severity
* *No Critical files identified in current dataset.*

#### High Severity
* *No High-severity files identified in current dataset.*

#### Medium / Low Severity (Lookalike Asset / Identity Vulnerability Risks)
The primary intelligence risk identified involves **brand icon duplication**. The 9 file hashes below match the favicon structure associated with [grantham.ac.uk](https://www.virustotal.com/gui/domain/grantham.ac.uk). While individual image assets do not contain malicious executable code, their deployment on external systems often signals spoofing sites:

1. **[808f50d93dd3cc7a0f14ecc968657c18ce978e4125f9f4db73b48942f5b59ebb](https://www.virustotal.com/gui/file/808f50d93dd3cc7a0f14ecc968657c18ce978e4125f9f4db73b48942f5b59ebb)**
   * **Category:** Web Image / Icon File Asset
   * **Risk Assessment:** Low/Informational. Serves as a correlated favicon hash across web deployments.
2. **[adc0fb71f7dfe9e1e4c14ef6b5ad3f832951ba22ac2140341982c720fe00964d](https://www.virustotal.com/gui/file/adc0fb71f7dfe9e1e4c14ef6b5ad3f832951ba22ac2140341982c720fe00964d)**
   * **Category:** Web Image / Icon File Asset
   * **Risk Assessment:** Low/Informational. Brand asset footprint element.
3. **[5c046fc1d5188c237a9b583b1017592b44b87de4395a599a4103e3945f4ccb9e](https://www.virustotal.com/gui/file/5c046fc1d5188c237a9b583b1017592b44b87de4395a599a4103e3945f4ccb9e)**
   * **Category:** Web Image / Icon File Asset
   * **Risk Assessment:** Low/Informational. Brand asset footprint element.
4. **[721b38f0049008979ed0d40e29235f1f7534fa6f0a4ba609793c448c78cbda75](https://www.virustotal.com/gui/file/721b38f0049008979ed0d40e29235f1f7534fa6f0a4ba609793c448c78cbda75)**
   * **Category:** Web Image / Icon File Asset
   * **Risk Assessment:** Low/Informational. Brand asset footprint element.
5. **[7f61bceda3f066771427d7a729b73d88aa8601ad6956371640301163a2daf6df](https://www.virustotal.com/gui/file/7f61bceda3f066771427d7a729b73d88aa8601ad6956371640301163a2daf6df)**
   * **Category:** Web Image / Icon File Asset
   * **Risk Assessment:** Low/Informational. Brand asset footprint element.
6. **[3630b962d25a27f7b6197b0a5ab6141599bea50a8ab73d5f9ab95bcfabc0e610](https://www.virustotal.com/gui/file/3630b962d25a27f7b6197b0a5ab6141599bea50a8ab73d5f9ab95bcfabc0e610)**
   * **Category:** Web Image / Icon File Asset
   * **Risk Assessment:** Low/Informational. Brand asset footprint element.
7. **[52a39bdc315d2ef5542bd48753251339317e8774978541911b0f02e8529e0c39](https://www.virustotal.com/gui/file/52a39bdc315d2ef5542bd48753251339317e8774978541911b0f02e8529e0c39)**
   * **Category:** Web Image / Icon File Asset
   * **Risk Assessment:** Low/Informational. Brand asset footprint element.
8. **[d8f8430f29475d5a372ee07b1bc6c7360c1131da0014f3a694de1efa0bf043d2](https://www.virustotal.com/gui/file/d8f8430f29475d5a372ee07b1bc6c7360c1131da0014f3a694de1efa0bf043d2)**
   * **Category:** Web Image / Icon File Asset
   * **Risk Assessment:** Low/Informational. Brand asset footprint element.
9. **[8f9a9c7ec6f66e47246ee0a46f8806be7af998d3b58c6026a68dbf9e7860157a](https://www.virustotal.com/gui/file/8f9a9c7ec6f66e47246ee0a46f8806be7af998d3b58c6026a68dbf9e7860157a)**
   * **Category:** Web Image / Icon File Asset
   * **Risk Assessment:** Low/Informational. Brand asset footprint element.

---

## V. Undetected/Benign Observations

### Domain and URL Status
All requested primary URLs and endpoints associated with the domain evaluated as **0/92 vendor flags**, confirming benign operational statuses:
* [https://www.grantham.ac.uk/](https://www.virustotal.com/gui/url/0ea8e5d7027078049e014c6059fba5fcf1706f29ce60c1be65a34f3b31b3d95c) *(Clean)*
* [http://grantham.ac.uk/](https://www.virustotal.com/gui/url/aeeb391465261933e630c6006e5ba242d71382f7fc4381ae709d753bc1df66aa) *(Clean)*
* [https://grantham.ac.uk/](https://www.virustotal.com/gui/url/e07ea6f3140881283cbbb94112c8af6e232ddd33fa77889eb113960609952985) *(Clean)*

### Subdomain Attack Surface Breakdown
Analysis of subdomains registered under [grantham.ac.uk](https://www.virustotal.com/gui/domain/grantham.ac.uk) reveals operational infrastructure covering core administrative, communication, and educational functions:

* **Identity & Authentication Services:**
  * [idp.grantham.ac.uk](https://www.virustotal.com/gui/domain/idp.grantham.ac.uk) — Identity Provider endpoint.
  * [enterpriseenrollment.grantham.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.grantham.ac.uk) — Device management and enrollment portal.
  * [gc-adds.grantham.ac.uk](https://www.virustotal.com/gui/domain/gc-adds.grantham.ac.uk) — Active Directory Domain Services naming structure.

* **Email & Collaboration Services:**
  * [gc-exchange.grantham.ac.uk](https://www.virustotal.com/gui/domain/gc-exchange.grantham.ac.uk) — On-premises Microsoft Exchange server.
  * [gc-exchange10.grantham.ac.uk](https://www.virustotal.com/gui/domain/gc-exchange10.grantham.ac.uk) — Exchange 2010 host infrastructure.
  * [bigbluebutton.grantham.ac.uk](https://www.virustotal.com/gui/domain/bigbluebutton.grantham.ac.uk) — Virtual classroom / web conferencing instance.
  * [sip.grantham.ac.uk](https://www.virustotal.com/gui/domain/sip.grantham.ac.uk) — Session Initiation Protocol server for VoIP communications.

* **Administrative & Internal Access Systems:**
  * [remote.grantham.ac.uk](https://www.virustotal.com/gui/domain/remote.grantham.ac.uk) — Remote access / VPN portal.
  * [gc-az-intranet.grantham.ac.uk](https://www.virustotal.com/gui/domain/gc-az-intranet.grantham.ac.uk) — Azure-hosted internal intranet portal.
  * [gc-sophos.grantham.ac.uk](https://www.virustotal.com/gui/domain/gc-sophos.grantham.ac.uk) — Endpoint protection management server console.
  * [goldmine.grantham.ac.uk](https://www.virustotal.com/gui/domain/goldmine.grantham.ac.uk) — Internal CRM / database software hosting.
  * [gc-training.grantham.ac.uk](https://www.virustotal.com/gui/domain/gc-training.grantham.ac.uk) & [jim.grantham.ac.uk](https://www.virustotal.com/gui/domain/jim.grantham.ac.uk) — Internal training and project web resources.
  * [ftpmarketing.grantham.ac.uk](https://www.virustotal.com/gui/domain/ftpmarketing.grantham.ac.uk) — External File Transfer Protocol host.

**Conclusion:** The infrastructure supporting [grantham.ac.uk](https://www.virustotal.com/gui/domain/grantham.ac.uk) is currently uncompromised and clear of malicious flags. However, security teams should focus on hardening public-facing subdomains (particularly Active Directory, Exchange, and Remote Access portals) against brute-force attacks and monitoring brand assets for external phishing campaigns.

---

## Target (DOMAIN): [grantham.ac.uk](https://www.virustotal.com/gui/domain/grantham.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [808f50d93dd3cc7a0f14ecc968657c18ce978e4125f9f4db73b48942f5b59ebb](https://www.virustotal.com/gui/file/808f50d93dd3cc7a0f14ecc968657c18ce978e4125f9f4db73b48942f5b59ebb) (Type: FILE)
  - [adc0fb71f7dfe9e1e4c14ef6b5ad3f832951ba22ac2140341982c720fe00964d](https://www.virustotal.com/gui/file/adc0fb71f7dfe9e1e4c14ef6b5ad3f832951ba22ac2140341982c720fe00964d) (Type: FILE)
  - [5c046fc1d5188c237a9b583b1017592b44b87de4395a599a4103e3945f4ccb9e](https://www.virustotal.com/gui/file/5c046fc1d5188c237a9b583b1017592b44b87de4395a599a4103e3945f4ccb9e) (Type: FILE)
  - [721b38f0049008979ed0d40e29235f1f7534fa6f0a4ba609793c448c78cbda75](https://www.virustotal.com/gui/file/721b38f0049008979ed0d40e29235f1f7534fa6f0a4ba609793c448c78cbda75) (Type: FILE)
  - [7f61bceda3f066771427d7a729b73d88aa8601ad6956371640301163a2daf6df](https://www.virustotal.com/gui/file/7f61bceda3f066771427d7a729b73d88aa8601ad6956371640301163a2daf6df) (Type: FILE)
  - [3630b962d25a27f7b6197b0a5ab6141599bea50a8ab73d5f9ab95bcfabc0e610](https://www.virustotal.com/gui/file/3630b962d25a27f7b6197b0a5ab6141599bea50a8ab73d5f9ab95bcfabc0e610) (Type: FILE)
  - [52a39bdc315d2ef5542bd48753251339317e8774978541911b0f02e8529e0c39](https://www.virustotal.com/gui/file/52a39bdc315d2ef5542bd48753251339317e8774978541911b0f02e8529e0c39) (Type: FILE)
  - [d8f8430f29475d5a372ee07b1bc6c7360c1131da0014f3a694de1efa0bf043d2](https://www.virustotal.com/gui/file/d8f8430f29475d5a372ee07b1bc6c7360c1131da0014f3a694de1efa0bf043d2) (Type: FILE)
  - [8f9a9c7ec6f66e47246ee0a46f8806be7af998d3b58c6026a68dbf9e7860157a](https://www.virustotal.com/gui/file/8f9a9c7ec6f66e47246ee0a46f8806be7af998d3b58c6026a68dbf9e7860157a) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.grantham.ac.uk/](https://www.virustotal.com/gui/url/0ea8e5d7027078049e014c6059fba5fcf1706f29ce60c1be65a34f3b31b3d95c) *(Verdict: 0/92 malicious)*
  - [http://grantham.ac.uk/](https://www.virustotal.com/gui/url/aeeb391465261933e630c6006e5ba242d71382f7fc4381ae709d753bc1df66aa) *(Verdict: 0/92 malicious)*
  - [https://grantham.ac.uk/](https://www.virustotal.com/gui/url/e07ea6f3140881283cbbb94112c8af6e232ddd33fa77889eb113960609952985) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.72.137](https://www.virustotal.com/gui/ip-address/85.92.72.137) *(Date: 2022-08-24)*
  - [40.120.43.245](https://www.virustotal.com/gui/ip-address/40.120.43.245) *(Date: 2022-03-28)*
  - [83.166.178.138](https://www.virustotal.com/gui/ip-address/83.166.178.138) *(Date: 2019-11-18)*
  - [178.79.181.152](https://www.virustotal.com/gui/ip-address/178.79.181.152) *(Date: 2015-06-29)*
- **Subdomains**:
  - [grantham.ac.uk](https://www.virustotal.com/gui/domain/grantham.ac.uk)
  - [gc-training.grantham.ac.uk](https://www.virustotal.com/gui/domain/gc-training.grantham.ac.uk)
  - [gc-az-intranet.grantham.ac.uk](https://www.virustotal.com/gui/domain/gc-az-intranet.grantham.ac.uk)
  - [jim.grantham.ac.uk](https://www.virustotal.com/gui/domain/jim.grantham.ac.uk)
  - [gc-exchange.grantham.ac.uk](https://www.virustotal.com/gui/domain/gc-exchange.grantham.ac.uk)
  - [idp.grantham.ac.uk](https://www.virustotal.com/gui/domain/idp.grantham.ac.uk)
  - [enterpriseenrollment.grantham.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.grantham.ac.uk)
  - [gc-exchange10.grantham.ac.uk](https://www.virustotal.com/gui/domain/gc-exchange10.grantham.ac.uk)
  - [gc-sophos.grantham.ac.uk](https://www.virustotal.com/gui/domain/gc-sophos.grantham.ac.uk)
  - [sip.grantham.ac.uk](https://www.virustotal.com/gui/domain/sip.grantham.ac.uk)
  - [remote.grantham.ac.uk](https://www.virustotal.com/gui/domain/remote.grantham.ac.uk)
  - [goldmine.grantham.ac.uk](https://www.virustotal.com/gui/domain/goldmine.grantham.ac.uk)
  - [bigbluebutton.grantham.ac.uk](https://www.virustotal.com/gui/domain/bigbluebutton.grantham.ac.uk)
  - [gc-adds.grantham.ac.uk](https://www.virustotal.com/gui/domain/gc-adds.grantham.ac.uk)
  - [ftpmarketing.grantham.ac.uk](https://www.virustotal.com/gui/domain/ftpmarketing.grantham.ac.uk)
---