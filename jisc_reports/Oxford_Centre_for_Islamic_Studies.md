# GTI Analysis Report
Generated on: 2026-07-31 13:26:41


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Threat Intelligence Analysis

**Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Source Data:** VirusTotal / Google Threat Intelligence (GTI)  

---

## I. Executive Summary

This Executive Risk Report evaluates aggregated threat intelligence pertaining to domain assets associated with the Oxford Centre for Islamic Studies, specifically [ocis.ac.uk](https://www.virustotal.com/gui/domain/ocis.ac.uk) and [oxcis.ac.uk](https://www.virustotal.com/gui/domain/oxcis.ac.uk). Across all security engine detections, both primary domains maintain an **UNDETECTED** assessment verdict (0/91 malicious vendor flags) and present a overall severity rating of **NONE**.

Key findings and architectural trends identified during analysis include:
1. **Shared Hosting Infrastructure:** Both primary domains resolve to identical hosting infrastructure hosted on IP [194.81.213.114](https://www.virustotal.com/gui/ip-address/194.81.213.114), affiliated with the UK National Research and Education Network (JANET). Historical resolution records also indicate past binding for [oxcis.ac.uk](https://www.virustotal.com/gui/domain/oxcis.ac.uk) to IP [194.81.213.102](https://www.virustotal.com/gui/ip-address/194.81.213.102).
2. **Subdomain Operational Surface:** Analysis revealed an extensive sub-domain surface catering to institutional services, including authentication servers ([radius2.oxcis.ac.uk](https://www.virustotal.com/gui/domain/radius2.oxcis.ac.uk)), network access controls ([eduroam-gateway.oxcis.ac.uk](https://www.virustotal.com/gui/domain/eduroam-gateway.oxcis.ac.uk), [guest-gateway.oxcis.ac.uk](https://www.virustotal.com/gui/domain/guest-gateway.oxcis.ac.uk)), corporate internal web portals ([intranet.oxcis.ac.uk](https://www.virustotal.com/gui/domain/intranet.oxcis.ac.uk)), and remote access services ([vpn.oxcis.ac.uk](https://www.virustotal.com/gui/domain/vpn.oxcis.ac.uk)).
3. **Associated File Artifacts:** A single PDF document, [shadid2005.pdf (ceedcd179eb8...)](https://www.virustotal.com/gui/file/ceedcd179eb8bb9afde1e66ed06788243c40493883d731d12932d069734202ae), was identified as communicating with [oxcis.ac.uk](https://www.virustotal.com/gui/domain/oxcis.ac.uk). While cataloged in telemetry, the file currently displays a 0/76 benign/undetected vendor verdict.

At present, there is no evidence of active compromise, malicious payload delivery, or infrastructure abuse associated with these domains. Continuous monitoring of exposure surfaces (VPNs, Autodiscover, Intranet) is recommended.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, no known Advanced Persistent Threat (APT) groups or financially motivated threat actors are explicitly linked to the infrastructure of [ocis.ac.uk](https://www.virustotal.com/gui/domain/ocis.ac.uk) or [oxcis.ac.uk](https://www.virustotal.com/gui/domain/oxcis.ac.uk) within the dataset. 

### Campaign Context & Academic Targeting Risk
Although no active malicious campaigns were identified in the GTI telemetry:
* **Academic & Research Reconnaissance:** Academic institutions hosting research data (e.g., [maldivesheritage.oxcis.ac.uk](https://www.virustotal.com/gui/url/a833373d064e1384c2e5643c5f02116f176b5ce2097917b36ce3aa6ed5260900) and [maldivesheritagedatatesting.oxcis.ac.uk](https://www.virustotal.com/gui/domain/maldivesheritagedatatesting.oxcis.ac.uk)) are frequent targets of spear-phishing and credential-harvesting campaigns by nation-state actors seeking intellectual property or access to higher-education networks.
* **Attack Surface Risk:** Publicly facing infrastructure such as [vpn.oxcis.ac.uk](https://www.virustotal.com/gui/domain/vpn.oxcis.ac.uk) and [autodiscover.oxcis.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.oxcis.ac.uk) represents high-value target infrastructure for credential stuffing, brute-forcing, and vulnerability exploitation.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Implement Multi-Factor Authentication (MFA):** Ensure strict MFA policies are enforced on exposure points, specifically [vpn.oxcis.ac.uk](https://www.virustotal.com/gui/domain/vpn.oxcis.ac.uk), [autodiscover.oxcis.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.oxcis.ac.uk), and internal interfaces like [intranet.oxcis.ac.uk](https://www.virustotal.com/gui/domain/intranet.oxcis.ac.uk).
2. **Subdomain Hardening & Decommissioning:** Review legacy or staging domains such as [network-registration-test.oxcis.ac.uk](https://www.virustotal.com/gui/domain/network-registration-test.oxcis.ac.uk), [mealstest.oxcis.ac.uk](https://www.virustotal.com/gui/domain/mealstest.oxcis.ac.uk), and [maldivesheritagedatatesting.oxcis.ac.uk](https://www.virustotal.com/gui/domain/maldivesheritagedatatesting.oxcis.ac.uk). Unused test endpoints should be decommissioned or restricted behind access control lists.
3. **MTA-STS & Email Security Enforcement:** Validate that Mail Transfer Agent Strict Transport Security configuration on [mta-sts.ocis.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.ocis.ac.uk) and [mta-sts.oxcis.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.oxcis.ac.uk) is enforcing TLS encryption to mitigate email interception risks.
4. **Endpoint Telemetry Monitoring:** Monitor network connections established by PDF readers or Office suites toward external domains, particularly referencing files similar to [shadid2005.pdf (ceedcd179eb8...)](https://www.virustotal.com/gui/file/ceedcd179eb8bb9afde1e66ed06788243c40493883d731d12932d069734202ae).

### Draft YARA Rule
The following YARA rule is designed to detect PDF documents referencing institutional domains or containing embedded network communications linked to [oxcis.ac.uk](https://www.virustotal.com/gui/domain/oxcis.ac.uk):

```yara
rule PDF_Academic_Domain_Communicating_File {
    meta:
        description = "Detects PDF files referencing oxcis.ac.uk academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "CTI Assessment - Target oxcis.ac.uk"
        sample_hash = "ceedcd179eb8bb9afde1e66ed06788243c40493883d731d12932d069734202ae"
    strings:
        $pdf_header = { 25 50 44 46 }
        $domain_1 = "oxcis.ac.uk" ascii wide nocase
        $domain_2 = "ocis.ac.uk" ascii wide nocase
        $pdf_uri = "/URI" ascii
        $pdf_action = "/Action" ascii
    condition:
        $pdf_header at 0 and ($domain_1 or $domain_2) and ($pdf_uri or $pdf_action)
}
```

### Network Monitoring & Telemetry Watchlist (IPs & Domains)

While these indicators are currently assessed as benign academic infrastructure, security teams should include them in SIEM hunting and monitoring feeds:

* **Associated IP Addresses:**
  * [194.81.213.114](https://www.virustotal.com/gui/ip-address/194.81.213.114) (Active Primary Resolution)
  * [194.81.213.102](https://www.virustotal.com/gui/ip-address/194.81.213.102) (Historical Resolution)

* **Key Institutional Domains:**
  * [ocis.ac.uk](https://www.virustotal.com/gui/domain/ocis.ac.uk)
  * [oxcis.ac.uk](https://www.virustotal.com/gui/domain/oxcis.ac.uk)
  * [vpn.oxcis.ac.uk](https://www.virustotal.com/gui/domain/vpn.oxcis.ac.uk)
  * [autodiscover.oxcis.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.oxcis.ac.uk)

---

## IV. Key Threats Identified

### File Analysis by Severity

#### Severity: Low / Informational

* **File Artifact:** [shadid2005.pdf (ceedcd179eb8...)](https://www.virustotal.com/gui/file/ceedcd179eb8bb9afde1e66ed06788243c40493883d731d12932d069734202ae)
  * **Detection Ratio:** 0/76 (Clean / Undetected)
  * **Associated Domain:** [oxcis.ac.uk](https://www.virustotal.com/gui/domain/oxcis.ac.uk)
  * **Analysis:** The document appears to be an academic PDF publication ("shadid2005.pdf") hosted on or referencing [oxcis.ac.uk](https://www.virustotal.com/gui/domain/oxcis.ac.uk). Outbound network traffic telemetry captured during sandbox execution connected to institutional web services. Because zero security vendors flag this file, it is classified as benign academic material. However, PDF files with embedded outbound URLs are regularly audited due to potential exploitation via PDF action handlers or embedded phishing links.

---

## V. Undetected / Benign Observations

All domain assets and URLs evaluated in this dataset show clean security vendor reputations.

### 1. Web Infrastructure & Specific Endpoints
The primary web entry points evaluated include:
* [http://ocis.ac.uk/](https://www.virustotal.com/gui/url/143b094754427d940980964d81bbdd6db67efb737592d9159dd738cfa72f48a9) (0/90 malicious)
* [https://oxcis.ac.uk/](https://www.virustotal.com/gui/url/5729e4ed1022431395b9cf12f859163123229cec4a4644a34aa75df9189c06de) (0/92 malicious)
* [http://oxcis.ac.uk/](https://www.virustotal.com/gui/url/2d4b65f85581c429633138d1c4252874ad3af291fd8ff9c974d3c8372a4d4fda) (0/92 malicious)
* [https://www.oxcis.ac.uk/](https://www.virustotal.com/gui/url/16da8a616111c810ae5c1a923f45bf8906d7369b554b3f7150c6262f4bb4dd39) (0/94 malicious)
* [http://maldivesheritage.oxcis.ac.uk/](https://www.virustotal.com/gui/url/a833373d064e1384c2e5643c5f02116f176b5ce2097917b36ce3aa6ed5260900) (0/92 malicious)

### 2. Operational Subdomain Analysis
The subdomains map directly to legitimate administrative, wireless, authentication, and research infrastructure for the institution:
* **Network & Access Management:** [vpn.oxcis.ac.uk](https://www.virustotal.com/gui/domain/vpn.oxcis.ac.uk), [eduroam-gateway.oxcis.ac.uk](https://www.virustotal.com/gui/domain/eduroam-gateway.oxcis.ac.uk), [radius2.oxcis.ac.uk](https://www.virustotal.com/gui/domain/radius2.oxcis.ac.uk), [guest-gateway.oxcis.ac.uk](https://www.virustotal.com/gui/domain/guest-gateway.oxcis.ac.uk), [ruckus-wireless.oxcis.ac.uk](https://www.virustotal.com/gui/domain/ruckus-wireless.oxcis.ac.uk), [network-registration.oxcis.ac.uk](https://www.virustotal.com/gui/domain/network-registration.oxcis.ac.uk).
* **Internal Systems & Portal Services:** [intranet.oxcis.ac.uk](https://www.virustotal.com/gui/domain/intranet.oxcis.ac.uk), [autodiscover.oxcis.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.oxcis.ac.uk), [it01.oxcis.ac.uk](https://www.virustotal.com/gui/domain/it01.oxcis.ac.uk), [print.oxcis.ac.uk](https://www.virustotal.com/gui/domain/print.oxcis.ac.uk), [www.ocis.ac.uk](https://www.virustotal.com/gui/domain/www.ocis.ac.uk), [oxcis.ac.uk](https://www.virustotal.com/gui/domain/oxcis.ac.uk).
* **Mail & Domain Security Protocols:** [mta-sts.ocis.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.ocis.ac.uk), [mta-sts.oxcis.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.oxcis.ac.uk).
* **Testing & Project Subdomains:** [network-registration-test.oxcis.ac.uk](https://www.virustotal.com/gui/domain/network-registration-test.oxcis.ac.uk), [mealstest.oxcis.ac.uk](https://www.virustotal.com/gui/domain/mealstest.oxcis.ac.uk), [maldivesheritagedatatesting.oxcis.ac.uk](https://www.virustotal.com/gui/domain/maldivesheritagedatatesting.oxcis.ac.uk).

**Conclusion:** No malicious indicators or threat actor associations were detected across the provided dataset. Routine security practices and network exposure monitoring remain the recommended operational stance.

---

## Target (DOMAIN): [ocis.ac.uk](https://www.virustotal.com/gui/domain/ocis.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ocis.ac.uk/](https://www.virustotal.com/gui/url/143b094754427d940980964d81bbdd6db67efb737592d9159dd738cfa72f48a9) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [194.81.213.114](https://www.virustotal.com/gui/ip-address/194.81.213.114) *(Date: 2024-03-25)*
- **Subdomains**:
  - [www.ocis.ac.uk](https://www.virustotal.com/gui/domain/www.ocis.ac.uk)
  - [mta-sts.ocis.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.ocis.ac.uk)
---
## Target (DOMAIN): [oxcis.ac.uk](https://www.virustotal.com/gui/domain/oxcis.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://maldivesheritage.oxcis.ac.uk/](https://www.virustotal.com/gui/url/a833373d064e1384c2e5643c5f02116f176b5ce2097917b36ce3aa6ed5260900) *(Verdict: 0/92 malicious)*
  - [https://oxcis.ac.uk/](https://www.virustotal.com/gui/url/5729e4ed1022431395b9cf12f859163123229cec4a4644a34aa75df9189c06de) *(Verdict: 0/92 malicious)*
  - [http://oxcis.ac.uk/](https://www.virustotal.com/gui/url/2d4b65f85581c429633138d1c4252874ad3af291fd8ff9c974d3c8372a4d4fda) *(Verdict: 0/92 malicious)*
  - [https://www.oxcis.ac.uk/](https://www.virustotal.com/gui/url/16da8a616111c810ae5c1a923f45bf8906d7369b554b3f7150c6262f4bb4dd39) *(Verdict: 0/94 malicious)*
- **Communicating Malicious Files**:
  - [shadid2005.pdf (ceedcd179eb8...)](https://www.virustotal.com/gui/file/ceedcd179eb8bb9afde1e66ed06788243c40493883d731d12932d069734202ae) *(Verdict: 0/76 malicious)*
- **IP / Domain Resolutions**:
  - [194.81.213.114](https://www.virustotal.com/gui/ip-address/194.81.213.114) *(Date: 2021-07-14)*
  - [194.81.213.102](https://www.virustotal.com/gui/ip-address/194.81.213.102) *(Date: 2019-08-06)*
- **Subdomains**:
  - [ruckus-wireless.oxcis.ac.uk](https://www.virustotal.com/gui/domain/ruckus-wireless.oxcis.ac.uk)
  - [network-registration-test.oxcis.ac.uk](https://www.virustotal.com/gui/domain/network-registration-test.oxcis.ac.uk)
  - [print.oxcis.ac.uk](https://www.virustotal.com/gui/domain/print.oxcis.ac.uk)
  - [mta-sts.oxcis.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.oxcis.ac.uk)
  - [oxcis.ac.uk](https://www.virustotal.com/gui/domain/oxcis.ac.uk)
  - [network-registration.oxcis.ac.uk](https://www.virustotal.com/gui/domain/network-registration.oxcis.ac.uk)
  - [vpn.oxcis.ac.uk](https://www.virustotal.com/gui/domain/vpn.oxcis.ac.uk)
  - [it01.oxcis.ac.uk](https://www.virustotal.com/gui/domain/it01.oxcis.ac.uk)
  - [autodiscover.oxcis.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.oxcis.ac.uk)
  - [guest-gateway.oxcis.ac.uk](https://www.virustotal.com/gui/domain/guest-gateway.oxcis.ac.uk)
  - [intranet.oxcis.ac.uk](https://www.virustotal.com/gui/domain/intranet.oxcis.ac.uk)
  - [mealstest.oxcis.ac.uk](https://www.virustotal.com/gui/domain/mealstest.oxcis.ac.uk)
  - [maldivesheritagedatatesting.oxcis.ac.uk](https://www.virustotal.com/gui/domain/maldivesheritagedatatesting.oxcis.ac.uk)
  - [eduroam-gateway.oxcis.ac.uk](https://www.virustotal.com/gui/domain/eduroam-gateway.oxcis.ac.uk)
  - [radius2.oxcis.ac.uk](https://www.virustotal.com/gui/domain/radius2.oxcis.ac.uk)
---