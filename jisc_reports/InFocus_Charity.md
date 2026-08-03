# GTI Analysis Report
Generated on: 2026-07-31 13:10:35


## Executive AI Risk Report (Gemini)
# Executive Risk Report: GTI Threat Intelligence Assessment

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive Threat Intelligence analysis based on VirusTotal / Google Threat Intelligence (GTI) telemetric data gathered on July 31, 2026. The evaluation targets three domain assets operating within the UK higher education / academic sector (`.ac.uk` TLD):
* [infocus.ac.uk](https://www.virustotal.com/gui/domain/infocus.ac.uk)
* [wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/wescfoundation.ac.uk)
* [westengland.ac.uk](https://www.virustotal.com/gui/domain/westengland.ac.uk)

### Key Findings & Trends
1. **Zero Malicious Vendor Detections:** All analyzed domain assets, associated URLs, and IP resolutions returned an **UNDETECTED** verdict across 90+ security vendors, yielding an overall assessment severity of **NONE**.
2. **Infrastructure Identification:** Subdomain enumeration and historical IP resolutions reveal standard enterprise academic infrastructure. Exposed entry points include Active Directory Federation Services (ADFS) via [adfs.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/adfs.wescfoundation.ac.uk), webmail applications via [webmail.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/webmail.wescfoundation.ac.uk) and [webmail.westengland.ac.uk](https://www.virustotal.com/gui/domain/webmail.westengland.ac.uk), internal enterprise management platforms ([mis.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/mis.wescfoundation.ac.uk), [hr.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/hr.wescfoundation.ac.uk)), and perimeter gateways ([gateway.westengland.ac.uk](https://www.virustotal.com/gui/domain/gateway.westengland.ac.uk)).
3. **Shared Network Infrastructure:** Historical IP DNS resolution records indicate hosting overlap between domain entities. Specifically, [88.208.252.200](https://www.virustotal.com/gui/ip-address/88.208.252.200) hosted [wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/wescfoundation.ac.uk) in July 2014 and [westengland.ac.uk](https://www.virustotal.com/gui/domain/westengland.ac.uk) in August 2015, pointing to a common hosting provider or legacy infrastructure management.
4. **Threat Landscape Context:** While no malicious activity or active campaigns were identified, exposed academic webmail and single sign-on (SSO) portals remain prime high-value targets for credential harvesting campaigns, OAuth consent abuse, and spear-phishing attacks.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on the dataset analyzed, **no explicit Threat Actors (APTs, cybercrime syndicates, or ransomware groups) are currently linked** to these domains or their associated network infrastructure. 

### Campaign Analysis
* **Observed Campaigns:** None identified within the provided dataset.
* **Potential Threat Vectors:** Academic institutions frequently face adversary targeting from actors seeking intellectual property, student/staff personally identifiable information (PII), or initial access vectors (IAVs) for secondary ransomware operations. Key exposure vectors derived from subdomains in this dataset include:
  * **Credential Harvesting / Phishing:** Targeting SSO gateways such as [adfs.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/adfs.wescfoundation.ac.uk) and webmail servers like [webmail.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/webmail.wescfoundation.ac.uk) and [webmail.westengland.ac.uk](https://www.virustotal.com/gui/domain/webmail.westengland.ac.uk).
  * **Email Spoofing / Impersonation:** Exploitation of email routing nodes like [smtp.westengland.ac.uk](https://www.virustotal.com/gui/domain/smtp.westengland.ac.uk), [out.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/out.wescfoundation.ac.uk), and [post.westengland.ac.uk](https://www.virustotal.com/gui/domain/post.westengland.ac.uk) if domain authentication protocols (SPF, DKIM, DMARC) are misconfigured.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Implement MFA & Conditional Access:** Enforce Multi-Factor Authentication (MFA) and strict conditional access policies across all public-facing authentication services, specifically targeting [adfs.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/adfs.wescfoundation.ac.uk), [webmail.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/webmail.wescfoundation.ac.uk), and [webmail.westengland.ac.uk](https://www.virustotal.com/gui/domain/webmail.westengland.ac.uk).
2. **Harden Email Authentication:** Ensure strict enforcement of DMARC (`p=reject`), SPF, and DKIM on [wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/wescfoundation.ac.uk) and [westengland.ac.uk](https://www.virustotal.com/gui/domain/westengland.ac.uk). Leverage MTA-STS configurations monitored via [mta-sts.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.wescfoundation.ac.uk) to prevent mail transport manipulation.
3. **Decommission Legacy / Unused Subdomains:** Audit legacy subdomains such as [apps2008.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/apps2008.wescfoundation.ac.uk) to prevent subdomain takeover or exploitation of unpatched legacy applications.
4. **Perimeter Monitoring:** Continuously monitor edge devices located behind gateway indicators like [gateway.westengland.ac.uk](https://www.virustotal.com/gui/domain/gateway.westengland.ac.uk), [nat.westengland.ac.uk](https://www.virustotal.com/gui/domain/nat.westengland.ac.uk), and [proxy.westengland.ac.uk](https://www.virustotal.com/gui/domain/proxy.westengland.ac.uk).

### YARA Rule Syntax
Because no malicious payload files were supplied in the threat feed, the following threat hunting YARA rule is engineered to detect suspicious HTML/JS credential-harvesting artifacts that specifically attempt to clone or target these academic logon endpoints.

```yara
rule Detect_Academic_Credential_Harvesting_Phish
{
    meta:
        description = "Detects phishing landing pages targeting educational logon portals and webmail infrastructure"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "GTI Analysis Threat Hunting Baseline"

    strings:
        $header1 = "<!DOCTYPE html>" ascii case-insensitive
        $header2 = "<html" ascii case-insensitive

        $login_terms1 = "Active Directory Federation Services" ascii wide case-insensitive
        $login_terms2 = "Sign in with your organizational account" ascii wide case-insensitive
        $login_terms3 = "Outlook Web App" ascii wide case-insensitive

        $target_dom1 = "wescfoundation.ac.uk" ascii wide case-insensitive
        $target_dom2 = "westengland.ac.uk" ascii wide case-insensitive
        $target_dom3 = "infocus.ac.uk" ascii wide case-insensitive

        $pass_field = "type=\"password\"" ascii wide case-insensitive

    condition:
        any of ($header*) and $pass_field and (any of ($target_dom*) or 2 of ($login_terms*))
}
```

### Network Monitoring & Blocklist Considerations
*Note: The following indicators returned a 0-vendor threat detection verdict and are classified as benign/legitimate infrastructure. They should be placed on high-priority watchlists or SIEM monitoring rules rather than immediate outbound blocklists to avoid disruption to legitimate organizational services.*

#### Domain Watchlist Candidates:
* [infocus.ac.uk](https://www.virustotal.com/gui/domain/infocus.ac.uk)
* [wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/wescfoundation.ac.uk)
* [westengland.ac.uk](https://www.virustotal.com/gui/domain/westengland.ac.uk)

#### Network IP Watchlist Candidates:
* [185.151.30.176](https://www.virustotal.com/gui/ip-address/185.151.30.176)
* [185.151.29.182](https://www.virustotal.com/gui/ip-address/185.151.29.182)
* [134.213.173.148](https://www.virustotal.com/gui/ip-address/134.213.173.148)
* [173.203.236.222](https://www.virustotal.com/gui/ip-address/173.203.236.222)
* [88.208.252.200](https://www.virustotal.com/gui/ip-address/88.208.252.200)
* [88.208.252.199](https://www.virustotal.com/gui/ip-address/88.208.252.199)

---

## IV. Key Threats Identified

### Malicious File Analysis

* **Critical Severity Malicious Files:** None Identified.
* **High Severity Malicious Files:** None Identified.
* **Medium Severity Malicious Files:** None Identified.
* **Low Severity Malicious Files:** None Identified.

*Assessment:* No malicious binary payloads, scripts, or weaponized documents were included or linked to the dataset provided in this iteration.

---

## V. Undetected / Benign Observations

A thorough investigation of the undetected artifacts reveals a well-structured set of academic IT services and network routing nodes.

### 1. Root Domain Targets
* **[infocus.ac.uk](https://www.virustotal.com/gui/domain/infocus.ac.uk)**: Evaluated across 91 security engines with zero detections (`0/91`, Verdict: UNDETECTED, Severity: NONE). Represents an educational domain asset.
* **[wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/wescfoundation.ac.uk)**: Evaluated across 91 security engines with zero detections (`0/91`, Verdict: UNDETECTED, Severity: NONE). Active organizational infrastructure. Associated HTTP ([http://wescfoundation.ac.uk/](https://www.virustotal.com/gui/url/30b2db11ef685ead3da1286429ee19123be60b8fd4fedb3df9c2e0b15d906ff5)) and HTTPS ([https://wescfoundation.ac.uk/](https://www.virustotal.com/gui/url/ebdbbcc9f453655a7d695bcb3c564128c75d8aa9c0575a8a8b866ff23337c59b)) web requests both evaluated as benign (`0/92` vendor flags).
* **[westengland.ac.uk](https://www.virustotal.com/gui/domain/westengland.ac.uk)**: Evaluated across 91 security engines with zero detections (`0/91`, Verdict: UNDETECTED, Severity: NONE). Active academic infrastructure domain.

### 2. IP Resolution History
Historical IP resolution records reveal hosting patterns typical of corporate and educational web hosting migrations:
* **[wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/wescfoundation.ac.uk)** resolved across multiple providers over time:
  * [185.151.30.176](https://www.virustotal.com/gui/ip-address/185.151.30.176) *(Resolved: 2021-10-06)*
  * [185.151.29.182](https://www.virustotal.com/gui/ip-address/185.151.29.182) *(Resolved: 2019-11-04)*
  * [134.213.173.148](https://www.virustotal.com/gui/ip-address/134.213.173.148) *(Resolved: 2016-04-25)*
  * [173.203.236.222](https://www.virustotal.com/gui/ip-address/173.203.236.222) *(Resolved: 2015-12-04)*
  * [88.208.252.200](https://www.virustotal.com/gui/ip-address/88.208.252.200) *(Resolved: 2014-07-24)*
* **[westengland.ac.uk](https://www.virustotal.com/gui/domain/westengland.ac.uk)** resolved to:
  * [88.208.252.199](https://www.virustotal.com/gui/ip-address/88.208.252.199) *(Resolved: 2019-01-08)*
  * [88.208.252.200](https://www.virustotal.com/gui/ip-address/88.208.252.200) *(Resolved: 2015-08-08)*

*Infrastructure Insight:* The IP address [88.208.252.200](https://www.virustotal.com/gui/ip-address/88.208.252.200) serves as a common historical point of convergence between both organizations, likely reflecting shared hosting providers (such as UK-based managed hosting or regional research networks).

### 3. Functional Categorization of Subdomains
Analysis of identified subdomains highlights standard operations:

| Functional Category | Subdomain Asset | Operational Purpose |
| :--- | :--- | :--- |
| **Authentication & SSO** | [adfs.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/adfs.wescfoundation.ac.uk) | Active Directory Federation Services endpoint for Identity Access Management. |
| **Email & Exchange** | [webmail.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/webmail.wescfoundation.ac.uk)<br>[webmail.westengland.ac.uk](https://www.virustotal.com/gui/domain/webmail.westengland.ac.uk)<br>[autodiscover.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.wescfoundation.ac.uk)<br>[mta-sts.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.wescfoundation.ac.uk)<br>[smtp.westengland.ac.uk](https://www.virustotal.com/gui/domain/smtp.westengland.ac.uk)<br>[out.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/out.wescfoundation.ac.uk)<br>[post.westengland.ac.uk](https://www.virustotal.com/gui/domain/post.westengland.ac.uk) | Email client web interfaces, Exchange client autodiscover, MTA strict transport security policies, and inbound/outbound mail routing. |
| **Internal / Management** | [intranet.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/intranet.wescfoundation.ac.uk)<br>[hr.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/hr.wescfoundation.ac.uk)<br>[hr1.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/hr1.wescfoundation.ac.uk)<br>[mis.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/mis.wescfoundation.ac.uk)<br>[apps2008.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/apps2008.wescfoundation.ac.uk) | Internal portals, Human Resources applications, Management Information Systems (MIS), and legacy application hosting. |
| **Network & Telephony** | [gateway.westengland.ac.uk](https://www.virustotal.com/gui/domain/gateway.westengland.ac.uk)<br>[nat.westengland.ac.uk](https://www.virustotal.com/gui/domain/nat.westengland.ac.uk)<br>[proxy.westengland.ac.uk](https://www.virustotal.com/gui/domain/proxy.westengland.ac.uk)<br>[sip.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/sip.wescfoundation.ac.uk) | Perimeter security, Network Address Translation, web proxies, and SIP VoIP communication servers. |
| **Public Web Presence** | [www.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/www.wescfoundation.ac.uk)<br>[www.westengland.ac.uk](https://www.virustotal.com/gui/domain/www.westengland.ac.uk) | Primary public-facing web applications. |

---

## Target (DOMAIN): [infocus.ac.uk](https://www.virustotal.com/gui/domain/infocus.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/wescfoundation.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://wescfoundation.ac.uk/](https://www.virustotal.com/gui/url/30b2db11ef685ead3da1286429ee19123be60b8fd4fedb3df9c2e0b15d906ff5) *(Verdict: 0/92 malicious)*
  - [https://wescfoundation.ac.uk/](https://www.virustotal.com/gui/url/ebdbbcc9f453655a7d695bcb3c564128c75d8aa9c0575a8a8b866ff23337c59b) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [185.151.30.176](https://www.virustotal.com/gui/ip-address/185.151.30.176) *(Date: 2021-10-06)*
  - [185.151.29.182](https://www.virustotal.com/gui/ip-address/185.151.29.182) *(Date: 2019-11-04)*
  - [134.213.173.148](https://www.virustotal.com/gui/ip-address/134.213.173.148) *(Date: 2016-04-25)*
  - [173.203.236.222](https://www.virustotal.com/gui/ip-address/173.203.236.222) *(Date: 2015-12-04)*
  - [88.208.252.200](https://www.virustotal.com/gui/ip-address/88.208.252.200) *(Date: 2014-07-24)*
- **Subdomains**:
  - [mta-sts.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.wescfoundation.ac.uk)
  - [hr1.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/hr1.wescfoundation.ac.uk)
  - [sip.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/sip.wescfoundation.ac.uk)
  - [out.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/out.wescfoundation.ac.uk)
  - [intranet.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/intranet.wescfoundation.ac.uk)
  - [apps2008.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/apps2008.wescfoundation.ac.uk)
  - [mis.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/mis.wescfoundation.ac.uk)
  - [autodiscover.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.wescfoundation.ac.uk)
  - [hr.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/hr.wescfoundation.ac.uk)
  - [webmail.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/webmail.wescfoundation.ac.uk)
  - [adfs.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/adfs.wescfoundation.ac.uk)
  - [www.wescfoundation.ac.uk](https://www.virustotal.com/gui/domain/www.wescfoundation.ac.uk)
---
## Target (DOMAIN): [westengland.ac.uk](https://www.virustotal.com/gui/domain/westengland.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [88.208.252.199](https://www.virustotal.com/gui/ip-address/88.208.252.199) *(Date: 2019-01-08)*
  - [88.208.252.200](https://www.virustotal.com/gui/ip-address/88.208.252.200) *(Date: 2015-08-08)*
- **Subdomains**:
  - [proxy.westengland.ac.uk](https://www.virustotal.com/gui/domain/proxy.westengland.ac.uk)
  - [nat.westengland.ac.uk](https://www.virustotal.com/gui/domain/nat.westengland.ac.uk)
  - [gateway.westengland.ac.uk](https://www.virustotal.com/gui/domain/gateway.westengland.ac.uk)
  - [post.westengland.ac.uk](https://www.virustotal.com/gui/domain/post.westengland.ac.uk)
  - [smtp.westengland.ac.uk](https://www.virustotal.com/gui/domain/smtp.westengland.ac.uk)
  - [www.westengland.ac.uk](https://www.virustotal.com/gui/domain/www.westengland.ac.uk)
  - [webmail.westengland.ac.uk](https://www.virustotal.com/gui/domain/webmail.westengland.ac.uk)
---