# GTI Analysis Report
Generated on: 2026-07-31 13:36:17


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `sjr.ac.uk`

**Target Domain:** [sjr.ac.uk](https://www.virustotal.com/gui/domain/sjr.ac.uk)  
**Report Date:** 2026-07-31  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Verdict:** UNDETECTED | **Severity Score:** NONE (0/91 Security Vendors Flagged)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was performed on the domain [sjr.ac.uk](https://www.virustotal.com/gui/domain/sjr.ac.uk), representing an educational institution in the United Kingdom (St John Rigby College). Analysis of Global Threat Intelligence (GTI) data indicates a **NONE** threat score, with 0 out of 91 security vendors marking the root domain as malicious or suspicious. 

Across associated infrastructure, 15 sampled web URLs—ranging from core administrative pages to institutional public files—returned clean safety ratings across security engine vendors. Historical network telemetry reveals a standard infrastructure trajectory, shifting over time from local or regional ISP infrastructure ([194.154.20.23](https://www.virustotal.com/gui/ip-address/194.154.20.23), [194.154.20.37](https://www.virustotal.com/gui/ip-address/194.154.20.37)) to cloud-managed assets on Google Cloud Platform ([35.197.220.218](https://www.virustotal.com/gui/ip-address/35.197.220.218)) and Cloudflare CDN nodes ([104.19.154.92](https://www.virustotal.com/gui/ip-address/104.19.154.92)).

While no active malware, command-and-control (C2) activity, or ongoing adversary compromises are associated with [sjr.ac.uk](https://www.virustotal.com/gui/domain/sjr.ac.uk), enumeration of subdomains reveals an exposed external attack surface. Key infrastructure nodes—including perimeter security gateways ([sophosxg.sjr.ac.uk](https://www.virustotal.com/gui/domain/sophosxg.sjr.ac.uk)), remote access solutions ([vpn.sjr.ac.uk](https://www.virustotal.com/gui/domain/vpn.sjr.ac.uk), [remote.sjr.ac.uk](https://www.virustotal.com/gui/domain/remote.sjr.ac.uk), [sjrremote.sjr.ac.uk](https://www.virustotal.com/gui/domain/sjrremote.sjr.ac.uk)), and mail routing infrastructure ([mailserver.sjr.ac.uk](https://www.virustotal.com/gui/domain/mailserver.sjr.ac.uk), [relay.sjr.ac.uk](https://www.virustotal.com/gui/domain/relay.sjr.ac.uk))—present latent operational risk. These services represent primary target vectors for threat actors conducting credential harvesting or perimeter exploitation against academic targets.

---

## II. Threat Actors and Campaigns

No explicit Threat Actors or Active Threat Campaigns were identified in the GTI telemetry dataset tied directly to [sjr.ac.uk](https://www.virustotal.com/gui/domain/sjr.ac.uk).

### Sectoral Threat Intelligence Context
While the telemetry contains no direct attribution indicators, higher-education and further-education sectors (.ac.uk) in the UK are persistently targeted by ransomware affiliates, access brokers, and spear-phishing operators. Attackers frequently leverage institutional naming conventions and educational lure documents (such as admission forms or course syllabi) to bypass spam filters and trick end users. 

Subdomains such as [vpn.sjr.ac.uk](https://www.virustotal.com/gui/domain/vpn.sjr.ac.uk), [remote.sjr.ac.uk](https://www.virustotal.com/gui/domain/remote.sjr.ac.uk), and [enterpriseenrollment.sjr.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.sjr.ac.uk) represent high-value targets for initial access brokers (IABs) attempting brute-force, password spraying, or single-factor credential exploitation.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Secure Remote Access Points**: Enforce Multi-Factor Authentication (MFA) on all external gateways, specifically [vpn.sjr.ac.uk](https://www.virustotal.com/gui/domain/vpn.sjr.ac.uk), [remote.sjr.ac.uk](https://www.virustotal.com/gui/domain/remote.sjr.ac.uk), and [sjrremote.sjr.ac.uk](https://www.virustotal.com/gui/domain/sjrremote.sjr.ac.uk). Restrict management interfaces on [sophosxg.sjr.ac.uk](https://www.virustotal.com/gui/domain/sophosxg.sjr.ac.uk) to authorized internal IP ranges only.
2. **Audit Email Authentication & Standards**: Ensure strict SPF, DKIM, and DMARC enforcement across mail gateways ([mailserver.sjr.ac.uk](https://www.virustotal.com/gui/domain/mailserver.sjr.ac.uk), [relay.sjr.ac.uk](https://www.virustotal.com/gui/domain/relay.sjr.ac.uk), and [hub.sjr.ac.uk](https://www.virustotal.com/gui/domain/hub.sjr.ac.uk)). Verify that standard policy records managed via [mta-sts.sjr.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.sjr.ac.uk) require TLS encryption for all inbound/outbound transit.
3. **WordPress Content Upload Management**: Review security policies governing document storage under `/wp-content/uploads/` on the main web portal (e.g., [https://sjr.ac.uk/wp-content/uploads/2021/01/information-for-applicants-Updated-December-2020.docx](https://www.virustotal.com/gui/url/c05411e4d7e221de529915a5ed55bab01cd5e90d5e49126fa5d5554832797c90)). Disable executable script permissions (e.g., PHP execution) within upload directories to prevent web shell persistence.

### Proactive Threat Hunting YARA Rule
Although no malicious files were detected in the dataset, the following detection rule targets macro-enabled Office attachments or PDF lures that impersonate academic documents associated with the domain format:

```yara
rule ThreatHunt_Academic_Lure_Spoofing
{
    meta:
        description = "Detects suspicious weaponized documents using institutional lures or domain references for educational phishing"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"

    strings:
        // Document zip header (DOCX/XLSX)
        $pk_header = { 50 4B 03 04 }
        
        // Institutional domain references and lure keywords
        $domain = "sjr.ac.uk" ascii wide case_insensitive
        $lure1 = "Bridging-Resources" ascii wide case_insensitive
        $lure2 = "information-for-applicants" ascii wide case_insensitive
        
        // Suspicious VBA macro signatures
        $vba_proj = "vbaProject.bin" ascii
        $macro_auto = "AutoOpen" ascii wide case_insensitive
        $macro_exec = "Shell" ascii wide case_insensitive

    condition:
        $pk_header at 0 and $domain and any of ($lure*) and ($vba_proj or any of ($macro*))
}
```

### Network Blocklist Candidates
*Note: None of the IP addresses or domain resources currently exhibit malicious behavior (vendor verdict: 0/91 clean). They are categorized below as **Monitoring Targets / Allowlist Review Items** rather than immediate blocklist items to avoid service disruption.*

| Indicator | Type | Current Verdict | Action |
| :--- | :--- | :--- | :--- |
| [104.19.154.92](https://www.virustotal.com/gui/ip-address/104.19.154.92) | IP Address (Cloudflare) | Clean (0 Vendor Detections) | Monitor / Passive Logging |
| [35.197.220.218](https://www.virustotal.com/gui/ip-address/35.197.220.218) | IP Address (Google Cloud) | Clean (0 Vendor Detections) | Monitor / Passive Logging |
| [194.154.20.37](https://www.virustotal.com/gui/ip-address/194.154.20.37) | IP Address (Historical ISP) | Clean (0 Vendor Detections) | Legacy Infrastructure Audit |
| [194.154.20.23](https://www.virustotal.com/gui/ip-address/194.154.20.23) | IP Address (Historical ISP) | Clean (0 Vendor Detections) | Legacy Infrastructure Audit |

---

## IV. Key Threats Identified

The telemetry dataset yields no malicious files or active malware hashes. Analysis of the domain assets identifies exposure vectors categorized by operational risk level:

```
+-------------------------------------------------------------------+
|                     SEVERITY CATEGORIZATION                      |
+-------------------------------------------------------------------+
|  CRITICAL : None Identified                                        |
|  HIGH     : None Identified                                        |
|  MEDIUM   : Exposed Remote Access & Network Management Points     |
|  LOW      : Unrestricted Public Document Host Paths                |
|  INFO     : Standard Web & DNS Subdomains                         |
+-------------------------------------------------------------------+
```

### Medium Severity Threats: Remote Access & Security Gateways
* **Exposed Edge Interfaces**:
  * [sophosxg.sjr.ac.uk](https://www.virustotal.com/gui/domain/sophosxg.sjr.ac.uk): Represents a perimeter Sophos XG Firewall interface. Publicly accessible firewall administrative portals are high-priority targets for zero-day vulnerabilities or credential brute-forcing.
  * [vpn.sjr.ac.uk](https://www.virustotal.com/gui/domain/vpn.sjr.ac.uk), [remote.sjr.ac.uk](https://www.virustotal.com/gui/domain/remote.sjr.ac.uk), and [sjrremote.sjr.ac.uk](https://www.virustotal.com/gui/domain/sjrremote.sjr.ac.uk): Provide remote connection capabilities for staff and students. Ensure strict patching against SSL-VPN vulnerabilities and enforce multi-factor authentication.

### Low Severity Threats: Web Content & Email Routing Surface
* **Public File Repositories**:
  * Documents such as [https://sjr.ac.uk/wp-content/uploads/2021/01/information-for-applicants-Updated-December-2020.docx](https://www.virustotal.com/gui/url/c05411e4d7e221de529915a5ed55bab01cd5e90d5e49126fa5d5554832797c90), [https://sjr.ac.uk/wp-content/uploads/2021/01/Bridging-Resources-for-Year-11-Applicants-BTEC-HSC-EXT-DIP.Leaflet-2.pdf](https://www.virustotal.com/gui/url/60d075275f9ce082a7387a04c8f137a8b5f03f39adf3105a5e2047439e3034a4), and [https://sjr.ac.uk/wp-content/uploads/2020/06/Bridging-Resources-for-Year-11-Applicants-Sociology.pdf](https://www.virustotal.com/gui/url/7c900d61997f4e7264eb2b71e3e430b47397fdd28b7fd209b9ea42946f41a6d7) are hosted directly within WordPress upload paths. Publicly readable uploads folders should be routinely scanned to ensure unauthorized files or web shells are not uploaded by exploit scripts targeting the primary web CMS.
* **Email Infrastructure Exposure**:
  * Subdomains [mailserver.sjr.ac.uk](https://www.virustotal.com/gui/domain/mailserver.sjr.ac.uk), [relay.sjr.ac.uk](https://www.virustotal.com/gui/domain/relay.sjr.ac.uk), [hub.sjr.ac.uk](https://www.virustotal.com/gui/domain/hub.sjr.ac.uk), and [autodiscover.sjr.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.sjr.ac.uk) publish email setup endpoints. Ensure explicit rate-limiting on Autodiscover and Exchange endpoints to mitigate credential harvesting campaigns.

---

## V. Undetected/Benign Observations

All assessed network resources, subdomains, and communicating URLs associated with [sjr.ac.uk](https://www.virustotal.com/gui/domain/sjr.ac.uk) demonstrate legitimate operational use without malicious flags:

### Analyzed Web Resources (0 Malicious / Fully Clean)
* **Main Landing Pages**:
  * [http://sjr.ac.uk/](https://www.virustotal.com/gui/url/c1c6364ad87d5a02e40ce3ca3029ca70e381ee37e53b118886a8ab4ef1ced29f) *(0/92)*
  * [https://sjr.ac.uk/](https://www.virustotal.com/gui/url/947da5eae98a2474254b4aa719ec82dc7a93984b2575f3139d5f95bc02da1938) *(0/92)*
* **Academic Portals & Student Pages**:
  * [https://sjr.ac.uk/courses/](https://www.virustotal.com/gui/url/90d02989c8775958e1163346c8a19a96365beedd77902e3409a6d6d5e46b965b) *(0/93)*
  * [https://sjr.ac.uk/students/student-email-and-links/](https://www.virustotal.com/gui/url/a27613c3501129e21aa75d211dee5891647d63308a9eeeececd8c94abcf748b7) *(0/97)*
  * [https://sjr.ac.uk/college-life/college-calendar/](https://www.virustotal.com/gui/url/87d088f94bf4c6641ff0ead427eabda9683f117d4748e0f3f655243ea590349b) *(0/96)*
  * [https://sjr.ac.uk/admissions/](https://www.virustotal.com/gui/url/0c809a82a412af666a8a6e8fb84588db92ee71bd88ff628d921997cd5ae6b60e) *(0/96)*
  * [https://sjr.ac.uk/students/](https://www.virustotal.com/gui/url/dff1b2d169dad7eb5c331a126e515221d5eeb470e436498c28fb833a589f5857) *(0/92)*
  * [https://sjr.ac.uk/courses/btec-l3/btec-level-3-nd/music-technology/](https://www.virustotal.com/gui/url/616c4ddfef9f559d3d9452217267806d4548f75660e9743b3b0320aab14fa3c8) *(0/93)*
  * [http://sjr.ac.uk/apply_intro.asp](https://www.virustotal.com/gui/url/ab30614b8284348f79eac733a7054998d64ca29d5f11b0dd4697460ce7d336da) *(0/79)*
* **News & Governance Information**:
  * [https://sjr.ac.uk/news/uk-senior-maths-challenge-success/](https://www.virustotal.com/gui/url/0263d65ed5db579efc09fd270ad7da294027fbadb83e0630e6bc29ef59f16a93) *(0/94)*
  * [https://sjr.ac.uk/news/results-day-2023/](https://www.virustotal.com/gui/url/ea93c124b8d7d47e04727e6262cf5eebe92d3fca8ef7d858f61f4a4ad1bdd7ad) *(0/90)*
  * [https://sjr.ac.uk/about/governors/](https://www.virustotal.com/gui/url/14855fc8a77fceca05ecb2c73d929d73e835285131f4de930f2b4e56916fd99b) *(0/92)*

### Infrastructure Utility Subdomains
Enumeration lists multiple functional administrative subdomains serving operational infrastructure requirements:
* Core Name Service & Web: [ns0.sjr.ac.uk](https://www.virustotal.com/gui/domain/ns0.sjr.ac.uk), [www2.sjr.ac.uk](https://www.virustotal.com/gui/domain/www2.sjr.ac.uk)
* Student Services & Enrollment: [bursary.sjr.ac.uk](https://www.virustotal.com/gui/domain/bursary.sjr.ac.uk), [enterpriseenrollment.sjr.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.sjr.ac.uk)
* Communications & Systems: [sip.sjr.ac.uk](https://www.virustotal.com/gui/domain/sip.sjr.ac.uk), [es1100.sjr.ac.uk](https://www.virustotal.com/gui/domain/es1100.sjr.ac.uk)

### Historical Resolution Analysis
* **Cloudflare CDN Integration**: Resolves to [104.19.154.92](https://www.virustotal.com/gui/ip-address/104.19.154.92) (as of March 2024), providing DDoS protection and web application routing.
* **Google Cloud Platform**: Previously resolved to [35.197.220.218](https://www.virustotal.com/gui/ip-address/35.197.220.218) (March 2023).
* **Legacy IP Range**: Historical records point to [194.154.20.37](https://www.virustotal.com/gui/ip-address/194.154.20.37) (February 2021) and [194.154.20.23](https://www.virustotal.com/gui/ip-address/194.154.20.23) (October 2019), representing older hosting infrastructure.

---

## Target (DOMAIN): [sjr.ac.uk](https://www.virustotal.com/gui/domain/sjr.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://sjr.ac.uk/](https://www.virustotal.com/gui/url/c1c6364ad87d5a02e40ce3ca3029ca70e381ee37e53b118886a8ab4ef1ced29f) *(Verdict: 0/92 malicious)*
  - [https://sjr.ac.uk/courses/](https://www.virustotal.com/gui/url/90d02989c8775958e1163346c8a19a96365beedd77902e3409a6d6d5e46b965b) *(Verdict: 0/93 malicious)*
  - [https://sjr.ac.uk/](https://www.virustotal.com/gui/url/947da5eae98a2474254b4aa719ec82dc7a93984b2575f3139d5f95bc02da1938) *(Verdict: 0/92 malicious)*
  - [https://sjr.ac.uk/students/student-email-and-links/](https://www.virustotal.com/gui/url/a27613c3501129e21aa75d211dee5891647d63308a9eeeececd8c94abcf748b7) *(Verdict: 0/97 malicious)*
  - [https://sjr.ac.uk/college-life/college-calendar/](https://www.virustotal.com/gui/url/87d088f94bf4c6641ff0ead427eabda9683f117d4748e0f3f655243ea590349b) *(Verdict: 0/96 malicious)*
  - [https://sjr.ac.uk/admissions/](https://www.virustotal.com/gui/url/0c809a82a412af666a8a6e8fb84588db92ee71bd88ff628d921997cd5ae6b60e) *(Verdict: 0/96 malicious)*
  - [https://sjr.ac.uk/news/uk-senior-maths-challenge-success/](https://www.virustotal.com/gui/url/0263d65ed5db579efc09fd270ad7da294027fbadb83e0630e6bc29ef59f16a93) *(Verdict: 0/94 malicious)*
  - [https://sjr.ac.uk/news/results-day-2023/](https://www.virustotal.com/gui/url/ea93c124b8d7d47e04727e6262cf5eebe92d3fca8ef7d858f61f4a4ad1bdd7ad) *(Verdict: 0/90 malicious)*
  - [https://sjr.ac.uk/students/](https://www.virustotal.com/gui/url/dff1b2d169dad7eb5c331a126e515221d5eeb470e436498c28fb833a589f5857) *(Verdict: 0/92 malicious)*
  - [https://sjr.ac.uk/courses/btec-l3/btec-level-3-nd/music-technology/](https://www.virustotal.com/gui/url/616c4ddfef9f559d3d9452217267806d4548f75660e9743b3b0320aab14fa3c8) *(Verdict: 0/93 malicious)*
  - [https://sjr.ac.uk/wp-content/uploads/2021/01/information-for-applicants-Updated-December-2020.docx](https://www.virustotal.com/gui/url/c05411e4d7e221de529915a5ed55bab01cd5e90d5e49126fa5d5554832797c90) *(Verdict: 0/93 malicious)*
  - [https://sjr.ac.uk/about/governors/](https://www.virustotal.com/gui/url/14855fc8a77fceca05ecb2c73d929d73e835285131f4de930f2b4e56916fd99b) *(Verdict: 0/92 malicious)*
  - [https://sjr.ac.uk/wp-content/uploads/2021/01/Bridging-Resources-for-Year-11-Applicants-BTEC-HSC-EXT-DIP.Leaflet-2.pdf](https://www.virustotal.com/gui/url/60d075275f9ce082a7387a04c8f137a8b5f03f39adf3105a5e2047439e3034a4) *(Verdict: 0/89 malicious)*
  - [https://sjr.ac.uk/wp-content/uploads/2020/06/Bridging-Resources-for-Year-11-Applicants-Sociology.pdf](https://www.virustotal.com/gui/url/7c900d61997f4e7264eb2b71e3e430b47397fdd28b7fd209b9ea42946f41a6d7) *(Verdict: 0/88 malicious)*
  - [http://sjr.ac.uk/apply_intro.asp](https://www.virustotal.com/gui/url/ab30614b8284348f79eac733a7054998d64ca29d5f11b0dd4697460ce7d336da) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [104.19.154.92](https://www.virustotal.com/gui/ip-address/104.19.154.92) *(Date: 2024-03-08)*
  - [35.197.220.218](https://www.virustotal.com/gui/ip-address/35.197.220.218) *(Date: 2023-03-02)*
  - [194.154.20.37](https://www.virustotal.com/gui/ip-address/194.154.20.37) *(Date: 2021-02-03)*
  - [194.154.20.23](https://www.virustotal.com/gui/ip-address/194.154.20.23) *(Date: 2019-10-27)*
- **Subdomains**:
  - [sophosxg.sjr.ac.uk](https://www.virustotal.com/gui/domain/sophosxg.sjr.ac.uk)
  - [vpn.sjr.ac.uk](https://www.virustotal.com/gui/domain/vpn.sjr.ac.uk)
  - [mta-sts.sjr.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.sjr.ac.uk)
  - [autodiscover.sjr.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.sjr.ac.uk)
  - [ns0.sjr.ac.uk](https://www.virustotal.com/gui/domain/ns0.sjr.ac.uk)
  - [enterpriseenrollment.sjr.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.sjr.ac.uk)
  - [sip.sjr.ac.uk](https://www.virustotal.com/gui/domain/sip.sjr.ac.uk)
  - [remote.sjr.ac.uk](https://www.virustotal.com/gui/domain/remote.sjr.ac.uk)
  - [www2.sjr.ac.uk](https://www.virustotal.com/gui/domain/www2.sjr.ac.uk)
  - [relay.sjr.ac.uk](https://www.virustotal.com/gui/domain/relay.sjr.ac.uk)
  - [mailserver.sjr.ac.uk](https://www.virustotal.com/gui/domain/mailserver.sjr.ac.uk)
  - [hub.sjr.ac.uk](https://www.virustotal.com/gui/domain/hub.sjr.ac.uk)
  - [bursary.sjr.ac.uk](https://www.virustotal.com/gui/domain/bursary.sjr.ac.uk)
  - [es1100.sjr.ac.uk](https://www.virustotal.com/gui/domain/es1100.sjr.ac.uk)
  - [sjrremote.sjr.ac.uk](https://www.virustotal.com/gui/domain/sjrremote.sjr.ac.uk)
---