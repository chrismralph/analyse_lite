# GTI Analysis Report
Generated on: 2026-07-31 13:30:08


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Attack Surface Analysis

**Target Domains:** [ram.ac.uk](https://www.virustotal.com/gui/domain/ram.ac.uk), [royalacademyofmusic.ac.uk](https://www.virustotal.com/gui/domain/royalacademyofmusic.ac.uk)  
**Report Date:** 2026-07-31  
**Prepared By:** Senior Cyber Threat Intelligence (CTI) Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain assets belonging to the Royal Academy of Music, specifically focusing on primary infrastructure nodes [ram.ac.uk](https://www.virustotal.com/gui/domain/ram.ac.uk) and [royalacademyofmusic.ac.uk](https://www.virustotal.com/gui/domain/royalacademyofmusic.ac.uk). Aggregate telemetry across 90+ VirusTotal/GTI vendor security engines yields an overall assessment verdict of **UNDETECTED** with a threat severity level of **NONE**. 

Key findings from the analysis:
* **Clean Reputation Standing:** Neither domain displays active malicious scoring or telemetry indicating compromises, malicious hosting, or command-and-control (C2) operations.
* **Subdomain Attack Surface Footprint:** Subdomain discovery revealed typical academic enterprise infrastructure, including learning management systems ([moodle.ram.ac.uk](https://www.virustotal.com/gui/domain/moodle.ram.ac.uk)), identity services ([office365.ram.ac.uk](https://www.virustotal.com/gui/domain/office365.ram.ac.uk)), and network monitoring tools ([prtgdirect.ram.ac.uk](https://www.virustotal.com/gui/domain/prtgdirect.ram.ac.uk)).
* **Communicating Files:** Document samples associated with the infrastructure, such as [/whitespace-ram/production/documents/Royal-Academy-of-Music-Prospectus.pdf (31a6b528edd0...)](https://www.virustotal.com/gui/file/31a6b528edd03db2b31da731d698ca2b79395f920ab96411eafbfde268d95489), were analyzed and verified as entirely benign (0/73 vendor flags).

While no active operational threats are currently directed at these assets, publicly accessible remote management endpoints require ongoing hardening to prevent threat actor exploitation or credential harvesting campaigns typical of higher education targets.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, **no explicit Threat Actors** (APTs or cybercrime syndicates) are linked to [ram.ac.uk](https://www.virustotal.com/gui/domain/ram.ac.uk) or [royalacademyofmusic.ac.uk](https://www.virustotal.com/gui/domain/royalacademyofmusic.ac.uk) within the analyzed dataset. 

### Active Campaign Analysis
**No active threat campaigns** were detected utilizing these domain structures as vectors for payload distribution, phishing lures, or C2 routing. 

### Contextual Sector Threats
Although no direct targeting was uncovered in this dataset, higher education domains like [ram.ac.uk](https://www.virustotal.com/gui/domain/ram.ac.uk) are routinely targeted by threat actors conducting:
1. **Credential Harvesting:** Targeting SSO and cloud endpoints such as [office365.ram.ac.uk](https://www.virustotal.com/gui/domain/office365.ram.ac.uk) or [moodle.ram.ac.uk](https://www.virustotal.com/gui/domain/moodle.ram.ac.uk) via spear-phishing campaigns.
2. **Infrastructure Impersonation:** Exploiting legitimate academic branding in PDF lures (e.g., fraudulent prospectuses) to deliver malware or trick users into entering credentials.

---

## III. Actionable Summary

### Prioritized Remediation & Defense-in-Depth Steps

1. **Secure Exposure of Monitoring & Administrative Portals:**
   * Restrict external access to infrastructure monitoring interfaces like [prtgdirect.ram.ac.uk](https://www.virustotal.com/gui/domain/prtgdirect.ram.ac.uk) and secure remote endpoints like [remote.ram.ac.uk](https://www.virustotal.com/gui/domain/remote.ram.ac.uk) and [uag02.ram.ac.uk](https://www.virustotal.com/gui/domain/uag02.ram.ac.uk) behind a VPN or Zero Trust Network Access (ZTNA) architecture with Multi-Factor Authentication (MFA).
2. **Implement Content Disarm and Reconstruction (CDR) & Inspection:**
   * Deploy strict file inspection on PDF uploads/downloads to ensure spoofed documents masquerading as legitimate files (such as [/whitespace-ram/production/documents/Royal-Academy-of-Music-Prospectus.pdf (31a6b528edd0...)](https://www.virustotal.com/gui/file/31a6b528edd03db2b31da731d698ca2b79395f920ab96411eafbfde268d95489)) cannot be weaponized with embedded JavaScript or malicious redirects.
3. **Monitor Historical IP Resolutions:**
   * Periodically audit traffic sent to historical resolution IP addresses to ensure no rogue services are hosted on abandoned IP space.

### Proactive Threat Hunting YARA Rule Syntax

Because no malicious files were identified in the source data, the following proactive hunting YARA rule is engineered to detect potentially malicious PDF documents that attempt to impersonate legitimate academic prospectuses (derived from the benign prospectus footprint [/whitespace-ram/production/documents/Royal-Academy-of-Music-Prospectus.pdf (31a6b528edd0...)](https://www.virustotal.com/gui/file/31a6b528edd03db2b31da731d698ca2b79395f920ab96411eafbfde268d95489)) by combining domain string identifiers with suspicious PDF execution elements:

```yara
rule Hunt_Academic_PDF_Lure_Impersonation {
    meta:
        description = "Detects potentially weaponized PDF documents containing academic branding and execution triggers"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Threat Intel Audit ram.ac.uk"
    strings:
        $pdf_magic = { 25 50 44 46 }
        $brand_1 = "Royal Academy of Music" ascii wide nocase
        $brand_2 = "ram.ac.uk" ascii wide nocase
        $doc_type = "Prospectus" ascii wide nocase
        
        $susp_js = "/JavaScript" ascii wide
        $susp_action = "/OpenAction" ascii wide
        $susp_launch = "/Launch" ascii wide
        $susp_uri = "/URI" ascii wide
    condition:
        $pdf_magic at 0 
        and any of ($brand_*) 
        and $doc_type 
        and any of ($susp_*)
}
```

### Network Blocklist & Monitoring Candidates

No active indicators of compromise (IOCs) warranting immediate strict blocking were identified. However, the following IP resolutions are listed for **monitoring and threat hunting** log correlation within SIEM environments:

* **Historical IP Address Candidates:**
  * [94.247.142.1](https://www.virustotal.com/gui/ip-address/94.247.142.1) (Last observed: 2024-07-04)
  * [99.83.174.209](https://www.virustotal.com/gui/ip-address/99.83.174.209) (Last observed: 2020-09-23)
  * [75.2.33.250](https://www.virustotal.com/gui/ip-address/75.2.33.250) (Last observed: 2020-08-24)
  * [178.79.170.250](https://www.virustotal.com/gui/ip-address/178.79.170.250) (Last observed: 2019-11-27)
  * [91.199.181.17](https://www.virustotal.com/gui/ip-address/91.199.181.17) (Last observed: 2014-11-01)

---

## IV. Key Threats Identified

A breakdown of potential threats and attack vectors categorized by severity level based on the evaluation of infrastructure telemetry:

```
+-------------------------------------------------------------------------+
|                        SEVERITY BREAKDOWN TABLE                         |
+---------------+---------------------------------------------------------+
| Critical      | 0 Identified                                            |
| High          | 0 Identified                                            |
| Medium        | 0 Identified                                            |
| Low           | 0 Identified                                            |
| Informational | 2 Threat Surface Findings (Exposed Subdomains & Assets) |
+---------------+---------------------------------------------------------+
```

### Critical / High / Medium / Low Severity Threats
* **None Detected:** No malicious payloads, active C2 servers, blacklisted domain names, or compromised network nodes were identified in the telemetry.

### Informational Severity Threats

#### 1. Attack Surface Exposure: Public Administrative & System Endpoints
* **Description:** Subdomain enumeration revealed publicly reachable operational portals:
  * Network Monitoring: [prtgdirect.ram.ac.uk](https://www.virustotal.com/gui/domain/prtgdirect.ram.ac.uk)
  * Remote Access & Gateway: [remote.ram.ac.uk](https://www.virustotal.com/gui/domain/remote.ram.ac.uk), [uag02.ram.ac.uk](https://www.virustotal.com/gui/domain/uag02.ram.ac.uk)
  * Enterprise Services: [enterpriseenrollment.ram.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.ram.ac.uk), [office365.ram.ac.uk](https://www.virustotal.com/gui/domain/office365.ram.ac.uk)
  * Educational Portals: [moodle.ram.ac.uk](https://www.virustotal.com/gui/domain/moodle.ram.ac.uk)
* **Risk Evaluation:** While routine for educational institutions, exposed PRTG monitoring portals or remote gateways can become targets for brute-force attacks, password spraying, or unauthenticated remote code execution (RCE) if software updates lag.

---

## V. Undetected/Benign Observations

All assets identified during this investigation verified as benign, standard institutional infrastructure, or standard public-facing web traffic.

### Analyzed Domains & URLs
* Primary Domain: [ram.ac.uk](https://www.virustotal.com/gui/domain/ram.ac.uk) (0/91 vendors malicious)
* Secondary Domain: [royalacademyofmusic.ac.uk](https://www.virustotal.com/gui/domain/royalacademyofmusic.ac.uk) (0/91 vendors malicious)
* All evaluated Web Endpoints demonstrated standard benign HTTP/HTTPS responses with 0 flags across vendor scans, including:
  * [http://ram.ac.uk/](https://www.virustotal.com/gui/url/95c07502b434d25e22e76897ee27bd9d2d0e6e30170df6cb9a0d8a684bcf8a44) (0/92)
  * [https://ram.ac.uk/](https://www.virustotal.com/gui/url/2a4050a03d09abdb06639817932ecb286ff8971984f5f7381b2d67403bb759be) (0/92)
  * [http://www.ram.ac.uk/](https://www.virustotal.com/gui/url/4927fc6dc5fa57927a0dc3f42f4a007cc96809b48e8f24730fe4f7f11c1de459) (0/92)
  * [https://www.ram.ac.uk/](https://www.virustotal.com/gui/url/b3b930481029a20de2e7ef5da32db20066f0ea75e3229443594a745e888dcfd0) (0/93)
  * [https://www.royalacademyofmusic.ac.uk/](https://www.virustotal.com/gui/url/7149db4fb1ec0d2ef4189711655bca0fdc33733b2249601e1393597855895893) (0/98)
  * [http://lib.ram.ac.uk/](https://www.virustotal.com/gui/url/cf0a60f10c3c0ff10f4fc34c03c05cc5fa61a14ad0b1490eae1ba1c23b17c484) & [https://lib.ram.ac.uk/](https://www.virustotal.com/gui/url/6de70c1c2c039d73f0d6e6f74db42cd6d48029b6dac49f991cf0c5d83f9976e8) (0/92)
  * [http://collections.ram.ac.uk/](https://www.virustotal.com/gui/url/d167b0c9aa5af9bbad292bebc46895e0b7c25d4c8b0951a394e10e9dc25efcae), [https://collections.ram.ac.uk/](https://www.virustotal.com/gui/url/975e29b28541cc9d57a885e62f18214fbd4da5180528b4d3e8b32001fd65c9df), [http://www.collections.ram.ac.uk/](https://www.virustotal.com/gui/url/7ab24f253817df7886a44c2132a41338d3608210d40964aef433527fd8ffbdab), & [https://www.collections.ram.ac.uk/](https://www.virustotal.com/gui/url/09a8edc36cde39a6108dec3b1f391ce13561bdba2e3f08cf01e2cdd0ba82fc10) (0/91-0/92)
  * [https://community.ram.ac.uk/](https://www.virustotal.com/gui/url/b9b5d27673730a28ff7062ccfbd8519033da9e3afb5e1e56fe73e98ae4596e71) & [https://reportandsupport.ram.ac.uk/](https://www.virustotal.com/gui/url/3b8025d40c1ca924e4df24ca687b05ec0b78e2cf3452f6877af8110bf2fde2b1) (0/97)
  * Functional routes: [https://ram.ac.uk/apply](https://www.virustotal.com/gui/url/8e53f6d423c4e0f698c2e6d3b71fcd6b54a17057b49a67ac97bea4483fb0873e) (0/94) and [https://ram.ac.uk/study/fees-and-financial-support/financial-support](https://www.virustotal.com/gui/url/61116450403586f5b6fef7868621815ab587da1f006bafd7950a0ae8e6a899a3) (0/93).

### Communicating Files
* File: [/whitespace-ram/production/documents/Royal-Academy-of-Music-Prospectus.pdf (31a6b528edd0...)](https://www.virustotal.com/gui/file/31a6b528edd03db2b31da731d698ca2b79395f920ab96411eafbfde268d95489)
* Detection: **0/73 Security Vendors Flagged**
* Assessment: Legitimate public PDF document hosted by the institution containing academic prospectus information.

### Subdomains Evaluated
All underlying domain nodes maintain clean reputations across public engines:
* [moodle.ram.ac.uk](https://www.virustotal.com/gui/domain/moodle.ram.ac.uk) (Learning Portal)
* [remote.ram.ac.uk](https://www.virustotal.com/gui/domain/remote.ram.ac.uk) (Remote Access)
* [mvtp.ram.ac.uk](https://www.virustotal.com/gui/domain/mvtp.ram.ac.uk) (Internal Routing)
* [little.ram.ac.uk](https://www.virustotal.com/gui/domain/little.ram.ac.uk) (Host Asset)
* [ticketing.ram.ac.uk](https://www.virustotal.com/gui/domain/ticketing.ram.ac.uk) (Box Office / Ticketing)
* [lyncdiscover.ram.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.ram.ac.uk) (Unified Communications)
* [uag02.ram.ac.uk](https://www.virustotal.com/gui/domain/uag02.ram.ac.uk) (Unified Access Gateway)
* [news.ram.ac.uk](https://www.virustotal.com/gui/domain/news.ram.ac.uk) (News Service)
* [office365.ram.ac.uk](https://www.virustotal.com/gui/domain/office365.ram.ac.uk) (SaaS Authentication Portal)
* [enterpriseenrollment.ram.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.ram.ac.uk) (MDM / Enrolment Endpoint)
* [reportandsupport.ram.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.ram.ac.uk) (Student Support Portal)
* [callback.ram.ac.uk](https://www.virustotal.com/gui/domain/callback.ram.ac.uk) (API / Callback handler)
* [prtgdirect.ram.ac.uk](https://www.virustotal.com/gui/domain/prtgdirect.ram.ac.uk) (Network Management Interface)
* [asi2.ram.ac.uk](https://www.virustotal.com/gui/domain/asi2.ram.ac.uk) (Infrastructure Node)

---

## Target (DOMAIN): [ram.ac.uk](https://www.virustotal.com/gui/domain/ram.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ram.ac.uk/](https://www.virustotal.com/gui/url/95c07502b434d25e22e76897ee27bd9d2d0e6e30170df6cb9a0d8a684bcf8a44) *(Verdict: 0/92 malicious)*
  - [https://ram.ac.uk/](https://www.virustotal.com/gui/url/2a4050a03d09abdb06639817932ecb286ff8971984f5f7381b2d67403bb759be) *(Verdict: 0/92 malicious)*
  - [http://www.collections.ram.ac.uk/](https://www.virustotal.com/gui/url/7ab24f253817df7886a44c2132a41338d3608210d40964aef433527fd8ffbdab) *(Verdict: 0/92 malicious)*
  - [http://www.ram.ac.uk/](https://www.virustotal.com/gui/url/4927fc6dc5fa57927a0dc3f42f4a007cc96809b48e8f24730fe4f7f11c1de459) *(Verdict: 0/92 malicious)*
  - [https://lib.ram.ac.uk/](https://www.virustotal.com/gui/url/6de70c1c2c039d73f0d6e6f74db42cd6d48029b6dac49f991cf0c5d83f9976e8) *(Verdict: 0/92 malicious)*
  - [http://lib.ram.ac.uk/](https://www.virustotal.com/gui/url/cf0a60f10c3c0ff10f4fc34c03c05cc5fa61a14ad0b1490eae1ba1c23b17c484) *(Verdict: 0/92 malicious)*
  - [https://www.ram.ac.uk/](https://www.virustotal.com/gui/url/b3b930481029a20de2e7ef5da32db20066f0ea75e3229443594a745e888dcfd0) *(Verdict: 0/93 malicious)*
  - [https://collections.ram.ac.uk/](https://www.virustotal.com/gui/url/975e29b28541cc9d57a885e62f18214fbd4da5180528b4d3e8b32001fd65c9df) *(Verdict: 0/91 malicious)*
  - [http://collections.ram.ac.uk/](https://www.virustotal.com/gui/url/d167b0c9aa5af9bbad292bebc46895e0b7c25d4c8b0951a394e10e9dc25efcae) *(Verdict: 0/91 malicious)*
  - [https://community.ram.ac.uk/](https://www.virustotal.com/gui/url/b9b5d27673730a28ff7062ccfbd8519033da9e3afb5e1e56fe73e98ae4596e71) *(Verdict: 0/97 malicious)*
  - [https://reportandsupport.ram.ac.uk/](https://www.virustotal.com/gui/url/3b8025d40c1ca924e4df24ca687b05ec0b78e2cf3452f6877af8110bf2fde2b1) *(Verdict: 0/97 malicious)*
  - [https://www.collections.ram.ac.uk/](https://www.virustotal.com/gui/url/09a8edc36cde39a6108dec3b1f391ce13561bdba2e3f08cf01e2cdd0ba82fc10) *(Verdict: 0/92 malicious)*
  - [https://ram.ac.uk/apply](https://www.virustotal.com/gui/url/8e53f6d423c4e0f698c2e6d3b71fcd6b54a17057b49a67ac97bea4483fb0873e) *(Verdict: 0/94 malicious)*
  - [https://ram.ac.uk/study/fees-and-financial-support/financial-support](https://www.virustotal.com/gui/url/61116450403586f5b6fef7868621815ab587da1f006bafd7950a0ae8e6a899a3) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [/whitespace-ram/production/documents/Royal-Academy-of-Music-Prospectus.pdf (31a6b528edd0...)](https://www.virustotal.com/gui/file/31a6b528edd03db2b31da731d698ca2b79395f920ab96411eafbfde268d95489) *(Verdict: 0/73 malicious)*
- **IP / Domain Resolutions**:
  - [94.247.142.1](https://www.virustotal.com/gui/ip-address/94.247.142.1) *(Date: 2024-07-04)*
  - [99.83.174.209](https://www.virustotal.com/gui/ip-address/99.83.174.209) *(Date: 2020-09-23)*
  - [75.2.33.250](https://www.virustotal.com/gui/ip-address/75.2.33.250) *(Date: 2020-08-24)*
  - [178.79.170.250](https://www.virustotal.com/gui/ip-address/178.79.170.250) *(Date: 2019-11-27)*
  - [91.199.181.17](https://www.virustotal.com/gui/ip-address/91.199.181.17) *(Date: 2014-11-01)*
- **Subdomains**:
  - [moodle.ram.ac.uk](https://www.virustotal.com/gui/domain/moodle.ram.ac.uk)
  - [remote.ram.ac.uk](https://www.virustotal.com/gui/domain/remote.ram.ac.uk)
  - [mvtp.ram.ac.uk](https://www.virustotal.com/gui/domain/mvtp.ram.ac.uk)
  - [little.ram.ac.uk](https://www.virustotal.com/gui/domain/little.ram.ac.uk)
  - [ticketing.ram.ac.uk](https://www.virustotal.com/gui/domain/ticketing.ram.ac.uk)
  - [lyncdiscover.ram.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.ram.ac.uk)
  - [uag02.ram.ac.uk](https://www.virustotal.com/gui/domain/uag02.ram.ac.uk)
  - [news.ram.ac.uk](https://www.virustotal.com/gui/domain/news.ram.ac.uk)
  - [office365.ram.ac.uk](https://www.virustotal.com/gui/domain/office365.ram.ac.uk)
  - [enterpriseenrollment.ram.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.ram.ac.uk)
  - [ram.ac.uk](https://www.virustotal.com/gui/domain/ram.ac.uk)
  - [reportandsupport.ram.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.ram.ac.uk)
  - [callback.ram.ac.uk](https://www.virustotal.com/gui/domain/callback.ram.ac.uk)
  - [prtgdirect.ram.ac.uk](https://www.virustotal.com/gui/domain/prtgdirect.ram.ac.uk)
  - [asi2.ram.ac.uk](https://www.virustotal.com/gui/domain/asi2.ram.ac.uk)
---
## Target (DOMAIN): [royalacademyofmusic.ac.uk](https://www.virustotal.com/gui/domain/royalacademyofmusic.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.royalacademyofmusic.ac.uk/](https://www.virustotal.com/gui/url/7149db4fb1ec0d2ef4189711655bca0fdc33733b2249601e1393597855895893) *(Verdict: 0/98 malicious)*
---