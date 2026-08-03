# GTI Analysis Report
Generated on: 2026-07-31 13:50:32


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of `wun.ac.uk`

**Report Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Target Subject:** [wun.ac.uk](https://www.virustotal.com/gui/domain/wun.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [wun.ac.uk](https://www.virustotal.com/gui/domain/wun.ac.uk) (associated with the Worldwide Universities Network) utilizing aggregated data from VirusTotal and Google Threat Intelligence (GTI).

The overall risk verdict for [wun.ac.uk](https://www.virustotal.com/gui/domain/wun.ac.uk) is **UNDETECTED / BENIGN** with a overall **NONE** severity rating. Out of 91 security vendor engines evaluated, zero (0/91) flagged the root domain or its associated web infrastructure as malicious.

### Key Intelligence Findings:
* **Domain Standing:** Zero vendor detections across 91 scanning engines for [wun.ac.uk](https://www.virustotal.com/gui/domain/wun.ac.uk). All analyzed child URLs and path permutations exhibit a 0% malicious detection rate across 92 to 97 security vendors.
* **Communicating Artefacts:** A single network packet capture file, [assignment_one.pcap (319a958e9cb4...)](https://www.virustotal.com/gui/file/319a958e9cb4fafd3e5ff4a42325ca66ea881dd032505f4d9d26d3a9b36e3330), was identified as interacting with the domain infrastructure. This file was evaluated by 71 vendors with 0 malicious detections, indicating benign research or educational network capture activity.
* **Infrastructure Footprint:** Historical IP resolution analysis reveals 5 distinct IP mappings spanning from 2014 to 2023, reflecting standard infrastructure evolution for an academic network entity. Fifteen (15) subdomains were mapped, including development, testing, web, and administrative service endpoints.

**Overall Risk Score:** **0 / 100 (Low / Benign)**. Immediate action is restricted to standard infrastructure hygiene and attack surface monitoring.

---

## II. Threat Actors and Campaigns

### Deep-Dive Campaign & Threat Actor Analysis

Based on current threat intelligence cross-correlations and multi-vendor scanning data:

* **Explicit Threat Actors:** **None Identified.** There are no active Advanced Persistent Threat (APT) groups, financially motivated cybercrime actors, or initial access brokers directly linked to [wun.ac.uk](https://www.virustotal.com/gui/domain/wun.ac.uk) in this dataset.
* **Explicit Campaigns:** **None Identified.** No ongoing malware campaigns, credential harvesting operations, or spear-phishing tracks were observed exploiting or staging from [wun.ac.uk](https://www.virustotal.com/gui/domain/wun.ac.uk).

### Academic Sector Context & Exposure Profile
While no specific Threat Actor or Campaign is currently tied to [wun.ac.uk](https://www.virustotal.com/gui/domain/wun.ac.uk), higher education and research infrastructure routinely face exposure to specific threat vectors:
1. **Subdomain Hijacking / Dangling DNS:** Exposed staging or legacy subdomains such as [dev.wun.ac.uk](https://www.virustotal.com/gui/domain/dev.wun.ac.uk), [test.wun.ac.uk](https://www.virustotal.com/gui/domain/test.wun.ac.uk), or [explusultra.wun.ac.uk](https://www.virustotal.com/gui/domain/explusultra.wun.ac.uk) represent high-value targets for DNS hijacking if hosting pointers become stale.
2. **Academic IP & Research Harvesting:** State-sponsored adversaries frequently target global academic networks (e.g., Worldwide Universities Network nodes) to exfiltrate proprietary climate, technical, or biological research.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1. **Perform Subdomain Audit & DNS Cleanup:**
   * Review DNS CNAME and A records for legacy or exposed subdomains including [dev.wun.ac.uk](https://www.virustotal.com/gui/domain/dev.wun.ac.uk), [test.wun.ac.uk](https://www.virustotal.com/gui/domain/test.wun.ac.uk), [ftp.wun.ac.uk](https://www.virustotal.com/gui/domain/ftp.wun.ac.uk), and [explusultra.wun.ac.uk](https://www.virustotal.com/gui/domain/explusultra.wun.ac.uk) to prevent dangling DNS exploitation.
2. **Implement Network Traffic Monitoring for Legacy IPs:**
   * Monitor external communication logs against historical hosting infrastructure, specifically [77.68.112.21](https://www.virustotal.com/gui/ip-address/77.68.112.21) (active in 2023) and older IP allocations ([175.45.128.112](https://www.virustotal.com/gui/ip-address/175.45.128.112), [202.76.248.243](https://www.virustotal.com/gui/ip-address/202.76.248.243), [202.76.250.10](https://www.virustotal.com/gui/ip-address/202.76.250.10), and [137.222.16.12](https://www.virustotal.com/gui/ip-address/137.222.16.12)).
3. **Deploy YARA Signatures for Network Capture Artifact Inspection:**
   * Utilize the draft YARA rule below in Security Information and Event Management (SIEM) or Endpoint Detection and Response (EDR) platforms to audit PCAP files transferred across enterprise boundaries.

### Draft YARA Detection Rule

```yara
rule Proactive_PCAP_Header_Detection {
    meta:
        description = "Detects standard PCAP/PCAPNG network packet captures uploaded or stored in enterprise environments."
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        reference = "Analysis of assignment_one.pcap associated with wun.ac.uk"
        severity = "Informational"
    strings:
        $pcap_le = { D4 C3 B2 A1 }
        $pcap_be = { A1 B2 C3 D4 }
        $pcapng  = { 0A 0D 0D 0A }
    condition:
        uint32(0) == 0xA1B2C3D4 or 
        uint32(0) == 0xD4C3B2A1 or 
        uint32(0) == 0x0A0D0D0A
}
```

### Network Blocklist Candidates

> **Note:** Because all identified infrastructure is evaluated as **BENIGN** and no malicious activity was flagged, **no active blocking** is recommended at this time to prevent disruption of legitimate academic research and communications.

For auditing and logging purposes only, monitor the following historical infrastructure components:

* **Domains/Subdomains to Monitor:**
  * [wun.ac.uk](https://www.virustotal.com/gui/domain/wun.ac.uk)
  * [dev.wun.ac.uk](https://www.virustotal.com/gui/domain/dev.wun.ac.uk)
  * [test.wun.ac.uk](https://www.virustotal.com/gui/domain/test.wun.ac.uk)
  * [relay.wun.ac.uk](https://www.virustotal.com/gui/domain/relay.wun.ac.uk)
  * [ftp.wun.ac.uk](https://www.virustotal.com/gui/domain/ftp.wun.ac.uk)
* **IP Address History to Audit:**
  * [77.68.112.21](https://www.virustotal.com/gui/ip-address/77.68.112.21) (Last observed: 2023-12-22)
  * [175.45.128.112](https://www.virustotal.com/gui/ip-address/175.45.128.112) (Last observed: 2021-05-17)
  * [202.76.248.243](https://www.virustotal.com/gui/ip-address/202.76.248.243) (Last observed: 2019-11-13)
  * [202.76.250.10](https://www.virustotal.com/gui/ip-address/202.76.250.10) (Last observed: 2015-03-30)
  * [137.222.16.12](https://www.virustotal.com/gui/ip-address/137.222.16.12) (Last observed: 2014-04-01)

---

## IV. Key Threats Identified

The infrastructure dataset was evaluated against security engine signatures and risk tiers:

### 🔴 Critical / High Severity Threats
* **None Identified.** No malicious executables, command-and-control (C2) servers, ransomware drop sites, or phishing portals were detected.

### 🟡 Medium / Low Severity Threats
* **None Identified.** No suspicious software, adware, grayware, or Potentially Unwanted Programs (PUPs) were observed interacting with [wun.ac.uk](https://www.virustotal.com/gui/domain/wun.ac.uk).

### 🟢 Informational / Operational Risk Tiers
* **Unencrypted HTTP Endpoint:** The existence of [http://wun.ac.uk/](https://www.virustotal.com/gui/url/ccf434d61b490daa3727f16b51468d60382076404d985810cbc4b5fb3b9873c3) presents a low-level risk regarding missing transport layer security (TLS) enforcement if automatic redirection to HTTPS is not globally enforced.
* **Development and Test Subdomains:** Active subdomains [dev.wun.ac.uk](https://www.virustotal.com/gui/domain/dev.wun.ac.uk) and [test.wun.ac.uk](https://www.virustotal.com/gui/domain/test.wun.ac.uk) expand the unmonitored attack surface if non-production code or debugging interfaces are exposed publicly.

---

## V. Undetected/Benign Observations

### 1. Associated Non-Malicious File Analysis
* **File Name / Hash:** [assignment_one.pcap (319a958e9cb4...)](https://www.virustotal.com/gui/file/319a958e9cb4fafd3e5ff4a42325ca66ea881dd032505f4d9d26d3a9b36e3330)
* **Detection Ratio:** 0/71 Vendors
* **Assessment:** The file is a packet capture file (`.pcap`) generated during network traffic analysis or educational assignments. It exhibits communication ties with [wun.ac.uk](https://www.virustotal.com/gui/domain/wun.ac.uk) but contains no malicious payloads or exploits.

### 2. Associated Web Resources & Content
All analyzed URLs associated with [wun.ac.uk](https://www.virustotal.com/gui/domain/wun.ac.uk) returned clean assessments across 92 to 97 security vendors:
* Main Web Applications:
  * [https://wun.ac.uk/](https://www.virustotal.com/gui/url/4cf85e9700f0cc32167461b5a5c4e73d86fa7ec28330cb192d365836c04e78b0) (0/92)
  * [http://wun.ac.uk/](https://www.virustotal.com/gui/url/ccf434d61b490daa3727f16b51468d60382076404d985810cbc4b5fb3b9873c3) (0/92)
* Public Academic Content & Publications:
  * Research pages regarding climate change, intangible cultural practices, and marine fish production, including [https://wun.ac.uk/wun/research/view/sustaining-intangible-cultural-practices-in-contexts-of-forced-displacement](https://www.virustotal.com/gui/url/e9b6fa94001692c9921852f0e9efcadf2ba06ada7dd63716796b7053c2b139f5) (0/95), [https://wun.ac.uk/article/how-climate-change-impacts-maternal-child-and-adolescent-health-researcher](https://www.virustotal.com/gui/url/9457093f93d66072153e39d3bbd903580541f46da37fd0974026270553bea723) (0/97), and [https://wun.ac.uk/wun/research/view/impact-of-ocean-warming-and-acidification-on-marine-fish-production/?hl=en-GB](https://www.virustotal.com/gui/url/86d6908693d12e06e4865ba062e9962a9174624dc053ee3b6e06a6fc5e0bdc27) (0/96).
* Distributed Documents:
  * [https://wun.ac.uk/files/transformative_justice_-_concept_note_web_version.pdf](https://www.virustotal.com/gui/url/82ef09d44a67699298d2a547b7a37571129f5b0b9e94392d35d0f195c73c29e3) (0/96) and related static assets [https://wun.ac.uk/files/transformative](https://www.virustotal.com/gui/url/7e4f82fbc4950a043ed0cf1d253abfe525894491493866a96c3e31da21278c67) (0/96).

### 3. Subdomain Mapping Overview
The following 15 subdomains were identified and categorized as standard benign institutional subdomains:
* **Development & Staging:** [dev.wun.ac.uk](https://www.virustotal.com/gui/domain/dev.wun.ac.uk), [test.wun.ac.uk](https://www.virustotal.com/gui/domain/test.wun.ac.uk)
* **Registration & Events:** [registration.wun.ac.uk](https://www.virustotal.com/gui/domain/registration.wun.ac.uk), [registration2.wun.ac.uk](https://www.virustotal.com/gui/domain/registration2.wun.ac.uk), [agm.wun.ac.uk](https://www.virustotal.com/gui/domain/agm.wun.ac.uk)
* **Communication & Services:** [relay.wun.ac.uk](https://www.virustotal.com/gui/domain/relay.wun.ac.uk), [ftp.wun.ac.uk](https://www.virustotal.com/gui/domain/ftp.wun.ac.uk), [lists.wun.ac.uk](https://www.virustotal.com/gui/domain/lists.wun.ac.uk), [subscribe.wun.ac.uk](https://www.virustotal.com/gui/domain/subscribe.wun.ac.uk), [ss.wun.ac.uk](https://www.virustotal.com/gui/domain/ss.wun.ac.uk)
* **Web Nodes:** [www2.wun.ac.uk](https://www.virustotal.com/gui/domain/www2.wun.ac.uk), [www3.wun.ac.uk](https://www.virustotal.com/gui/domain/www3.wun.ac.uk), [www4.wun.ac.uk](https://www.virustotal.com/gui/domain/www4.wun.ac.uk), [www5.wun.ac.uk](https://www.virustotal.com/gui/domain/www5.wun.ac.uk)
* **Specialized System:** [explusultra.wun.ac.uk](https://www.virustotal.com/gui/domain/explusultra.wun.ac.uk)

### 4. Historical IP Infrastructure Mapping
Historical resolution mapping shows normal infrastructure evolution over time:
* **Current Hosting Point (2023):** [77.68.112.21](https://www.virustotal.com/gui/ip-address/77.68.112.21)
* **Legacy Resolutions:**
  * [175.45.128.112](https://www.virustotal.com/gui/ip-address/175.45.128.112) (2021)
  * [202.76.248.243](https://www.virustotal.com/gui/ip-address/202.76.248.243) (2019)
  * [202.76.250.10](https://www.virustotal.com/gui/ip-address/202.76.250.10) (2015)
  * [137.222.16.12](https://www.virustotal.com/gui/ip-address/137.222.16.12) (2014)

### Conclusion
The target domain [wun.ac.uk](https://www.virustotal.com/gui/domain/wun.ac.uk) presents no indication of compromise or threat activity. Continual attack surface management and standard web application firewalling (WAF) represent sufficient security controls.

---

## Target (DOMAIN): [wun.ac.uk](https://www.virustotal.com/gui/domain/wun.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://wun.ac.uk/](https://www.virustotal.com/gui/url/4cf85e9700f0cc32167461b5a5c4e73d86fa7ec28330cb192d365836c04e78b0) *(Verdict: 0/92 malicious)*
  - [https://wun.ac.uk/wun/research/view/sustaining-intangible-cultural-practices-in-contexts-of-forced-displacement](https://www.virustotal.com/gui/url/e9b6fa94001692c9921852f0e9efcadf2ba06ada7dd63716796b7053c2b139f5) *(Verdict: 0/95 malicious)*
  - [http://wun.ac.uk/](https://www.virustotal.com/gui/url/ccf434d61b490daa3727f16b51468d60382076404d985810cbc4b5fb3b9873c3) *(Verdict: 0/92 malicious)*
  - [https://wun.ac.uk/article/researcher/professor-dr-shahid-bashir-tec/](https://www.virustotal.com/gui/url/5182444616b69f3b1215090f4a2efb37bca3090fd54c35441cbf2d38465c92c5) *(Verdict: 0/97 malicious)*
  - [https://wun.ac.uk/article/how-climate-change-impacts-maternal-child-and-adolescent-health-researcher](https://www.virustotal.com/gui/url/9457093f93d66072153e39d3bbd903580541f46da37fd0974026270553bea723) *(Verdict: 0/97 malicious)*
  - [https://wun.ac.uk/article/how-climate-change-impacts-maternal-child-and-adolescent-health-researchers-map-evidence-gaps/](https://www.virustotal.com/gui/url/d63c6b72552238171d50416e030167399860676a8b6a0352e69cad96748b399f) *(Verdict: 0/97 malicious)*
  - [https://wun.ac.uk/wun/research/view/resilience-in-youth-and-service-providers](https://www.virustotal.com/gui/url/8dd6f78c5bc4ca4b48b9ea75672075dc997158ca6f7f8332068e2be35003c1c0) *(Verdict: 0/97 malicious)*
  - [https://wun.ac.uk/wun/research/view/impact-of-ocean-warming-and-acidification-on-marine-fish-production/?hl=en-GB](https://www.virustotal.com/gui/url/86d6908693d12e06e4865ba062e9962a9174624dc053ee3b6e06a6fc5e0bdc27) *(Verdict: 0/96 malicious)*
  - [https://wun.ac.uk/article/public-announcement-griffith-university-joins-the-worldwide-universities-network-wun/](https://www.virustotal.com/gui/url/e506e0e7bcb31d8c14265d5d35725394f83f8689da1ea8db8adbe3994541fe95) *(Verdict: 0/96 malicious)*
  - [https://wun.ac.uk/files/transformative_justice_-_concept_note_web_version.pdf](https://www.virustotal.com/gui/url/82ef09d44a67699298d2a547b7a37571129f5b0b9e94392d35d0f195c73c29e3) *(Verdict: 0/96 malicious)*
  - [https://wun.ac.uk/files/transformative](https://www.virustotal.com/gui/url/7e4f82fbc4950a043ed0cf1d253abfe525894491493866a96c3e31da21278c67) *(Verdict: 0/96 malicious)*
  - [https://wun.ac.uk/article/researcher/professor-derrick-lai-yuk-fo-cuhk/](https://www.virustotal.com/gui/url/9d8deaa0dc8988fdbf0ee3022baad518a40b231e744c8400a24d57d800326a52) *(Verdict: 0/96 malicious)*
  - [https://wun.ac.uk/article/call-for-proposals-wun-addressing-research-needs-triggered-by-the-covid-19-pandemic](https://www.virustotal.com/gui/url/0c9b0adb523cbea3c0377e2afcc81133194bf82bde10f7f7419b97f6a85a9175) *(Verdict: 0/96 malicious)*
  - [https://wun.ac.uk/article/researcher/dr-rasmus-lema-maastricht/](https://www.virustotal.com/gui/url/0a32ad56099247dafcaed0169345383e34adcd3a1c0a672c2085f26598649a84) *(Verdict: 0/92 malicious)*
  - [https://wun.ac.uk/wun/research/view/climate-justice-by-design/](https://www.virustotal.com/gui/url/7a2d49ad82be323273a38f4c980e23bab86946a40d34c9d2b90bb697e62933a9) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [assignment_one.pcap (319a958e9cb4...)](https://www.virustotal.com/gui/file/319a958e9cb4fafd3e5ff4a42325ca66ea881dd032505f4d9d26d3a9b36e3330) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [77.68.112.21](https://www.virustotal.com/gui/ip-address/77.68.112.21) *(Date: 2023-12-22)*
  - [175.45.128.112](https://www.virustotal.com/gui/ip-address/175.45.128.112) *(Date: 2021-05-17)*
  - [202.76.248.243](https://www.virustotal.com/gui/ip-address/202.76.248.243) *(Date: 2019-11-13)*
  - [202.76.250.10](https://www.virustotal.com/gui/ip-address/202.76.250.10) *(Date: 2015-03-30)*
  - [137.222.16.12](https://www.virustotal.com/gui/ip-address/137.222.16.12) *(Date: 2014-04-01)*
- **Subdomains**:
  - [dev.wun.ac.uk](https://www.virustotal.com/gui/domain/dev.wun.ac.uk)
  - [test.wun.ac.uk](https://www.virustotal.com/gui/domain/test.wun.ac.uk)
  - [ss.wun.ac.uk](https://www.virustotal.com/gui/domain/ss.wun.ac.uk)
  - [registration.wun.ac.uk](https://www.virustotal.com/gui/domain/registration.wun.ac.uk)
  - [agm.wun.ac.uk](https://www.virustotal.com/gui/domain/agm.wun.ac.uk)
  - [registration2.wun.ac.uk](https://www.virustotal.com/gui/domain/registration2.wun.ac.uk)
  - [www5.wun.ac.uk](https://www.virustotal.com/gui/domain/www5.wun.ac.uk)
  - [www4.wun.ac.uk](https://www.virustotal.com/gui/domain/www4.wun.ac.uk)
  - [www3.wun.ac.uk](https://www.virustotal.com/gui/domain/www3.wun.ac.uk)
  - [www2.wun.ac.uk](https://www.virustotal.com/gui/domain/www2.wun.ac.uk)
  - [relay.wun.ac.uk](https://www.virustotal.com/gui/domain/relay.wun.ac.uk)
  - [ftp.wun.ac.uk](https://www.virustotal.com/gui/domain/ftp.wun.ac.uk)
  - [lists.wun.ac.uk](https://www.virustotal.com/gui/domain/lists.wun.ac.uk)
  - [subscribe.wun.ac.uk](https://www.virustotal.com/gui/domain/subscribe.wun.ac.uk)
  - [explusultra.wun.ac.uk](https://www.virustotal.com/gui/domain/explusultra.wun.ac.uk)
---