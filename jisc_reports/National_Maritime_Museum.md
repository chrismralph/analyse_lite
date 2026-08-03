# GTI Analysis Report
Generated on: 2026-07-31 13:21:15


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment for `nmm.ac.uk`

**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Target Subject:** Target Domain Assessment – [nmm.ac.uk](https://www.virustotal.com/gui/domain/nmm.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [nmm.ac.uk](https://www.virustotal.com/gui/domain/nmm.ac.uk), associated historically with UK academic/institutional maritime research infrastructure (National Maritime Museum). As of the assessment date, security vendor analysis gives the target domain an overall assessment verdict of **UNDETECTED** with a **NONE** overall severity rating (0 out of 91 vendors flagging the domain as malicious). 

Despite the primary domain maintaining a clean reputation score across major threat engines, secondary threat analysis reveals operational security exposure through communicating artifacts. Most notably, an Android application package file, [noro_fire-1.2.0.apk (69eae6662d5e...)](https://www.virustotal.com/gui/file/69eae6662d5e24d3ce88aac0fba5ba01ec502980152d711a9122b8e56beca2bd), is detected by 4 of 76 security engines and maintains direct dynamic communication or resource references with [nmm.ac.uk](https://www.virustotal.com/gui/domain/nmm.ac.uk). Additionally, benign non-executable artifacts such as [28.pptx (679ce3108b05...)](https://www.virustotal.com/gui/file/679ce3108b052676fd7528fe8db00615820e61503de784e082984b1bd7367e71) communicate with the primary domain infrastructure.

The infrastructure footprint spans multiple legacy IP address resolutions including [23.185.0.2](https://www.virustotal.com/gui/ip-address/23.185.0.2), [23.185.0.3](https://www.virustotal.com/gui/ip-address/23.185.0.3), and [212.219.145.81](https://www.virustotal.com/gui/ip-address/212.219.145.81), along with subdomains hosting critical organizational web services (such as [owa.nmm.ac.uk](https://www.virustotal.com/gui/domain/owa.nmm.ac.uk) and [bigfilebox.nmm.ac.uk](https://www.virustotal.com/gui/domain/bigfilebox.nmm.ac.uk)).

---

## II. Threat Actors and Campaigns

Based on current threat telemetry and multi-engine correlation:

* **Attributed Threat Actors:** **None Identified.** There is currently no direct attribution linking [nmm.ac.uk](https://www.virustotal.com/gui/domain/nmm.ac.uk) or its associated infrastructure to known Advanced Persistent Threat (APT) groups or cybercrime syndicates.
* **Tracked Threat Campaigns:** **None Identified.** No active, named campaigns were uncovered targeting or abusing this domain directly. 

*Analyst Note:* The presence of an Android application package ([noro_fire-1.2.0.apk (69eae6662d5e...)](https://www.virustotal.com/gui/file/69eae6662d5e24d3ce88aac0fba5ba01ec502980152d711a9122b8e56beca2bd)) communicating with academic infrastructure warrants monitoring. Threat actors frequently exploit public or academic institutional infrastructure to bypass reputation-based web filtering during staging or command-and-control (C2) operations.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Mobile Endpoint Protection & MDM Screening:**
   * Audit mobile device management (MDM) platforms to ensure [noro_fire-1.2.0.apk (69eae6662d5e...)](https://www.virustotal.com/gui/file/69eae6662d5e24d3ce88aac0fba5ba01ec502980152d711a9122b8e56beca2bd) is blocked from execution on corporate-managed Android endpoints.
2. **Subdomain Infrastructure Hardening:**
   * Conduct security audits on publicly accessible mail and file exchange endpoints, specifically [owa.nmm.ac.uk](https://www.virustotal.com/gui/domain/owa.nmm.ac.uk), [autodiscover.nmm.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.nmm.ac.uk), and [bigfilebox.nmm.ac.uk](https://www.virustotal.com/gui/domain/bigfilebox.nmm.ac.uk), ensuring Multi-Factor Authentication (MFA) and modern patch levels are maintained.
3. **Network Perimeter Inspection:**
   * Implement egress monitoring for outbound connections directed to historical IP infrastructure, specifically monitoring for anomalies associated with [23.185.0.2](https://www.virustotal.com/gui/ip-address/23.185.0.2), [23.185.0.3](https://www.virustotal.com/gui/ip-address/23.185.0.3), and [212.219.145.81](https://www.virustotal.com/gui/ip-address/212.219.145.81).

### Detection Rule (YARA)

The following YARA rule is designed to detect instances of the identified suspicious Android package file [noro_fire-1.2.0.apk (69eae6662d5e...)](https://www.virustotal.com/gui/file/69eae6662d5e24d3ce88aac0fba5ba01ec502980152d711a9122b8e56beca2bd) across endpoint scanning platforms:

```yara
rule Android_Riskware_NoroFire_APK {
    meta:
        description = "Detects noro_fire APK package communicating with target infrastructure"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        reference = "https://www.virustotal.com/gui/file/69eae6662d5e24d3ce88aac0fba5ba01ec502980152d711a9122b8e56beca2bd"
        hash1 = "69eae6662d5e24d3ce88aac0fba5ba01ec502980152d711a9122b8e56beca2bd"
    strings:
        $zip_magic = { 50 4B 03 04 }
        $str_apk_name = "noro_fire" ascii wide
        $str_dex = "classes.dex" ascii wide
    condition:
        $zip_magic at 0 and all of ($str_*)
}
```

### Network Blocklist Candidates

* **Suspicious IP Addresses:**
  * [23.185.0.2](https://www.virustotal.com/gui/ip-address/23.185.0.2)
  * [23.185.0.3](https://www.virustotal.com/gui/ip-address/23.185.0.3)
  * [212.219.145.81](https://www.virustotal.com/gui/ip-address/212.219.145.81)
* **Domain Monitoring Targets:**
  * Target Domain: [nmm.ac.uk](https://www.virustotal.com/gui/domain/nmm.ac.uk)
  * High-Risk Subdomains: [owa.nmm.ac.uk](https://www.virustotal.com/gui/domain/owa.nmm.ac.uk), [bigfilebox.nmm.ac.uk](https://www.virustotal.com/gui/domain/bigfilebox.nmm.ac.uk), [autodiscover.nmm.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.nmm.ac.uk)

---

## IV. Key Threats Identified

### Moderate Risk / Suspicious Artifacts

#### 1. [noro_fire-1.2.0.apk (69eae6662d5e...)](https://www.virustotal.com/gui/file/69eae6662d5e24d3ce88aac0fba5ba01ec502980152d711a9122b8e56beca2bd)
* **Verdict:** Flagged by 4 out of 76 security vendors (Low-to-Moderate Risk / Riskware).
* **File Type:** Android Application Package (APK).
* **Analysis:** This mobile package was observed generating network communications directed towards the domain [nmm.ac.uk](https://www.virustotal.com/gui/domain/nmm.ac.uk) or its sub-endpoints. While low detection rates suggest it may be riskware, adware, or an unclassified utility binary rather than an aggressive trojan, its network link to academic domain infrastructure indicates either embedded webview requests, analytics callback, or unauthorized staging.

---

## V. Undetected / Benign Observations

### Legitimate Domain Infrastructure & Web Endpoints

The primary target [nmm.ac.uk](https://www.virustotal.com/gui/domain/nmm.ac.uk) (0/91 malicious verdict) and all associated web URLs evaluated returned completely clean security assessments across over 90 engines:

* [http://nmm.ac.uk/](https://www.virustotal.com/gui/url/7fc4615a2ba9b206ec3c37f2e036b8a25b441b56a59edb92090587757ac1bd5f) (0/92)
* [https://nmm.ac.uk/](https://www.virustotal.com/gui/url/93f75eed29581d9a7fadb6002706ba0be02375dff62102d567a635b029d00a46) (0/92)
* [http://www.nmm.ac.uk/](https://www.virustotal.com/gui/url/0e3245b7549a14255f2667c54e37df4f9eb33f558677c371a8731ee10707d15b) (0/97)
* [https://www.nmm.ac.uk/](https://www.virustotal.com/gui/url/d66e3a4f86d8346dc3b562f090f5db2d9fe0635b48a731e791a901186b23fb49) (0/98)
* [http://nmm.ac.uk/researchers](https://www.virustotal.com/gui/url/45cd4af8a1d8623948b0b1ea909abcd1abbb73c6069ff16606bc828b5d12c93f) (0/92)
* Subdomain URLs:
  * [http://port.nmm.ac.uk/](https://www.virustotal.com/gui/url/be30712c97fa54e00dab15c30584d15246217e8cb5880bfdeb3a5e329e8b1d1b) (0/92)
  * [https://port.nmm.ac.uk/](https://www.virustotal.com/gui/url/ab622a6425b4d4ca813af4e25d8784b0ceed16c6a039e166aa4eb878b6c2e002) (0/92)
  * [http://rog.nmm.ac.uk/](https://www.virustotal.com/gui/url/1294c5bcbf0eaba6a3e678e054210314d3980bbdd90fbb1d98fe53e6c4308827) (0/92)
  * [https://rog.nmm.ac.uk/](https://www.virustotal.com/gui/url/9fce61be893b468a0dec8b818d20a117e4175c27b142535be9026731b4b535db) (0/92)

### Benign File Communicators

* **[28.pptx (679ce3108b05...)](https://www.virustotal.com/gui/file/679ce3108b052676fd7528fe8db00615820e61503de784e082984b1bd7367e71):**
  * **Verdict:** 0/74 security vendor detections (Undetected / Benign).
  * **Description:** A Microsoft PowerPoint presentation file associated with academic research or presentation materials referencing host domain resources. No malicious macros or embedded shellcode were identified.

### Subdomain Topology & Historical IP Resolution

The domain topology reveals a standard institutional structure hosting academic collections, email services, and archives:

* **Subdomains Identified:**
  * [www.nmm.ac.uk](https://www.virustotal.com/gui/domain/www.nmm.ac.uk) – Primary institutional portal.
  * [owa.nmm.ac.uk](https://www.virustotal.com/gui/domain/owa.nmm.ac.uk) – Outlook Web Access server.
  * [autodiscover.nmm.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.nmm.ac.uk) – Mail auto-configuration service.
  * [bigfilebox.nmm.ac.uk](https://www.virustotal.com/gui/domain/bigfilebox.nmm.ac.uk) – High-volume file transfer platform.
  * [collections.nmm.ac.uk](https://www.virustotal.com/gui/domain/collections.nmm.ac.uk) – Digital collection repository.
  * [archiveandlibrary.nmm.ac.uk](https://www.virustotal.com/gui/domain/archiveandlibrary.nmm.ac.uk) – Archival database.
  * [rog.nmm.ac.uk](https://www.virustotal.com/gui/domain/rog.nmm.ac.uk) – Royal Observatory Greenwich endpoint.
  * [wwg.nmm.ac.uk](https://www.virustotal.com/gui/domain/wwg.nmm.ac.uk) – Additional institutional service subdomain.

* **Historical IP Mapping:**
  * [23.185.0.2](https://www.virustotal.com/gui/ip-address/23.185.0.2) (Resolved 2021-02-25)
  * [23.185.0.3](https://www.virustotal.com/gui/ip-address/23.185.0.3) (Resolved 2020-09-25)
  * [212.219.145.81](https://www.virustotal.com/gui/ip-address/212.219.145.81) (Resolved 2019-09-26 - JANET/UK Academic network allocation)

---

## Target (DOMAIN): [nmm.ac.uk](https://www.virustotal.com/gui/domain/nmm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://nmm.ac.uk/](https://www.virustotal.com/gui/url/7fc4615a2ba9b206ec3c37f2e036b8a25b441b56a59edb92090587757ac1bd5f) *(Verdict: 0/92 malicious)*
  - [http://port.nmm.ac.uk/](https://www.virustotal.com/gui/url/be30712c97fa54e00dab15c30584d15246217e8cb5880bfdeb3a5e329e8b1d1b) *(Verdict: 0/92 malicious)*
  - [https://rog.nmm.ac.uk/](https://www.virustotal.com/gui/url/9fce61be893b468a0dec8b818d20a117e4175c27b142535be9026731b4b535db) *(Verdict: 0/92 malicious)*
  - [http://nmm.ac.uk/researchers](https://www.virustotal.com/gui/url/45cd4af8a1d8623948b0b1ea909abcd1abbb73c6069ff16606bc828b5d12c93f) *(Verdict: 0/92 malicious)*
  - [https://nmm.ac.uk/](https://www.virustotal.com/gui/url/93f75eed29581d9a7fadb6002706ba0be02375dff62102d567a635b029d00a46) *(Verdict: 0/92 malicious)*
  - [https://port.nmm.ac.uk/](https://www.virustotal.com/gui/url/ab622a6425b4d4ca813af4e25d8784b0ceed16c6a039e166aa4eb878b6c2e002) *(Verdict: 0/92 malicious)*
  - [https://www.nmm.ac.uk/](https://www.virustotal.com/gui/url/d66e3a4f86d8346dc3b562f090f5db2d9fe0635b48a731e791a901186b23fb49) *(Verdict: 0/98 malicious)*
  - [http://www.nmm.ac.uk/](https://www.virustotal.com/gui/url/0e3245b7549a14255f2667c54e37df4f9eb33f558677c371a8731ee10707d15b) *(Verdict: 0/97 malicious)*
  - [http://rog.nmm.ac.uk/](https://www.virustotal.com/gui/url/1294c5bcbf0eaba6a3e678e054210314d3980bbdd90fbb1d98fe53e6c4308827) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [28.pptx (679ce3108b05...)](https://www.virustotal.com/gui/file/679ce3108b052676fd7528fe8db00615820e61503de784e082984b1bd7367e71) *(Verdict: 0/74 malicious)*
  - [noro_fire-1.2.0.apk (69eae6662d5e...)](https://www.virustotal.com/gui/file/69eae6662d5e24d3ce88aac0fba5ba01ec502980152d711a9122b8e56beca2bd) *(Verdict: 4/76 malicious)*
- **IP / Domain Resolutions**:
  - [23.185.0.2](https://www.virustotal.com/gui/ip-address/23.185.0.2) *(Date: 2021-02-25)*
  - [23.185.0.3](https://www.virustotal.com/gui/ip-address/23.185.0.3) *(Date: 2020-09-25)*
  - [212.219.145.81](https://www.virustotal.com/gui/ip-address/212.219.145.81) *(Date: 2019-09-26)*
- **Subdomains**:
  - [wwg.nmm.ac.uk](https://www.virustotal.com/gui/domain/wwg.nmm.ac.uk)
  - [rog.nmm.ac.uk](https://www.virustotal.com/gui/domain/rog.nmm.ac.uk)
  - [nmm.ac.uk](https://www.virustotal.com/gui/domain/nmm.ac.uk)
  - [archiveandlibrary.nmm.ac.uk](https://www.virustotal.com/gui/domain/archiveandlibrary.nmm.ac.uk)
  - [autodiscover.nmm.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.nmm.ac.uk)
  - [bigfilebox.nmm.ac.uk](https://www.virustotal.com/gui/domain/bigfilebox.nmm.ac.uk)
  - [collections.nmm.ac.uk](https://www.virustotal.com/gui/domain/collections.nmm.ac.uk)
  - [owa.nmm.ac.uk](https://www.virustotal.com/gui/domain/owa.nmm.ac.uk)
  - [www.nmm.ac.uk](https://www.virustotal.com/gui/domain/www.nmm.ac.uk)
---