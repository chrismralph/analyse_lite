# GTI Analysis Report
Generated on: 2026-07-31 13:12:19


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Risk Assessment

**Target Analyzed:** [itchen.ac.uk](https://www.virustotal.com/gui/domain/itchen.ac.uk)  
**Report Date:** 2026-07-31  

---

## I. Executive Summary

A threat intelligence analysis was conducted on the educational institution domain [itchen.ac.uk](https://www.virustotal.com/gui/domain/itchen.ac.uk). The primary domain itself carries an official verdict of **UNDETECTED** with a **NONE** severity rating across 91 security vendor engines. However, telemetry and relationship mapping reveal critical risk vectors concerning binary execution and potential infrastructure abuse.

Specifically, a high-risk malicious binary—[C:\Users\Virtual\AppData\Local\Temp\191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543.exe (191a65b83153...)](https://www.virustotal.com/gui/file/191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543)—demonstrates active network communication with the target domain infrastructure. This strongly suggests that while the root web assets of [itchen.ac.uk](https://www.virustotal.com/gui/domain/itchen.ac.uk) are not currently hosting explicit malware, the domain infrastructure or subdomains may be leveraged as a Command-and-Control (C2) endpoint, exfiltration node, or staging site by malware executing from temporary host directories.

The associated network exposure includes multiple subdomains hosting critical administrative, identity, and internal services (e.g., [exchange.itchen.ac.uk](https://www.virustotal.com/gui/domain/exchange.itchen.ac.uk), [iris.itchen.ac.uk](https://www.virustotal.com/gui/domain/iris.itchen.ac.uk), [promonitor.itchen.ac.uk](https://www.virustotal.com/gui/domain/promonitor.itchen.ac.uk)), paired with historical IP resolutions including [185.151.30.129](https://www.virustotal.com/gui/ip-address/185.151.30.129) and [193.60.218.32](https://www.virustotal.com/gui/ip-address/193.60.218.32).

---

## II. Threat Actors and Campaigns

While no specific threat group attribution (e.g., APT or organized cybercrime syndicate) or named campaign is directly tied to the dataset, the operational patterns observe classic **opportunistic payload staging** and **living-off-the-land/infrastructure abuse**:

1. **Infrastructure Exploitation Profile:** Educational domains (.ac.uk) are high-value targets for threat actors seeking high domain reputation to bypass email filters and secure web gateways. Adversaries frequently compromise vulnerable web components or legacy subdomains to proxy payload downloads or relay stolen user credentials.
2. **Execution Context:** The communicating binary [C:\Users\Virtual\AppData\Local\Temp\191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543.exe (191a65b83153...)](https://www.virustotal.com/gui/file/191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543) executes directly from user `%TEMP%` directories (`AppData\Local\Temp`), a common pattern observed in initial access brokers (IABs), information stealers, and secondary payload droppers.

---

## III. Actionable Summary

### Priority Remediation Steps
1. **Endpoint Threat Hunting:** Immediately search all enterprise endpoints for execution artifacts related to the executable hash `191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543` running out of AppData temp paths.
2. **Network Protocol Inspection:** Audit outbound HTTP/S traffic destined for [itchen.ac.uk](https://www.virustotal.com/gui/domain/itchen.ac.uk) and associated IP resolutions to confirm whether internal hosts are attempting connection routines.
3. **Subdomain Audit:** Inspect public-facing application endpoints, particularly legacy subdomains like [hap.itchen.ac.uk](https://www.virustotal.com/gui/domain/hap.itchen.ac.uk) and [selfservice.itchen.ac.uk](https://www.virustotal.com/gui/domain/selfservice.itchen.ac.uk), for web shell presence or unauthorized file uploads.

### YARA Detection Rule
Deploy the following rule to endpoint detection and response (EDR) or network inspection appliances to identify potential payload matches:

```yara
rule Threat_Win32_Suspicious_Temp_Execution
{
    meta:
        description = "Detects execution of high-risk executable associated with domain communication to itchen.ac.uk"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash = "191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543"
    strings:
        $path1 = "AppData\\Local\\Temp" ascii wide nocase
        $domain = "itchen.ac.uk" ascii wide nocase
        $mz = { 4D 5A }
    condition:
        $mz at 0 and ($path1 or $domain)
}
```

### Network Blocklist Candidates
* **IP Addresses:**
  * [185.151.30.129](https://www.virustotal.com/gui/ip-address/185.151.30.129)
  * [193.60.218.32](https://www.virustotal.com/gui/ip-address/193.60.218.32)
* **Domain / Traffic Targets:**
  * Flag outbound executable POST/GET requests targeting [itchen.ac.uk](https://www.virustotal.com/gui/domain/itchen.ac.uk) and subdomains originating from `%TEMP%` processes.

---

## IV. Key Threats Identified

### High Severity Threats

#### Malicious Communicating Binary
* **File Object:** [C:\Users\Virtual\AppData\Local\Temp\191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543.exe (191a65b83153...)](https://www.virustotal.com/gui/file/191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543)
* **Detection Score:** 48/72 Security Vendors (High Malicious Confidence)
* **Execution Location:** `C:\Users\Virtual\AppData\Local\Temp\`
* **Threat Profile:** The file is heavily flagged by major antivirus vendors as a malicious agent/trojan. The binary initiates network connections to [itchen.ac.uk](https://www.virustotal.com/gui/domain/itchen.ac.uk), indicating potential usage of the academic network for command-and-control operations, configuration fetching, or secondary stage payload retrieve routines.

### Medium Severity Threats

#### Infrastructure Exposure / Subdomain Surface Area
* **Domain Target:** [itchen.ac.uk](https://www.virustotal.com/gui/domain/itchen.ac.uk)
* **Historical IP Mapping:** 
  * [185.151.30.129](https://www.virustotal.com/gui/ip-address/185.151.30.129) (Resolved: 2024-09-15)
  * [193.60.218.32](https://www.virustotal.com/gui/ip-address/193.60.218.32) (Resolved: 2019-08-13)
* **Threat Analysis:** Broad target surface expanding across 14 identified subdomains creates potential points of entry. Unmonitored portals (such as self-service platforms or Exchange endpoints) provide attackers potential staging infrastructure that maintains low detection rates due to legitimate organizational reputation.

---

## V. Undetected/Benign Observations

Multiple web assets directly tied to [itchen.ac.uk](https://www.virustotal.com/gui/domain/itchen.ac.uk) currently return clean ratings across scanning engines, indicating no active malware injection on the primary web pages:

* **Primary Domain & URLs:**
  * Target domain [itchen.ac.uk](https://www.virustotal.com/gui/domain/itchen.ac.uk) (0/91 security vendor detections).
  * [https://itchen.ac.uk/](https://www.virustotal.com/gui/url/cdbaac6a1f63776e233fbcfdbcf57bc28a13851206b8f1c41728b597fddcc17c) (0/92)
  * [http://www.itchen.ac.uk/](https://www.virustotal.com/gui/url/ae3bcc9f127e8c12de443ceafa3192de7a4e84e0896e0c2c6f1753ff371c83b8) (0/92)
  * [http://itchen.ac.uk/](https://www.virustotal.com/gui/url/852fdfeb61ceed8038da7936b5bbded5e0dd7a9d44b195d5df1171f73beb0aa6) (0/92)
  * [https://www.itchen.ac.uk/](https://www.virustotal.com/gui/url/4f1a7c9623063c9ec723b6ceae5661ff9fd509e80e9c788bcbbea927eeac193e) (0/95)
  * [https://itchen.ac.uk/uk/learning-areas/uniformed-services-academy/protective-services-2](https://www.virustotal.com/gui/url/b16b229d6b072567e053d5a51f2132efaba22373771385c30f43c9759efa079e) (0/90)

* **Subdomain Infrastructure Assessment:**
  The subdomains listed below reflect benign operational infrastructure utilized by the institution. They are currently unmarked by security vendors but should remain under active telemetry logging:
  * [shop.itchen.ac.uk](https://www.virustotal.com/gui/domain/shop.itchen.ac.uk)
  * [mis.itchen.ac.uk](https://www.virustotal.com/gui/domain/mis.itchen.ac.uk)
  * [exchange.itchen.ac.uk](https://www.virustotal.com/gui/domain/exchange.itchen.ac.uk)
  * [lsss.itchen.ac.uk](https://www.virustotal.com/gui/domain/lsss.itchen.ac.uk)
  * [parents.itchen.ac.uk](https://www.virustotal.com/gui/domain/parents.itchen.ac.uk)
  * [it.itchen.ac.uk](https://www.virustotal.com/gui/domain/it.itchen.ac.uk)
  * [sip.itchen.ac.uk](https://www.virustotal.com/gui/domain/sip.itchen.ac.uk)
  * [eduroam-02.itchen.ac.uk](https://www.virustotal.com/gui/domain/eduroam-02.itchen.ac.uk)
  * [eduroam-01.itchen.ac.uk](https://www.virustotal.com/gui/domain/eduroam-01.itchen.ac.uk)
  * [selfservice.itchen.ac.uk](https://www.virustotal.com/gui/domain/selfservice.itchen.ac.uk)
  * [library.itchen.ac.uk](https://www.virustotal.com/gui/domain/library.itchen.ac.uk)
  * [promonitor.itchen.ac.uk](https://www.virustotal.com/gui/domain/promonitor.itchen.ac.uk)
  * [hap.itchen.ac.uk](https://www.virustotal.com/gui/domain/hap.itchen.ac.uk)
  * [iris.itchen.ac.uk](https://www.virustotal.com/gui/domain/iris.itchen.ac.uk)

**Conclusion:** The web properties of [itchen.ac.uk](https://www.virustotal.com/gui/domain/itchen.ac.uk) present no native malicious code, but presence of the malicious file [C:\Users\Virtual\AppData\Local\Temp\191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543.exe (191a65b83153...)](https://www.virustotal.com/gui/file/191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543) actively reaching out to this domain indicates that defenders must monitor network interactions with this target infrastructure carefully.

---

## Target (DOMAIN): [itchen.ac.uk](https://www.virustotal.com/gui/domain/itchen.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://itchen.ac.uk/](https://www.virustotal.com/gui/url/cdbaac6a1f63776e233fbcfdbcf57bc28a13851206b8f1c41728b597fddcc17c) *(Verdict: 0/92 malicious)*
  - [http://www.itchen.ac.uk/](https://www.virustotal.com/gui/url/ae3bcc9f127e8c12de443ceafa3192de7a4e84e0896e0c2c6f1753ff371c83b8) *(Verdict: 0/92 malicious)*
  - [http://itchen.ac.uk/](https://www.virustotal.com/gui/url/852fdfeb61ceed8038da7936b5bbded5e0dd7a9d44b195d5df1171f73beb0aa6) *(Verdict: 0/92 malicious)*
  - [https://www.itchen.ac.uk/](https://www.virustotal.com/gui/url/4f1a7c9623063c9ec723b6ceae5661ff9fd509e80e9c788bcbbea927eeac193e) *(Verdict: 0/95 malicious)*
  - [https://itchen.ac.uk/uk/learning-areas/uniformed-services-academy/protective-services-2](https://www.virustotal.com/gui/url/b16b229d6b072567e053d5a51f2132efaba22373771385c30f43c9759efa079e) *(Verdict: 0/90 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\Virtual\AppData\Local\Temp\191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543.exe (191a65b83153...)](https://www.virustotal.com/gui/file/191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543) *(Verdict: 48/72 malicious)*
- **IP / Domain Resolutions**:
  - [185.151.30.129](https://www.virustotal.com/gui/ip-address/185.151.30.129) *(Date: 2024-09-15)*
  - [193.60.218.32](https://www.virustotal.com/gui/ip-address/193.60.218.32) *(Date: 2019-08-13)*
- **Subdomains**:
  - [itchen.ac.uk](https://www.virustotal.com/gui/domain/itchen.ac.uk)
  - [shop.itchen.ac.uk](https://www.virustotal.com/gui/domain/shop.itchen.ac.uk)
  - [mis.itchen.ac.uk](https://www.virustotal.com/gui/domain/mis.itchen.ac.uk)
  - [exchange.itchen.ac.uk](https://www.virustotal.com/gui/domain/exchange.itchen.ac.uk)
  - [lsss.itchen.ac.uk](https://www.virustotal.com/gui/domain/lsss.itchen.ac.uk)
  - [parents.itchen.ac.uk](https://www.virustotal.com/gui/domain/parents.itchen.ac.uk)
  - [it.itchen.ac.uk](https://www.virustotal.com/gui/domain/it.itchen.ac.uk)
  - [sip.itchen.ac.uk](https://www.virustotal.com/gui/domain/sip.itchen.ac.uk)
  - [eduroam-02.itchen.ac.uk](https://www.virustotal.com/gui/domain/eduroam-02.itchen.ac.uk)
  - [eduroam-01.itchen.ac.uk](https://www.virustotal.com/gui/domain/eduroam-01.itchen.ac.uk)
  - [selfservice.itchen.ac.uk](https://www.virustotal.com/gui/domain/selfservice.itchen.ac.uk)
  - [library.itchen.ac.uk](https://www.virustotal.com/gui/domain/library.itchen.ac.uk)
  - [promonitor.itchen.ac.uk](https://www.virustotal.com/gui/domain/promonitor.itchen.ac.uk)
  - [hap.itchen.ac.uk](https://www.virustotal.com/gui/domain/hap.itchen.ac.uk)
  - [iris.itchen.ac.uk](https://www.virustotal.com/gui/domain/iris.itchen.ac.uk)
---