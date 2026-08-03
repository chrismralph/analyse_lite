# GTI Analysis Report
Generated on: 2026-07-31 13:23:13


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Infrastructure Analysis

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence evaluation of the domain **[newbold.ac.uk](https://www.virustotal.com/gui/domain/newbold.ac.uk)** and its associated digital infrastructure based on aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI). 

Overall, the primary domain **[newbold.ac.uk](https://www.virustotal.com/gui/domain/newbold.ac.uk)** exhibits an **UNDETECTED** security posture with a severity rating of **NONE**, based on consensus scanning from 91 security vendors. The domain's web infrastructure resides behind Cloudflare's content delivery and mitigation network (resolving to IPs **[172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1)**, **[104.21.74.145](https://www.virustotal.com/gui/ip-address/104.21.74.145)**, and **[172.67.159.95](https://www.virustotal.com/gui/ip-address/172.67.159.95)**). 

While the overarching platform displays a low-risk profile, localized telemetry revealed a single security engine flag (1/88 malicious) against the root HTTPS endpoint **[https://newbold.ac.uk/](https://www.virustotal.com/gui/url/dffd402dc245c10b98f5f7f3726d8762d096d3b618136b9e9da4df470f5eaa6e)**. This isolation strongly suggests a false positive or minor heuristic web-reputation flagging rather than an active, systemic compromise. The infrastructure heavily utilizes WordPress CMS elements (e.g., theme assets located under `/wp-content/themes/newbold-college/`), which inherently presents an expanded attack surface requiring routine patch management and auditing. Subdomain enumerations reveal exposure of sensitive administrative, internal domain controller, and mail relay services that warrant security hardening to mitigate potential unauthorized reconnaissance.

---

## II. Threat Actors and Campaigns

Based on current telemetry and GTI intelligence, **no specific Advanced Persistent Threat (APT) groups, threat actors, or named malware campaigns** have been explicitly attributed to **[newbold.ac.uk](https://www.virustotal.com/gui/domain/newbold.ac.uk)** or its infrastructure.

### Threat Context & Vulnerability Landscape Analysis
Although no active adversary attribution exists in the current dataset, academic infrastructure of this type typically attracts specific threat vector profiles:
1. **CMS/WordPress Exploitation**: Given the host's utilization of custom WordPress themes (referencing scripts such as **[https://newbold.ac.uk/wp-content/themes/newbold-college/dist/js/all.js](https://www.virustotal.com/gui/url/82adecbb5159189a48921624f3965a38077167dde046b96abba1fac90ac2efa1)**), unpatched plugins or vulnerable theme assets represent the primary vector for automated web-shell deployment, opportunistic defacement, and drive-by-download hosting.
2. **Internal Infrastructure Reconnaissance**: Subdomain structures revealing internal assets such as **[nb-dc02.newbold.ac.uk](https://www.virustotal.com/gui/domain/nb-dc02.newbold.ac.uk)** (Domain Controller nomenclature) and management servers like **[server1.newbold.ac.uk](https://www.virustotal.com/gui/domain/server1.newbold.ac.uk)** can serve as intelligence targets for threat actors conducting initial external network mapping and targeted spear-phishing campaigns.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Validate Root URL Flagging**: Perform an internal site integrity and file inspection on **[https://newbold.ac.uk/](https://www.virustotal.com/gui/url/dffd402dc245c10b98f5f7f3726d8762d096d3b618136b9e9da4df470f5eaa6e)** to confirm that the single vendor detection (1/88) is a false positive. Submit a FP re-categorization request to the detecting vendor.
2. **Subdomain Hardening & DNS Cleanup**: Restrict external visibility of internal operational subdomains such as **[nb-dc02.newbold.ac.uk](https://www.virustotal.com/gui/domain/nb-dc02.newbold.ac.uk)**, **[srv.newbold.ac.uk](https://www.virustotal.com/gui/domain/srv.newbold.ac.uk)**, and **[server1.newbold.ac.uk](https://www.virustotal.com/gui/domain/server1.newbold.ac.uk)** via split-horizon DNS to prevent external footprinting.
3. **Mail Relay & Infrastructure Auditing**: Verify SPF, DKIM, and DMARC enforcement across mail servers (**[mx0.newbold.ac.uk](https://www.virustotal.com/gui/domain/mx0.newbold.ac.uk)**, **[mx02.newbold.ac.uk](https://www.virustotal.com/gui/domain/mx02.newbold.ac.uk)**, **[mailrelay.newbold.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.newbold.ac.uk)**, and **[smtpmail.newbold.ac.uk](https://www.virustotal.com/gui/domain/smtpmail.newbold.ac.uk)**) to prevent domain spoofing.
4. **Content Management System (CMS) Security**: Continuously audit all scripts hosted under the WordPress theme path, including **[https://newbold.ac.uk/wp-content/themes/newbold-college/dist/js/datepicker.js](https://www.virustotal.com/gui/url/60c1e67671f0602f580b0f36e91720d2648ee03dc6686bd78d33eb85fbe8faa0)** and **[https://newbold.ac.uk/wp-content/themes/newbold-college/dist/js/datepicker.en.js](https://www.virustotal.com/gui/url/57935bfc2f2ecff4006c3dc3b76e8b2f8429986165c9e73b4c98f31046ece874)**, ensuring integrity monitoring (FIM) is enabled.

### YARA Detection Rule
The following YARA rule is drafted to detect common malicious obfuscation and web shell patterns frequently targeted at WordPress site assets (such as custom theme scripts):

```yara
rule Generic_WordPress_Obfuscated_Script {
    meta:
        description = "Detects obfuscated JavaScript and PHP web shell patterns in CMS environments"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Risk Assessment - newbold.ac.uk"
    strings:
        $eval_b64 = "eval(base64_decode(" ascii wide
        $php_shell = "shell_exec(" ascii wide
        $passthru = "passthru(" ascii wide
        $system_exec = "system(" ascii wide
        $js_packer = "eval(function(p,a,c,k,e,r)" ascii wide
        $c2_connect = "fsockopen(" ascii wide
    condition:
        any of ($eval_b64, $php_shell, $passthru, $system_exec, $js_packer, $c2_connect)
}
```

### Network Blocklist / Monitoring Candidates
The following network IPs and domains should be monitored or reviewed for access control (historical vs. active proxy IPs):

*   **Active Proxy Infrastructure (Cloudflare - Monitor/Verify)**:
    *   **[172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1)**
    *   **[104.21.74.145](https://www.virustotal.com/gui/ip-address/104.21.74.145)**
    *   **[172.67.159.95](https://www.virustotal.com/gui/ip-address/172.67.159.95)**
*   **Historical Resolution IPs (Audit for legacy connections)**:
    *   **[185.219.236.39](https://www.virustotal.com/gui/ip-address/185.219.236.39)**
    *   **[69.90.144.234](https://www.virustotal.com/gui/ip-address/69.90.144.234)**
    *   **[77.104.128.74](https://www.virustotal.com/gui/ip-address/77.104.128.74)**
    *   **[52.209.137.158](https://www.virustotal.com/gui/ip-address/52.209.137.158)**
    *   **[85.233.162.44](https://www.virustotal.com/gui/ip-address/85.233.162.44)**
    *   **[83.244.216.141](https://www.virustotal.com/gui/ip-address/83.244.216.141)**
    *   **[83.244.216.140](https://www.virustotal.com/gui/ip-address/83.244.216.140)**
*   **Flagged Endpoint for Monitoring**:
    *   **[https://newbold.ac.uk/](https://www.virustotal.com/gui/url/dffd402dc245c10b98f5f7f3726d8762d096d3b618136b9e9da4df470f5eaa6e)**

---

## IV. Key Threats Identified

A granular categorization of identified items by severity level indicates minimal active malicious threat, with findings primarily categorized under Low and Informational operational risks.

```
       +-------------------------------------------------------+
       |             SEVERITY BREAKDOWN MATRIX                 |
       +-------------------------------------------------------+
       | High / Critical Severity : 0 Identified               |
       | Medium Severity          : 0 Identified               |
       | Low Severity             : 1 URL Endpoint Flagged     |
       | Informational            : 15 Subdomains / IPs / URLs |
       +-------------------------------------------------------+
```

### 1. High / Critical Severity Threats
*   *No malicious binaries, malware samples, or confirmed C2 infrastructure were detected in the telemetry.*

### 2. Medium Severity Threats
*   *No active medium-severity threats identified.*

### 3. Low Severity Threats
*   **[https://newbold.ac.uk/](https://www.virustotal.com/gui/url/dffd402dc245c10b98f5f7f3726d8762d096d3b618136b9e9da4df470f5eaa6e)**
    *   **Verdict**: 1/88 Security Vendors Flagged Malicious.
    *   **Impact**: Low. A single vendor detection out of 88 indicates a probable false positive or anomalous heuristic rating triggered by specific web page content, scripts, or SSL certificate changes.
    *   **Recommendation**: Perform static code analysis on the main homepage landing code and clear security vendor reputation caches.

---

## V. Undetected/Benign Observations

Analysis of associated subdomains, web resources, and IP infrastructure confirms normal academic IT operation across the majority of endpoints.

### 1. Web Endpoints and Application JavaScript Assets
The following endpoints were scanned and confirmed **UNDETECTED / Clean**:
*   **[https://www.newbold.ac.uk/](https://www.virustotal.com/gui/url/2a716ea1d5856beb00917c13d47372494e866655337621298bd35df2ef2e85ae)** (0/95 vendors)
*   **[http://www.newbold.ac.uk/](https://www.virustotal.com/gui/url/67f9ce702393407ef147bbf16a6889b5d4d07cd467be0e0a86eead0ce1aaa9fb)** (0/98 vendors)
*   **[https://bookings.newbold.ac.uk/](https://www.virustotal.com/gui/url/4b890972992c45c1aff40c4583733351ec48fa2b670756066ef3e84528d3d7fd)** (0/97 vendors)
*   **[http://newbold.ac.uk/](https://www.virustotal.com/gui/url/8ebaaecfa7872324d741b738c7b7e9a7b94c2c63168a915776244d441d094854)** (0/96 vendors)
*   **[https://newbold.ac.uk/wp-content/themes/newbold-college/dist/js/all.js](https://www.virustotal.com/gui/url/82adecbb5159189a48921624f3965a38077167dde046b96abba1fac90ac2efa1)** (0/94 vendors) - Primary combined theme logic script.
*   **[https://newbold.ac.uk/wp-content/themes/newbold-college/dist/js/datepicker.js](https://www.virustotal.com/gui/url/60c1e67671f0602f580b0f36e91720d2648ee03dc6686bd78d33eb85fbe8faa0)** (0/94 vendors) - UI component script.
*   **[https://newbold.ac.uk/wp-content/themes/newbold-college/dist/js/datepicker.en.js](https://www.virustotal.com/gui/url/57935bfc2f2ecff4006c3dc3b76e8b2f8429986165c9e73b4c98f31046ece874)** (0/96 vendors) - Localization component script.

### 2. Subdomain Infrastructure Analysis
The recorded subdomains demonstrate typical organizational IT services:
*   **Booking and Portals**: **[bookings.newbold.ac.uk](https://www.virustotal.com/gui/domain/bookings.newbold.ac.uk)**, **[bkg.newbold.ac.uk](https://www.virustotal.com/gui/domain/bkg.newbold.ac.uk)**
*   **Marketing & Displays**: **[marketing.newbold.ac.uk](https://www.virustotal.com/gui/domain/marketing.newbold.ac.uk)**, **[displays.newbold.ac.uk](https://www.virustotal.com/gui/domain/displays.newbold.ac.uk)**
*   **Mail Infrastructure**: **[mail8.newbold.ac.uk](https://www.virustotal.com/gui/domain/mail8.newbold.ac.uk)**, **[smtpmail.newbold.ac.uk](https://www.virustotal.com/gui/domain/smtpmail.newbold.ac.uk)**, **[mx02.newbold.ac.uk](https://www.virustotal.com/gui/domain/mx02.newbold.ac.uk)**, **[mx0.newbold.ac.uk](https://www.virustotal.com/gui/domain/mx0.newbold.ac.uk)**, **[mailrelay.newbold.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.newbold.ac.uk)**
*   **Internal Core Infrastructure**: **[server1.newbold.ac.uk](https://www.virustotal.com/gui/domain/server1.newbold.ac.uk)**, **[nb-dc02.newbold.ac.uk](https://www.virustotal.com/gui/domain/nb-dc02.newbold.ac.uk)**, **[ws.newbold.ac.uk](https://www.virustotal.com/gui/domain/ws.newbold.ac.uk)**, **[srv.newbold.ac.uk](https://www.virustotal.com/gui/domain/srv.newbold.ac.uk)**, **[m.newbold.ac.uk](https://www.virustotal.com/gui/domain/m.newbold.ac.uk)**

**Conclusion**: The domain **[newbold.ac.uk](https://www.virustotal.com/gui/domain/newbold.ac.uk)** shows no signs of active compromise. Maintenance of web-application patching regimes and implementation of tight access controls on administrative subdomains will maintain this favorable security posture.

---

## Target (DOMAIN): [newbold.ac.uk](https://www.virustotal.com/gui/domain/newbold.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://newbold.ac.uk/](https://www.virustotal.com/gui/url/dffd402dc245c10b98f5f7f3726d8762d096d3b618136b9e9da4df470f5eaa6e) *(Verdict: 1/88 malicious)*
  - [https://www.newbold.ac.uk/](https://www.virustotal.com/gui/url/2a716ea1d5856beb00917c13d47372494e866655337621298bd35df2ef2e85ae) *(Verdict: 0/95 malicious)*
  - [http://www.newbold.ac.uk/](https://www.virustotal.com/gui/url/67f9ce702393407ef147bbf16a6889b5d4d07cd467be0e0a86eead0ce1aaa9fb) *(Verdict: 0/98 malicious)*
  - [https://bookings.newbold.ac.uk/](https://www.virustotal.com/gui/url/4b890972992c45c1aff40c4583733351ec48fa2b670756066ef3e84528d3d7fd) *(Verdict: 0/97 malicious)*
  - [http://newbold.ac.uk/](https://www.virustotal.com/gui/url/8ebaaecfa7872324d741b738c7b7e9a7b94c2c63168a915776244d441d094854) *(Verdict: 0/96 malicious)*
  - [https://newbold.ac.uk/wp-content/themes/newbold-college/dist/js/all.js](https://www.virustotal.com/gui/url/82adecbb5159189a48921624f3965a38077167dde046b96abba1fac90ac2efa1) *(Verdict: 0/94 malicious)*
  - [https://newbold.ac.uk/wp-content/themes/newbold-college/dist/js/datepicker.js](https://www.virustotal.com/gui/url/60c1e67671f0602f580b0f36e91720d2648ee03dc6686bd78d33eb85fbe8faa0) *(Verdict: 0/94 malicious)*
  - [https://newbold.ac.uk/wp-content/themes/newbold-college/dist/js/datepicker.en.js](https://www.virustotal.com/gui/url/57935bfc2f2ecff4006c3dc3b76e8b2f8429986165c9e73b4c98f31046ece874) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1) *(Date: 2022-10-04)*
  - [104.21.74.145](https://www.virustotal.com/gui/ip-address/104.21.74.145) *(Date: 2022-08-23)*
  - [172.67.159.95](https://www.virustotal.com/gui/ip-address/172.67.159.95) *(Date: 2022-08-23)*
  - [185.219.236.39](https://www.virustotal.com/gui/ip-address/185.219.236.39) *(Date: 2020-02-20)*
  - [69.90.144.234](https://www.virustotal.com/gui/ip-address/69.90.144.234) *(Date: 2019-12-01)*
  - [77.104.128.74](https://www.virustotal.com/gui/ip-address/77.104.128.74) *(Date: 2019-11-26)*
  - [52.209.137.158](https://www.virustotal.com/gui/ip-address/52.209.137.158) *(Date: 2016-11-16)*
  - [85.233.162.44](https://www.virustotal.com/gui/ip-address/85.233.162.44) *(Date: 2016-08-04)*
  - [83.244.216.141](https://www.virustotal.com/gui/ip-address/83.244.216.141) *(Date: 2015-06-24)*
  - [83.244.216.140](https://www.virustotal.com/gui/ip-address/83.244.216.140) *(Date: 2015-02-16)*
- **Subdomains**:
  - [bookings.newbold.ac.uk](https://www.virustotal.com/gui/domain/bookings.newbold.ac.uk)
  - [bkg.newbold.ac.uk](https://www.virustotal.com/gui/domain/bkg.newbold.ac.uk)
  - [displays.newbold.ac.uk](https://www.virustotal.com/gui/domain/displays.newbold.ac.uk)
  - [newbold.ac.uk](https://www.virustotal.com/gui/domain/newbold.ac.uk)
  - [mail8.newbold.ac.uk](https://www.virustotal.com/gui/domain/mail8.newbold.ac.uk)
  - [server1.newbold.ac.uk](https://www.virustotal.com/gui/domain/server1.newbold.ac.uk)
  - [smtpmail.newbold.ac.uk](https://www.virustotal.com/gui/domain/smtpmail.newbold.ac.uk)
  - [mx02.newbold.ac.uk](https://www.virustotal.com/gui/domain/mx02.newbold.ac.uk)
  - [nb-dc02.newbold.ac.uk](https://www.virustotal.com/gui/domain/nb-dc02.newbold.ac.uk)
  - [marketing.newbold.ac.uk](https://www.virustotal.com/gui/domain/marketing.newbold.ac.uk)
  - [ws.newbold.ac.uk](https://www.virustotal.com/gui/domain/ws.newbold.ac.uk)
  - [mailrelay.newbold.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.newbold.ac.uk)
  - [mx0.newbold.ac.uk](https://www.virustotal.com/gui/domain/mx0.newbold.ac.uk)
  - [srv.newbold.ac.uk](https://www.virustotal.com/gui/domain/srv.newbold.ac.uk)
  - [m.newbold.ac.uk](https://www.virustotal.com/gui/domain/m.newbold.ac.uk)
---