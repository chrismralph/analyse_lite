# GTI Analysis Report
Generated on: 2026-07-31 13:00:29


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Date of Report:** July 31, 2026  
**Source Data:** GTI / VirusTotal Aggregated Intelligence  

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence evaluation based on recent telemetry gathered on three primary higher education institutional domains: [cdd.ac.uk](https://www.virustotal.com/gui/domain/cdd.ac.uk), [lamda.ac.uk](https://www.virustotal.com/gui/domain/lamda.ac.uk), and [lcds.ac.uk](https://www.virustotal.com/gui/domain/lcds.ac.uk).

Across all targeted web assets and associated infrastructure, multi-engine scanning across 91 to 97 security vendors yielded a **0% detection rate** (**Verdict: UNDETECTED**, **Severity: NONE**). No malicious payloads, active Command and Control (C2) channels, or malicious URL redirections were identified within the evaluated dataset.

### Overview of Trends and Strategic Findings:
1. **Pristine Threat Reputation:** All three organizational apex domains—[cdd.ac.uk](https://www.virustotal.com/gui/domain/cdd.ac.uk), [lamda.ac.uk](https://www.virustotal.com/gui/domain/lamda.ac.uk), and [lcds.ac.uk](https://www.virustotal.com/gui/domain/lcds.ac.uk)—maintain clean security records with zero engine detections.
2. **Exposed Operational Surface:** Multiple administrative, remote management, and identity infrastructure endpoints are publicly exposed via DNS subdomains, including authentication identity providers ([idp.cdd.ac.uk](https://www.virustotal.com/gui/domain/idp.cdd.ac.uk)), content management portals ([http://cdd.ac.uk/wp-login.php](https://www.virustotal.com/gui/url/86cc45a2b508edd47ade89d14b2e43c5c4438fb093b5a4b55209c468e3e20525)), learning systems ([lcdsmoodle.lcds.ac.uk](https://www.virustotal.com/gui/domain/lcdsmoodle.lcds.ac.uk)), remote desktop instances ([remote.cdd.ac.uk](https://www.virustotal.com/gui/domain/remote.cdd.ac.uk), [remote.lamda.ac.uk](https://www.virustotal.com/gui/domain/remote.lamda.ac.uk)), and webmail nodes ([webmail.cdd.ac.uk](https://www.virustotal.com/gui/domain/webmail.cdd.ac.uk), [webmail.lcds.ac.uk](https://www.virustotal.com/gui/domain/webmail.lcds.ac.uk)).
3. **Infrastructure Heterogeneity:** The hosted infrastructure spans multiple cloud service providers, including Cloudflare CDNs ([104.21.51.12](https://www.virustotal.com/gui/ip-address/104.21.51.12), [172.67.216.98](https://www.virustotal.com/gui/ip-address/172.67.216.98)), DigitalOcean instances ([167.99.18.214](https://www.virustotal.com/gui/ip-address/167.99.18.214), [138.68.174.55](https://www.virustotal.com/gui/ip-address/138.68.174.55)), AWS environments ([54.247.79.157](https://www.virustotal.com/gui/ip-address/54.247.79.157), [54.247.121.249](https://www.virustotal.com/gui/ip-address/54.247.121.249)), and legacy UK IP allocations ([212.42.180.253](https://www.virustotal.com/gui/ip-address/212.42.180.253)).

---

## II. Threat Actors and Campaigns

Based on the dataset provided as of July 31, 2026, **no specific Threat Actors or active Threat Campaigns** have been directly correlated with [cdd.ac.uk](https://www.virustotal.com/gui/domain/cdd.ac.uk), [lamda.ac.uk](https://www.virustotal.com/gui/domain/lamda.ac.uk), or [lcds.ac.uk](https://www.virustotal.com/gui/domain/lcds.ac.uk).

### Threat Context and Intelligence Analysis:
While no Advanced Persistent Threat (APT) activity or organized cybercrime campaigns are currently flagged:
* **Academic Sector Targeting:** Academic institutions are frequent targets for credential harvesting campaigns and spear-phishing due to widespread user bases, centralized learning platforms like [lcdsmoodle.lcds.ac.uk](https://www.virustotal.com/gui/domain/lcdsmoodle.lcds.ac.uk), and identity services such as [idp.cdd.ac.uk](https://www.virustotal.com/gui/domain/idp.cdd.ac.uk).
* **CMS Exploit Vectors:** The presence of Content Management System login paths such as [http://cdd.ac.uk/wp-login.php](https://www.virustotal.com/gui/url/86cc45a2b508edd47ade89d14b2e43c5c4438fb093b5a4b55209c468e3e20525) presents an ongoing risk for automated brute-forcing, password spraying, and web-shell deployment if plugins or CMS cores remain unpatched.

---

## III. Actionable Summary

### Prioritized Remediation Steps:
1. **Enforce Multi-Factor Authentication (MFA):** Mandatory MFA must be enforced across all exposed authentication portals, specifically [idp.cdd.ac.uk](https://www.virustotal.com/gui/domain/idp.cdd.ac.uk), [webmail.cdd.ac.uk](https://www.virustotal.com/gui/domain/webmail.cdd.ac.uk), [webmail.lcds.ac.uk](https://www.virustotal.com/gui/domain/webmail.lcds.ac.uk), and [remote.lamda.ac.uk](https://www.virustotal.com/gui/domain/remote.lamda.ac.uk).
2. **Restrict Access to Admin Endpoints:** Restrict external exposure of WordPress administration paths like [http://cdd.ac.uk/wp-login.php](https://www.virustotal.com/gui/url/86cc45a2b508edd47ade89d14b2e43c5c4438fb093b5a4b55209c468e3e20525) via IP allowlisting or Web Application Firewall (WAF) rate limiting.
3. **HTTP to HTTPS Enforcement:** Force automatic HTTPS redirects across all web resources, ensuring unsecured HTTP variants such as [http://cdd.ac.uk/](https://www.virustotal.com/gui/url/10d9a110cf467e1da1e90f02ae0656a255294800bd051d06d99dafed05d0edc6), [http://shop.lamda.ac.uk/](https://www.virustotal.com/gui/url/060dad6dab5cd0bee6f2bac861c4dceb97465158192a10df8140458c8676da57), and [http://lcds.ac.uk/](https://www.virustotal.com/gui/url/bd69099ae7e893d804ed70ae56dee70eacc767a3f99afef3046ec5266aefbcde) are encrypted.

### Detection Engineering: Draft YARA Rule
To proactively guard against web-shell injection and malicious PHP script execution on exposed web infrastructure (such as WordPress instances housing [http://cdd.ac.uk/wp-login.php](https://www.virustotal.com/gui/url/86cc45a2b508edd47ade89d14b2e43c5c4438fb093b5a4b55209c468e3e20525)), deployment of the following YARA rule is recommended:

```yara
rule WebShell_CMS_Compromise_Indicator {
    meta:
        description = "Detects generic web shells and credential harvesting injections targeting educational CMS applications"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $php_tag = "<?php" ascii
        $eval = "eval(base64_decode(" ascii wide
        $system = "system($_GET" ascii wide
        $passthru = "passthru($_POST" ascii wide
        $shell = "shell_exec(" ascii wide
        $wp_target = "wp-login.php" ascii wide
    condition:
        $php_tag and (1 of ($eval, $system, $passthru, $shell)) and $wp_target
}
```

### Network Monitoring Infrastructure (Watchlist Candidates)
While none of the IPs or domains are currently flagged as malicious, the following infrastructure resolutions should be placed on internal SIEM monitoring watchlists for anomalous egress/ingress activity:

* **Cloudflare Anycast IPs:** [104.21.51.12](https://www.virustotal.com/gui/ip-address/104.21.51.12), [172.67.216.98](https://www.virustotal.com/gui/ip-address/172.67.216.98), [104.24.99.32](https://www.virustotal.com/gui/ip-address/104.24.99.32), [104.24.98.32](https://www.virustotal.com/gui/ip-address/104.24.98.32)
* **DigitalOcean Infrastructure:** [167.99.18.214](https://www.virustotal.com/gui/ip-address/167.99.18.214), [138.68.174.55](https://www.virustotal.com/gui/ip-address/138.68.174.55)
* **AWS & Hosted Infrastructure:** [54.247.79.157](https://www.virustotal.com/gui/ip-address/54.247.79.157), [54.247.121.249](https://www.virustotal.com/gui/ip-address/54.247.121.249), [46.51.178.240](https://www.virustotal.com/gui/ip-address/46.51.178.240), [46.137.165.193](https://www.virustotal.com/gui/ip-address/46.137.165.193), [212.42.180.253](https://www.virustotal.com/gui/ip-address/212.42.180.253), [212.42.162.13](https://www.virustotal.com/gui/ip-address/212.42.162.13)

---

## IV. Key Threats Identified

The threat dataset was evaluated across standard severity tiers. 

| Severity Level | Analysis Summary |
| :--- | :--- |
| **CRITICAL** | **None Identified.** Zero malicious file hashes, active C2 servers, or ransomware strains were detected. |
| **HIGH** | **None Identified.** No compromised hosts or active exploit scripts detected. |
| **MEDIUM** | **Attack Surface Vulnerabilities.** Exposed public login endpoints ([http://cdd.ac.uk/wp-login.php](https://www.virustotal.com/gui/url/86cc45a2b508edd47ade89d14b2e43c5c4438fb093b5a4b55209c468e3e20525), [idp.cdd.ac.uk](https://www.virustotal.com/gui/domain/idp.cdd.ac.uk)) and remote desktop services ([remote.cdd.ac.uk](https://www.virustotal.com/gui/domain/remote.cdd.ac.uk), [remote.lamda.ac.uk](https://www.virustotal.com/gui/domain/remote.lamda.ac.uk)) present elevated exposure to brute-force attacks. |
| **LOW** | **Unencrypted HTTP Services.** Unencrypted endpoints such as [http://cdd.ac.uk/](https://www.virustotal.com/gui/url/10d9a110cf467e1da1e90f02ae0656a255294800bd051d06d99dafed05d0edc6), [http://shop.lamda.ac.uk/](https://www.virustotal.com/gui/url/060dad6dab5cd0bee6f2bac861c4dceb97465158192a10df8140458c8676da57), and [http://lcds.ac.uk/](https://www.virustotal.com/gui/url/bd69099ae7e893d804ed70ae56dee70eacc767a3f99afef3046ec5266aefbcde) allow potential man-in-the-middle (MitM) inspection if accessed on untrusted networks. |
| **INFORMATIONAL** | **Subdomain Enumeration.** Extensive subdomain visibility allows adversaries to map institutional internal structures. |

---

## V. Undetected/Benign Observations

Detailed analysis confirms that all assessed domains, subdomains, URLs, and IP resolutions show clean historical and active intelligence profiles.

### 1. Target: [cdd.ac.uk](https://www.virustotal.com/gui/domain/cdd.ac.uk)
* **Verdict:** UNDETECTED (0/91 vendors flagged)
* **Associated Web Endpoints:**
  * [http://cdd.ac.uk/wp-login.php](https://www.virustotal.com/gui/url/86cc45a2b508edd47ade89d14b2e43c5c4438fb093b5a4b55209c468e3e20525) *(0/67 engines flagged)*
  * [https://cdd.ac.uk/](https://www.virustotal.com/gui/url/5e2fe8a8680cfb19b34960e2eeb61ad70aa17f635d5e37d6e04d493750f45ce6) *(0/93 engines flagged)*
  * [http://cdd.ac.uk/](https://www.virustotal.com/gui/url/10d9a110cf467e1da1e90f02ae0656a255294800bd051d06d99dafed05d0edc6) *(0/93 engines flagged)*
* **IP Resolutions:**
  * [212.42.180.253](https://www.virustotal.com/gui/ip-address/212.42.180.253) *(Recorded: 2019-11-25)*
  * [212.42.162.13](https://www.virustotal.com/gui/ip-address/212.42.162.13) *(Recorded: 2013-12-30)*
* **Discovered Subdomains:**
  * [cdd.ac.uk](https://www.virustotal.com/gui/domain/cdd.ac.uk)
  * [idp.cdd.ac.uk](https://www.virustotal.com/gui/domain/idp.cdd.ac.uk) *(Identity Provider)*
  * [localhost.cdd.ac.uk](https://www.virustotal.com/gui/domain/localhost.cdd.ac.uk)
  * [sip.cdd.ac.uk](https://www.virustotal.com/gui/domain/sip.cdd.ac.uk) *(VoIP Telemetry)*
  * [remote.cdd.ac.uk](https://www.virustotal.com/gui/domain/remote.cdd.ac.uk) *(Remote Access Gateway)*
  * [webmail.cdd.ac.uk](https://www.virustotal.com/gui/domain/webmail.cdd.ac.uk) *(Webmail Interface)*
  * [mail.cdd.ac.uk](https://www.virustotal.com/gui/domain/mail.cdd.ac.uk) *(Mail Server)*
  * [www.cdd.ac.uk](https://www.virustotal.com/gui/domain/www.cdd.ac.uk) *(Main Portal)*

### 2. Target: [lamda.ac.uk](https://www.virustotal.com/gui/domain/lamda.ac.uk)
* **Verdict:** UNDETECTED (0/91 vendors flagged)
* **Associated Web Endpoints:**
  * [https://lamda.ac.uk/](https://www.virustotal.com/gui/url/100e713c3deefbdf1c940e89f8953f8c27b3ab860787b1980aa7ed44b6497003) *(0/92 engines flagged)*
  * [http://shop.lamda.ac.uk/](https://www.virustotal.com/gui/url/060dad6dab5cd0bee6f2bac861c4dceb97465158192a10df8140458c8676da57) *(0/92 engines flagged)*
  * [https://www.lamda.ac.uk/](https://www.virustotal.com/gui/url/b1a65e0666f93d1647c2eea67ae2c62b44ad94f04ee77231d9976896924b4862) *(0/92 engines flagged)*
  * [http://lamda.ac.uk/](https://www.virustotal.com/gui/url/1c706350e29a02b135bd112bcb842ef7042642080d3ba1a5a399c9c593fcaa41) *(0/92 engines flagged)*
  * [https://ww2.lamda.ac.uk/](https://www.virustotal.com/gui/url/bf66b7a2bac4e434d02e0125e52e4431201670381c4a492ca38a1049e3ea7e65) *(0/91 engines flagged)*
  * [http://ww2.lamda.ac.uk/](https://www.virustotal.com/gui/url/a4b01b16815b34a300827bdacae92bab8f0c0823f11df7e66fbb5e4cd66910f0) *(0/91 engines flagged)*
  * [http://2fwww.lamda.ac.uk/](https://www.virustotal.com/gui/url/dde8de65c40916f33ffeb00f044675b715489bd581a6893848165d1e62c0aaf3) *(0/97 engines flagged)*
  * [https://planet.lamda.ac.uk/](https://www.virustotal.com/gui/url/7a98ad55ec8bbe90d3a67f53718533fd718b635a0eb7c0600a27fcb56cd6c844) *(0/97 engines flagged)*
* **IP Resolutions:**
  * [104.21.51.12](https://www.virustotal.com/gui/ip-address/104.21.51.12) *(Recorded: 2021-02-12)*
  * [172.67.216.98](https://www.virustotal.com/gui/ip-address/172.67.216.98) *(Recorded: 2020-07-31)*
  * [104.24.99.32](https://www.virustotal.com/gui/ip-address/104.24.99.32) *(Recorded: 2019-09-15)*
  * [104.24.98.32](https://www.virustotal.com/gui/ip-address/104.24.98.32) *(Recorded: 2019-09-15)*
  * [54.247.79.157](https://www.virustotal.com/gui/ip-address/54.247.79.157) *(Recorded: 2018-08-10)*
* **Discovered Subdomains:**
  * [my.lamda.ac.uk](https://www.virustotal.com/gui/domain/my.lamda.ac.uk)
  * [wifi.lamda.ac.uk](https://www.virustotal.com/gui/domain/wifi.lamda.ac.uk)
  * [lamda.ac.uk](https://www.virustotal.com/gui/domain/lamda.ac.uk)
  * [mail.lamda.ac.uk](https://www.virustotal.com/gui/domain/mail.lamda.ac.uk)
  * [dev.lamda.ac.uk](https://www.virustotal.com/gui/domain/dev.lamda.ac.uk)
  * [smtp.lamda.ac.uk](https://www.virustotal.com/gui/domain/smtp.lamda.ac.uk)
  * [remote.lamda.ac.uk](https://www.virustotal.com/gui/domain/remote.lamda.ac.uk)
  * [planet.lamda.ac.uk](https://www.virustotal.com/gui/domain/planet.lamda.ac.uk)
  * [shop.lamda.ac.uk](https://www.virustotal.com/gui/domain/shop.lamda.ac.uk)
  * [ww2.lamda.ac.uk](https://www.virustotal.com/gui/domain/ww2.lamda.ac.uk)
  * [www.lamda.ac.uk](https://www.virustotal.com/gui/domain/www.lamda.ac.uk)

### 3. Target: [lcds.ac.uk](https://www.virustotal.com/gui/domain/lcds.ac.uk)
* **Verdict:** UNDETECTED (0/91 vendors flagged)
* **Associated Web Endpoints:**
  * [http://lcds.ac.uk/](https://www.virustotal.com/gui/url/bd69099ae7e893d804ed70ae56dee70eacc767a3f99afef3046ec5266aefbcde) *(0/92 engines flagged)*
  * [https://lcds.ac.uk/](https://www.virustotal.com/gui/url/209285e6eba0d23c6770e36b5966b63bcf63f9a625f5e049e63eb9e6aaea2678) *(0/92 engines flagged)*
* **IP Resolutions:**
  * [167.99.18.214](https://www.virustotal.com/gui/ip-address/167.99.18.214) *(Recorded: 2026-03-28)*
  * [138.68.174.55](https://www.virustotal.com/gui/ip-address/138.68.174.55) *(Recorded: 2022-07-19)*
  * [46.51.178.240](https://www.virustotal.com/gui/ip-address/46.51.178.240) *(Recorded: 2019-11-18)*
  * [54.247.121.249](https://www.virustotal.com/gui/ip-address/54.247.121.249) *(Recorded: 2018-09-08)*
  * [46.137.165.193](https://www.virustotal.com/gui/ip-address/46.137.165.193) *(Recorded: 2014-11-12)*
* **Discovered Subdomains:**
  * [lcds.ac.uk](https://www.virustotal.com/gui/domain/lcds.ac.uk)
  * [localhost.lcds.ac.uk](https://www.virustotal.com/gui/domain/localhost.lcds.ac.uk)
  * [heritage.lcds.ac.uk](https://www.virustotal.com/gui/domain/heritage.lcds.ac.uk)
  * [webmail.lcds.ac.uk](https://www.virustotal.com/gui/domain/webmail.lcds.ac.uk)
  * [lcdsmoodle.lcds.ac.uk](https://www.virustotal.com/gui/domain/lcdsmoodle.lcds.ac.uk)
  * [www.lcds.ac.uk](https://www.virustotal.com/gui/domain/www.lcds.ac.uk)
  * [boxoffice.lcds.ac.uk](https://www.virustotal.com/gui/domain/boxoffice.lcds.ac.uk)

---

## Target (DOMAIN): [cdd.ac.uk](https://www.virustotal.com/gui/domain/cdd.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cdd.ac.uk/wp-login.php](https://www.virustotal.com/gui/url/86cc45a2b508edd47ade89d14b2e43c5c4438fb093b5a4b55209c468e3e20525) *(Verdict: 0/67 malicious)*
  - [https://cdd.ac.uk/](https://www.virustotal.com/gui/url/5e2fe8a8680cfb19b34960e2eeb61ad70aa17f635d5e37d6e04d493750f45ce6) *(Verdict: 0/93 malicious)*
  - [http://cdd.ac.uk/](https://www.virustotal.com/gui/url/10d9a110cf467e1da1e90f02ae0656a255294800bd051d06d99dafed05d0edc6) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [212.42.180.253](https://www.virustotal.com/gui/ip-address/212.42.180.253) *(Date: 2019-11-25)*
  - [212.42.162.13](https://www.virustotal.com/gui/ip-address/212.42.162.13) *(Date: 2013-12-30)*
- **Subdomains**:
  - [cdd.ac.uk](https://www.virustotal.com/gui/domain/cdd.ac.uk)
  - [idp.cdd.ac.uk](https://www.virustotal.com/gui/domain/idp.cdd.ac.uk)
  - [localhost.cdd.ac.uk](https://www.virustotal.com/gui/domain/localhost.cdd.ac.uk)
  - [sip.cdd.ac.uk](https://www.virustotal.com/gui/domain/sip.cdd.ac.uk)
  - [remote.cdd.ac.uk](https://www.virustotal.com/gui/domain/remote.cdd.ac.uk)
  - [webmail.cdd.ac.uk](https://www.virustotal.com/gui/domain/webmail.cdd.ac.uk)
  - [mail.cdd.ac.uk](https://www.virustotal.com/gui/domain/mail.cdd.ac.uk)
  - [www.cdd.ac.uk](https://www.virustotal.com/gui/domain/www.cdd.ac.uk)
---
## Target (DOMAIN): [lamda.ac.uk](https://www.virustotal.com/gui/domain/lamda.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://lamda.ac.uk/](https://www.virustotal.com/gui/url/100e713c3deefbdf1c940e89f8953f8c27b3ab860787b1980aa7ed44b6497003) *(Verdict: 0/92 malicious)*
  - [http://shop.lamda.ac.uk/](https://www.virustotal.com/gui/url/060dad6dab5cd0bee6f2bac861c4dceb97465158192a10df8140458c8676da57) *(Verdict: 0/92 malicious)*
  - [https://www.lamda.ac.uk/](https://www.virustotal.com/gui/url/b1a65e0666f93d1647c2eea67ae2c62b44ad94f04ee77231d9976896924b4862) *(Verdict: 0/92 malicious)*
  - [http://lamda.ac.uk/](https://www.virustotal.com/gui/url/1c706350e29a02b135bd112bcb842ef7042642080d3ba1a5a399c9c593fcaa41) *(Verdict: 0/92 malicious)*
  - [https://ww2.lamda.ac.uk/](https://www.virustotal.com/gui/url/bf66b7a2bac4e434d02e0125e52e4431201670381c4a492ca38a1049e3ea7e65) *(Verdict: 0/91 malicious)*
  - [http://ww2.lamda.ac.uk/](https://www.virustotal.com/gui/url/a4b01b16815b34a300827bdacae92bab8f0c0823f11df7e66fbb5e4cd66910f0) *(Verdict: 0/91 malicious)*
  - [http://2fwww.lamda.ac.uk/](https://www.virustotal.com/gui/url/dde8de65c40916f33ffeb00f044675b715489bd581a6893848165d1e62c0aaf3) *(Verdict: 0/97 malicious)*
  - [https://planet.lamda.ac.uk/](https://www.virustotal.com/gui/url/7a98ad55ec8bbe90d3a67f53718533fd718b635a0eb7c0600a27fcb56cd6c844) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.51.12](https://www.virustotal.com/gui/ip-address/104.21.51.12) *(Date: 2021-02-12)*
  - [172.67.216.98](https://www.virustotal.com/gui/ip-address/172.67.216.98) *(Date: 2020-07-31)*
  - [104.24.99.32](https://www.virustotal.com/gui/ip-address/104.24.99.32) *(Date: 2019-09-15)*
  - [104.24.98.32](https://www.virustotal.com/gui/ip-address/104.24.98.32) *(Date: 2019-09-15)*
  - [54.247.79.157](https://www.virustotal.com/gui/ip-address/54.247.79.157) *(Date: 2018-08-10)*
- **Subdomains**:
  - [my.lamda.ac.uk](https://www.virustotal.com/gui/domain/my.lamda.ac.uk)
  - [wifi.lamda.ac.uk](https://www.virustotal.com/gui/domain/wifi.lamda.ac.uk)
  - [lamda.ac.uk](https://www.virustotal.com/gui/domain/lamda.ac.uk)
  - [mail.lamda.ac.uk](https://www.virustotal.com/gui/domain/mail.lamda.ac.uk)
  - [dev.lamda.ac.uk](https://www.virustotal.com/gui/domain/dev.lamda.ac.uk)
  - [smtp.lamda.ac.uk](https://www.virustotal.com/gui/domain/smtp.lamda.ac.uk)
  - [remote.lamda.ac.uk](https://www.virustotal.com/gui/domain/remote.lamda.ac.uk)
  - [planet.lamda.ac.uk](https://www.virustotal.com/gui/domain/planet.lamda.ac.uk)
  - [shop.lamda.ac.uk](https://www.virustotal.com/gui/domain/shop.lamda.ac.uk)
  - [ww2.lamda.ac.uk](https://www.virustotal.com/gui/domain/ww2.lamda.ac.uk)
  - [www.lamda.ac.uk](https://www.virustotal.com/gui/domain/www.lamda.ac.uk)
---
## Target (DOMAIN): [lcds.ac.uk](https://www.virustotal.com/gui/domain/lcds.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://lcds.ac.uk/](https://www.virustotal.com/gui/url/bd69099ae7e893d804ed70ae56dee70eacc767a3f99afef3046ec5266aefbcde) *(Verdict: 0/92 malicious)*
  - [https://lcds.ac.uk/](https://www.virustotal.com/gui/url/209285e6eba0d23c6770e36b5966b63bcf63f9a625f5e049e63eb9e6aaea2678) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [167.99.18.214](https://www.virustotal.com/gui/ip-address/167.99.18.214) *(Date: 2026-03-28)*
  - [138.68.174.55](https://www.virustotal.com/gui/ip-address/138.68.174.55) *(Date: 2022-07-19)*
  - [46.51.178.240](https://www.virustotal.com/gui/ip-address/46.51.178.240) *(Date: 2019-11-18)*
  - [54.247.121.249](https://www.virustotal.com/gui/ip-address/54.247.121.249) *(Date: 2018-09-08)*
  - [46.137.165.193](https://www.virustotal.com/gui/ip-address/46.137.165.193) *(Date: 2014-11-12)*
- **Subdomains**:
  - [lcds.ac.uk](https://www.virustotal.com/gui/domain/lcds.ac.uk)
  - [localhost.lcds.ac.uk](https://www.virustotal.com/gui/domain/localhost.lcds.ac.uk)
  - [heritage.lcds.ac.uk](https://www.virustotal.com/gui/domain/heritage.lcds.ac.uk)
  - [webmail.lcds.ac.uk](https://www.virustotal.com/gui/domain/webmail.lcds.ac.uk)
  - [lcdsmoodle.lcds.ac.uk](https://www.virustotal.com/gui/domain/lcdsmoodle.lcds.ac.uk)
  - [www.lcds.ac.uk](https://www.virustotal.com/gui/domain/www.lcds.ac.uk)
  - [boxoffice.lcds.ac.uk](https://www.virustotal.com/gui/domain/boxoffice.lcds.ac.uk)
---