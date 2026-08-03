# GTI Analysis Report
Generated on: 2026-07-31 13:37:10


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Domain Intelligence Analysis (`stran.ac.uk`)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was performed on the target domain **[stran.ac.uk](https://www.virustotal.com/gui/domain/stran.ac.uk)** utilizing global threat intelligence telemetry. Based on security vendor evaluations across 91 threat detection engines, the target domain maintains a clean security posture with an official verdict of **UNDETECTED** and an assessed **Severity of NONE** (0/91 malicious vendor detections).

**[stran.ac.uk](https://www.virustotal.com/gui/domain/stran.ac.uk)** corresponds to Stranmillis University College (a higher education institution in Northern Ireland, UK). Telemetry analysis revealed 8 associated communicating URLs, 4 historical IP address resolutions spanning from 2018 to 2026, and 15 identified subdomains. 

While no active malicious activity, command-and-control (C2) communications, or file-based threats were detected in conjunction with this domain, the external exposure of administrative, operational, and staging subdomains—such as **[firewall.stran.ac.uk](https://www.virustotal.com/gui/domain/firewall.stran.ac.uk)** and **[enteliweb.stran.ac.uk](https://www.virustotal.com/gui/domain/enteliweb.stran.ac.uk)**—represents an expanded attack surface that requires ongoing hygiene and attack surface management (ASM).

---

## II. Threat Actors and Campaigns

Based on current threat telemetry, **no Threat Actors or tracked adversary campaigns** are currently associated with **[stran.ac.uk](https://www.virustotal.com/gui/domain/stran.ac.uk)** or its infrastructure. 

### Strategic Context & Exposure Assessment
Although no specific threat actors are currently observed targeting this environment, academic and higher education domains (`.ac.uk`) are historically targeted by threat actors for:
1. **Credential Harvesting Campaigns:** Spear-phishing operations targeting staff and student credentials to gain unauthorized access to institutional networks.
2. **Operational Infrastructure Abuse:** Exploitation of exposed staging environments or building management interfaces (e.g., HVAC/EnteliWEB systems) to gain lateral movement within enterprise environments.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Restrict Staging and Internal Infrastructure Visibility:**
   * Evaluate the necessity of exposing staging subdomains (**[booker-staging.stran.ac.uk](https://www.virustotal.com/gui/domain/booker-staging.stran.ac.uk)**, **[placement-staging.stran.ac.uk](https://www.virustotal.com/gui/domain/placement-staging.stran.ac.uk)**, **[display-staging.stran.ac.uk](https://www.virustotal.com/gui/domain/display-staging.stran.ac.uk)**) to the public Internet. Restrict access via IP whitelisting or internal VPN routing.
   * Secure administrative nodes such as **[firewall.stran.ac.uk](https://www.virustotal.com/gui/domain/firewall.stran.ac.uk)** and building control services **[enteliweb.stran.ac.uk](https://www.virustotal.com/gui/domain/enteliweb.stran.ac.uk)** behind multi-factor authentication (MFA) and zero-trust network access (ZTNA).

2. **DNS & Email Security Hygiene:**
   * Implement strict SPF, DKIM, and DMARC (`p=reject`) policies on **[stran.ac.uk](https://www.virustotal.com/gui/domain/stran.ac.uk)** to prevent threat actors from spoofing the domain in phishing campaigns targeting students or external partners.

3. **Network Blocklist & Monitoring Candidates:**
   While these infrastructure components are not actively malicious, monitoring traffic to/from historical and active IP resolutions is recommended for network telemetry logging:
   * **Active Resolution (2026):** **[152.89.64.222](https://www.virustotal.com/gui/ip-address/152.89.64.222)**
   * **Historical Resolutions:**
     * **[35.214.107.94](https://www.virustotal.com/gui/ip-address/35.214.107.94)**
     * **[194.80.104.3](https://www.virustotal.com/gui/ip-address/194.80.104.3)**
     * **[23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147)**

### Threat Detection Syntax (YARA)
The following YARA rule is designed for proactive threat hunting to identify potential phishing templates, unauthorized scripts, or compromised documents referencing domain infrastructure.

```yara
rule Hunt_Academic_Domain_Reference {
    meta:
        description = "Detects web scripts, lure documents, or configuration files referencing stran.ac.uk domain assets"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain = "stran.ac.uk" ascii wide nocase
        $sub1 = "booker.stran.ac.uk" ascii wide nocase
        $sub2 = "enteliweb.stran.ac.uk" ascii wide nocase
        $url_pattern = "http://llm121@stran.ac.uk/" ascii wide nocase
    condition:
        any of them
}
```

---

## IV. Key Threats Identified

A granular assessment of threat telemetry indicates no malicious binaries or file payloads are linked to **[stran.ac.uk](https://www.virustotal.com/gui/domain/stran.ac.uk)**.

### Categorization by Severity:

| Severity Level | Threat Details | Status |
| :--- | :--- | :--- |
| **CRITICAL** | None | No active C2, ransomware, or malicious binaries detected. |
| **HIGH** | None | No weaponized URLs or malicious payloads associated. |
| **MEDIUM** | None | No active phishing pages or compromised endpoints flagged. |
| **LOW / OPERATIONAL RISK** | Attack Surface Exposure | Public visibility of administrative control interfaces (**[enteliweb.stran.ac.uk](https://www.virustotal.com/gui/domain/enteliweb.stran.ac.uk)**, **[firewall.stran.ac.uk](https://www.virustotal.com/gui/domain/firewall.stran.ac.uk)**) and staging subdomains. |

---

## V. Undetected/Benign Observations

All analyzed URLs, domain resolutions, and subdomains yielded benign or undetected verdicts across global threat engines.

### 1. Contacted / Associated URLs (All 0 Detections)
The following endpoints were evaluated and found to be completely benign:
* **[http://stran.ac.uk/](https://www.virustotal.com/gui/url/8c12913114dd5605d2c778eb7127006bc97bf0f03b8356e4f6ab5d5097e3653d)** *(0/92 malicious)* — Main HTTP portal.
* **[http://www.stran.ac.uk/](https://www.virustotal.com/gui/url/4f69a1d47a4b3b4a7be6b4aa3b70ca9ae9ec2a26c593342d0333e2d413eba06e)** *(0/91 malicious)* — Standard web redirect endpoint.
* **[https://stran.ac.uk/summerschool](https://www.virustotal.com/gui/url/416c20a9d78d20459ad141468950b7bad5df504e317fbec5d358ce7d302ae8aa)** *(0/95 malicious)* — Institutional program webpage.
* **[http://llm121@stran.ac.uk/](https://www.virustotal.com/gui/url/bb5a6b4ff00f4bcdbcf5d361307077ffbc2b99976433f2eba7cec047923ff4bb)** *(0/95 malicious)* — User/service account URL format.
* **[https://stran.ac.uk/](https://www.virustotal.com/gui/url/02ef6ac6708d0d7ff3f83b11c265a882cf2b561fa438053879a424bbaa8d037c)** *(0/92 malicious)* — Main HTTPS portal.
* **[https://www.stran.ac.uk/](https://www.virustotal.com/gui/url/5a58f17d6f8c187f380d1e7af69dbae87bede431be1daeea8b7dfb91e43cc8e8)** *(0/91 malicious)* — HTTPS web landing page.
* **[https://booker.stran.ac.uk/](https://www.virustotal.com/gui/url/d365c67ef8892babbba2639996adbaf96fb0879181155f504bf87040b0c328c4)** *(0/97 malicious)* — Academic resource booking application.
* **[http://mailto:j.mcmullen@stran.ac.uk/](https://www.virustotal.com/gui/url/a839bd25399f04bd06010b7af1fa7a6224ea42c7475356724bd2f4a051783ae2)** *(0/89 malicious)* — Email protocol web reference.

### 2. IP Address Resolutions Timeline
* **[152.89.64.222](https://www.virustotal.com/gui/ip-address/152.89.64.222)** — Active resolution recorded on 2026-06-02.
* **[35.214.107.94](https://www.virustotal.com/gui/ip-address/35.214.107.94)** — Historical resolution recorded on 2021-03-11 (Google Cloud Platform infrastructure).
* **[194.80.104.3](https://www.virustotal.com/gui/ip-address/194.80.104.3)** — Historical resolution recorded on 2019-12-03 (UK Academic Network / JANET infrastructure).
* **[23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147)** — Historical resolution recorded on 2018-09-29.

### 3. Enumerated Subdomains
The following operational subdomains were identified:
* **Production & Services:** **[booker.stran.ac.uk](https://www.virustotal.com/gui/domain/booker.stran.ac.uk)**, **[placement.stran.ac.uk](https://www.virustotal.com/gui/domain/placement.stran.ac.uk)**, **[display.stran.ac.uk](https://www.virustotal.com/gui/domain/display.stran.ac.uk)**, **[timetabler.stran.ac.uk](https://www.virustotal.com/gui/domain/timetabler.stran.ac.uk)**, **[clicks.stran.ac.uk](https://www.virustotal.com/gui/domain/clicks.stran.ac.uk)**, **[client.stran.ac.uk](https://www.virustotal.com/gui/domain/client.stran.ac.uk)**, **[parkview.stran.ac.uk](https://www.virustotal.com/gui/domain/parkview.stran.ac.uk)**, **[stran.ac.uk](https://www.virustotal.com/gui/domain/stran.ac.uk)**.
* **Staging / Testing Environments:** **[booker-staging.stran.ac.uk](https://www.virustotal.com/gui/domain/booker-staging.stran.ac.uk)**, **[placement-staging.stran.ac.uk](https://www.virustotal.com/gui/domain/placement-staging.stran.ac.uk)**, **[display-staging.stran.ac.uk](https://www.virustotal.com/gui/domain/display-staging.stran.ac.uk)**.
* **Administrative / Infrastructure Control Nodes:** **[enteliweb.stran.ac.uk](https://www.virustotal.com/gui/domain/enteliweb.stran.ac.uk)** (Building Automation Control), **[firewall.stran.ac.uk](https://www.virustotal.com/gui/domain/firewall.stran.ac.uk)** (Network Gateway Management), **[vserrigal.stran.ac.uk](https://www.virustotal.com/gui/domain/vserrigal.stran.ac.uk)**, **[cs518.stran.ac.uk](https://www.virustotal.com/gui/domain/cs518.stran.ac.uk)**.

---

## Target (DOMAIN): [stran.ac.uk](https://www.virustotal.com/gui/domain/stran.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://stran.ac.uk/](https://www.virustotal.com/gui/url/8c12913114dd5605d2c778eb7127006bc97bf0f03b8356e4f6ab5d5097e3653d) *(Verdict: 0/92 malicious)*
  - [http://www.stran.ac.uk/](https://www.virustotal.com/gui/url/4f69a1d47a4b3b4a7be6b4aa3b70ca9ae9ec2a26c593342d0333e2d413eba06e) *(Verdict: 0/91 malicious)*
  - [https://stran.ac.uk/summerschool](https://www.virustotal.com/gui/url/416c20a9d78d20459ad141468950b7bad5df504e317fbec5d358ce7d302ae8aa) *(Verdict: 0/95 malicious)*
  - [http://llm121@stran.ac.uk/](https://www.virustotal.com/gui/url/bb5a6b4ff00f4bcdbcf5d361307077ffbc2b99976433f2eba7cec047923ff4bb) *(Verdict: 0/95 malicious)*
  - [https://stran.ac.uk/](https://www.virustotal.com/gui/url/02ef6ac6708d0d7ff3f83b11c265a882cf2b561fa438053879a424bbaa8d037c) *(Verdict: 0/92 malicious)*
  - [https://www.stran.ac.uk/](https://www.virustotal.com/gui/url/5a58f17d6f8c187f380d1e7af69dbae87bede431be1daeea8b7dfb91e43cc8e8) *(Verdict: 0/91 malicious)*
  - [https://booker.stran.ac.uk/](https://www.virustotal.com/gui/url/d365c67ef8892babbba2639996adbaf96fb0879181155f504bf87040b0c328c4) *(Verdict: 0/97 malicious)*
  - [http://mailto:j.mcmullen@stran.ac.uk/](https://www.virustotal.com/gui/url/a839bd25399f04bd06010b7af1fa7a6224ea42c7475356724bd2f4a051783ae2) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [152.89.64.222](https://www.virustotal.com/gui/ip-address/152.89.64.222) *(Date: 2026-06-02)*
  - [35.214.107.94](https://www.virustotal.com/gui/ip-address/35.214.107.94) *(Date: 2021-03-11)*
  - [194.80.104.3](https://www.virustotal.com/gui/ip-address/194.80.104.3) *(Date: 2019-12-03)*
  - [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147) *(Date: 2018-09-29)*
- **Subdomains**:
  - [booker.stran.ac.uk](https://www.virustotal.com/gui/domain/booker.stran.ac.uk)
  - [booker-staging.stran.ac.uk](https://www.virustotal.com/gui/domain/booker-staging.stran.ac.uk)
  - [placement.stran.ac.uk](https://www.virustotal.com/gui/domain/placement.stran.ac.uk)
  - [placement-staging.stran.ac.uk](https://www.virustotal.com/gui/domain/placement-staging.stran.ac.uk)
  - [enteliweb.stran.ac.uk](https://www.virustotal.com/gui/domain/enteliweb.stran.ac.uk)
  - [display-staging.stran.ac.uk](https://www.virustotal.com/gui/domain/display-staging.stran.ac.uk)
  - [display.stran.ac.uk](https://www.virustotal.com/gui/domain/display.stran.ac.uk)
  - [timetabler.stran.ac.uk](https://www.virustotal.com/gui/domain/timetabler.stran.ac.uk)
  - [clicks.stran.ac.uk](https://www.virustotal.com/gui/domain/clicks.stran.ac.uk)
  - [firewall.stran.ac.uk](https://www.virustotal.com/gui/domain/firewall.stran.ac.uk)
  - [client.stran.ac.uk](https://www.virustotal.com/gui/domain/client.stran.ac.uk)
  - [parkview.stran.ac.uk](https://www.virustotal.com/gui/domain/parkview.stran.ac.uk)
  - [stran.ac.uk](https://www.virustotal.com/gui/domain/stran.ac.uk)
  - [vserrigal.stran.ac.uk](https://www.virustotal.com/gui/domain/vserrigal.stran.ac.uk)
  - [cs518.stran.ac.uk](https://www.virustotal.com/gui/domain/cs518.stran.ac.uk)
---