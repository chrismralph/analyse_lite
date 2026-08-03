# GTI Analysis Report
Generated on: 2026-07-31 12:59:29


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted for the target domain **[ccpahc.ac.uk](https://www.virustotal.com/gui/domain/ccpahc.ac.uk)** based on aggregated VirusTotal/GTI global telemetry collected as of July 31, 2026. 

The domain **[ccpahc.ac.uk](https://www.virustotal.com/gui/domain/ccpahc.ac.uk)** currently exhibits a **CLEAN / UNDETECTED** security verdict with a assessment rating of **0/91** security vendors detecting any malicious activity. The overall calculated threat severity for this asset is **NONE**.

Key structural observations include:
* **Infrastructure Hosting**: The domain resolves to IP infrastructure owned and managed by GitHub Pages, spanning four standard Anycast/CDN IPv4 addresses: **[185.199.108.153](https://www.virustotal.com/gui/ip-address/185.199.108.153)**, **[185.199.109.153](https://www.virustotal.com/gui/ip-address/185.199.109.153)**, **[185.199.110.153](https://www.virustotal.com/gui/ip-address/185.199.110.153)**, and **[185.199.111.153](https://www.virustotal.com/gui/ip-address/185.199.111.153)**.
* **Web Endpoints**: Associated endpoints **[https://www.ccpahc.ac.uk/](https://www.virustotal.com/gui/url/79482ec9b6600f4c6499fa5415366c3780984ee9952b9bb7b3e6b2aaf1bf4453)** (0/93 detections) and **[http://ccpahc.ac.uk/](https://www.virustotal.com/gui/url/7d772f8a63f64bfcb9c047dbbf42f38ac023e5eaa37aa96846282ab40af8f6bd)** (0/96 detections) show no indicators of hosting malicious scripts, phishing lures, or payload delivery modules.
* **Subdomain Architecture**: The registered subdomain **[www.ccpahc.ac.uk](https://www.virustotal.com/gui/domain/www.ccpahc.ac.uk)** mirrors the main host with zero reported vendor flags.

No malicious files, malicious network communications, or compromise vectors were identified during this assessment cycle.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence correlations and telemetry analysis:
* **Attribution**: No Advanced Persistent Threat (APT) groups, financial crime groups, or cybercrime syndicates are associated with **[ccpahc.ac.uk](https://www.virustotal.com/gui/domain/ccpahc.ac.uk)** or its associated subdomain **[www.ccpahc.ac.uk](https://www.virustotal.com/gui/domain/www.ccpahc.ac.uk)**.
* **Active Campaigns**: There is no historical or current evidence linking this domain to active threat campaigns, command-and-control (C2) operations, spear-phishing activities, or credential harvesting infrastructure.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Maintain Standard Monitoring**: Continue regular DNS logging and TLS/SSL certificate monitoring for **[ccpahc.ac.uk](https://www.virustotal.com/gui/domain/ccpahc.ac.uk)** and **[www.ccpahc.ac.uk](https://www.virustotal.com/gui/domain/www.ccpahc.ac.uk)** to detect unauthorized DNS changes or sub-domain hijacking attempts.
2. **CDN Infrastructure Caution**: Do **not** block the IP addresses **[185.199.108.153](https://www.virustotal.com/gui/ip-address/185.199.108.153)**, **[185.199.109.153](https://www.virustotal.com/gui/ip-address/185.199.109.153)**, **[185.199.110.153](https://www.virustotal.com/gui/ip-address/185.199.110.153)**, or **[185.199.111.153](https://www.virustotal.com/gui/ip-address/185.199.111.153)** at enterprise firewalls, as these belong to GitHub's shared global CDN infrastructure. Blocking them could cause collateral impact to legitimate GitHub Pages hosted services.

### Draft YARA Rule Syntax
Below is a proactive threat hunting YARA rule designed to inspect endpoints and network artifacts for potential unauthorized domain references or spoofing activity targeting this asset:

```yara
rule Hunt_CCPAHC_Domain_Strings {
    meta:
        description = "Detects hardcoded references to ccpahc.ac.uk infrastructure in binaries or memory dumps"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        target_domain = "ccpahc.ac.uk"
    strings:
        $d1 = "ccpahc.ac.uk" ascii wide nocase
        $d2 = "www.ccpahc.ac.uk" ascii wide nocase
        $u1 = "https://www.ccpahc.ac.uk/" ascii wide nocase
        $u2 = "http://ccpahc.ac.uk/" ascii wide nocase
    condition:
        any of them
}
```

### Network Indicators & Monitoring List
*(Note: Listed below for situational awareness and log hunting. Blocking is not recommended due to the shared CDN nature of the IP addresses).*

* **Target Domains / Hosts**:
  * **[ccpahc.ac.uk](https://www.virustotal.com/gui/domain/ccpahc.ac.uk)**
  * **[www.ccpahc.ac.uk](https://www.virustotal.com/gui/domain/www.ccpahc.ac.uk)**
* **Associated Web URLs**:
  * **[https://www.ccpahc.ac.uk/](https://www.virustotal.com/gui/url/79482ec9b6600f4c6499fa5415366c3780984ee9952b9bb7b3e6b2aaf1bf4453)**
  * **[http://ccpahc.ac.uk/](https://www.virustotal.com/gui/url/7d772f8a63f64bfcb9c047dbbf42f38ac023e5eaa37aa96846282ab40af8f6bd)**
* **Observed Hosting IPs (GitHub Pages)**:
  * **[185.199.108.153](https://www.virustotal.com/gui/ip-address/185.199.108.153)**
  * **[185.199.109.153](https://www.virustotal.com/gui/ip-address/185.199.109.153)**
  * **[185.199.110.153](https://www.virustotal.com/gui/ip-address/185.199.110.153)**
  * **[185.199.111.153](https://www.virustotal.com/gui/ip-address/185.199.111.153)**

---

## IV. Key Threats Identified

No malicious files, payloads, or threats were present in the provided dataset. 

* **Critical Severity Threats**: None identified.
* **High Severity Threats**: None identified.
* **Medium Severity Threats**: None identified.
* **Low Severity Threats**: None identified.

---

## V. Undetected/Benign Observations

Analysis of all observed infrastructure elements confirms legitimate, non-malicious operational parameters:

1. **Domain & Subdomains**:
   * **[ccpahc.ac.uk](https://www.virustotal.com/gui/domain/ccpahc.ac.uk)**: Evaluated across 91 security vendor engines; 0 flagged it as malicious or suspicious. Appears to be an academic/research domain under the UK Higher Education (`.ac.uk`) top-level domain space.
   * **[www.ccpahc.ac.uk](https://www.virustotal.com/gui/domain/www.ccpahc.ac.uk)**: Functioning as the standard web hostname alias for the target domain with no elevated risk indicators.

2. **Web Endpoints**:
   * **[https://www.ccpahc.ac.uk/](https://www.virustotal.com/gui/url/79482ec9b6600f4c6499fa5415366c3780984ee9952b9bb7b3e6b2aaf1bf4453)** (0/93 detections): Confirmed clean, operating via secure HTTP over TLS.
   * **[http://ccpahc.ac.uk/](https://www.virustotal.com/gui/url/7d772f8a63f64bfcb9c047dbbf42f38ac023e5eaa37aa96846282ab40af8f6bd)** (0/96 detections): Confirmed clean unencrypted baseline HTTP endpoint, typically redirecting traffic to HTTPS.

3. **Resolved Infrastructure (IP Addresses)**:
   * **[185.199.108.153](https://www.virustotal.com/gui/ip-address/185.199.108.153)**, **[185.199.109.153](https://www.virustotal.com/gui/ip-address/185.199.109.153)**, **[185.199.110.153](https://www.virustotal.com/gui/ip-address/185.199.110.153)**, and **[185.199.111.153](https://www.virustotal.com/gui/ip-address/185.199.111.153)**: These IP addresses belong to the standard GitHub Pages IP range (`185.199.108.0/22`). Resolution history dated January 18, 2025, reflects standard static web hosting deployment patterns for open-source or academic web projects.

---

## Target (DOMAIN): [ccpahc.ac.uk](https://www.virustotal.com/gui/domain/ccpahc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.ccpahc.ac.uk/](https://www.virustotal.com/gui/url/79482ec9b6600f4c6499fa5415366c3780984ee9952b9bb7b3e6b2aaf1bf4453) *(Verdict: 0/93 malicious)*
  - [http://ccpahc.ac.uk/](https://www.virustotal.com/gui/url/7d772f8a63f64bfcb9c047dbbf42f38ac023e5eaa37aa96846282ab40af8f6bd) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [185.199.111.153](https://www.virustotal.com/gui/ip-address/185.199.111.153) *(Date: 2025-01-18)*
  - [185.199.109.153](https://www.virustotal.com/gui/ip-address/185.199.109.153) *(Date: 2025-01-18)*
  - [185.199.108.153](https://www.virustotal.com/gui/ip-address/185.199.108.153) *(Date: 2025-01-18)*
  - [185.199.110.153](https://www.virustotal.com/gui/ip-address/185.199.110.153) *(Date: 2025-01-18)*
- **Subdomains**:
  - [www.ccpahc.ac.uk](https://www.virustotal.com/gui/domain/www.ccpahc.ac.uk)
---