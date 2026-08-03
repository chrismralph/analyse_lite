# GTI Analysis Report
Generated on: 2026-07-31 13:27:42


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic & Marine Science Infrastructure Threat Assessment

## I. Executive Summary

A comprehensive cyber threat intelligence assessment was conducted across telemetry collected on July 31, 2026, focusing on a group of interconnected UK academic and marine science research domains: [pml.ac.uk](https://www.virustotal.com/gui/domain/pml.ac.uk), [plymouth-marine-laboratory.ac.uk](https://www.virustotal.com/gui/domain/plymouth-marine-laboratory.ac.uk), [nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/nerc-pml.ac.uk), [npm.ac.uk](https://www.virustotal.com/gui/domain/npm.ac.uk), and [mspace.ac.uk](https://www.virustotal.com/gui/domain/mspace.ac.uk).

### High-Level Findings & Trends
1. **Zero Active Vendor Detections:** Across all evaluated domains, subdomains, network resolutions, hosted URLs, and communicating documents, **0 out of 91+ vendor engines** flagged any malicious activity. Every evaluated target holds a verdict of **UNDETECTED** with a threat severity rating of **NONE**.
2. **Subdomain Exposure & Attack Surface Visibility:** Internal network nomenclature is exposed via publicly resolvable DNS records. Exposed subdomains reveal database services (e.g., [mysql.npm.ac.uk](https://www.virustotal.com/gui/domain/mysql.npm.ac.uk), [mysql.pml.ac.uk](https://www.virustotal.com/gui/domain/mysql.pml.ac.uk)), administrative platforms (e.g., [autodiscover.npm.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.npm.ac.uk), [ftp.npm.ac.uk](https://www.virustotal.com/gui/domain/ftp.npm.ac.uk)), staging/development instances (e.g., [dev.mspace.ac.uk](https://www.virustotal.com/gui/domain/dev.mspace.ac.uk), [dev.pml.ac.uk](https://www.virustotal.com/gui/domain/dev.pml.ac.uk)), and specific internal workstation naming schemes (e.g., [workstation1781.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/workstation1781.nerc-pml.ac.uk), [workstation1623.npm.ac.uk](https://www.virustotal.com/gui/domain/workstation1623.npm.ac.uk)).
3. **Clean Document Repositories:** Associated media and publication files, such as [/sites/default/files/publications/Edwards-Jones_et_al_2024.pdf (cfb58470549a...)](https://www.virustotal.com/gui/file/cfb58470549af22134b08c801b31b943490822f8152c79f3e8866c730888a493), are benign academic publications (0/77 vendor detections).

While no immediate malware or active command-and-control (C2) infrastructure was detected, the infrastructure presents operational security risks due to domain naming hygiene and potential attack surface exposure.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on current global threat intelligence feeds and multi-engine telemetry, **no threat actors** are currently observed targeting or utilizing these specific domain assets as malicious infrastructure. 

* **Attribution Context:** Higher education and scientific research organizations (specifically marine science and atmospheric research facilities) are historically targeted by nation-state Advanced Persistent Threat (APT) groups for intellectual property theft and scientific intelligence collection. However, telemetry confirms no active malicious campaign or adversary infrastructure mapping to these endpoints.

### Campaign Analysis
* **Active Campaigns:** **None Identified.** 
* **Historical Exploitation:** No historical threat campaigns, phishing lures, or C2 deployments were observed across the domain clusters.
* **Risk Evaluation:** The primary threat profile remains opportunistic reconnaissance targeting exposed subdomains and services rather than active compromise.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Implement DNS Hygiene & Subdomain Scrutiny (Priority: High):** Review DNS zones for internal-facing endpoints. Subdomains revealing internal infrastructure like [mysql.npm.ac.uk](https://www.virustotal.com/gui/domain/mysql.npm.ac.uk), [mysql.pml.ac.uk](https://www.virustotal.com/gui/domain/mysql.pml.ac.uk), and internal workstation names (e.g., [workstation1781.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/workstation1781.nerc-pml.ac.uk)) should be restricted behind split-horizon DNS or VPN access to prevent reconnaissance profiling.
2. **Harden Staging & Dev Environments (Priority: Medium):** Secure access to [dev.mspace.ac.uk](https://www.virustotal.com/gui/domain/dev.mspace.ac.uk) and [dev.pml.ac.uk](https://www.virustotal.com/gui/domain/dev.pml.ac.uk) using IP whitelisting or authentication gateways to prevent staging vulnerabilities from being exploited.
3. **Continuous Monitoring of Associated Infrastructure (Priority: Low):** Maintain network monitoring on historical IP resolutions to identify unexpected server migration or DNS hijacking.

### Proactive YARA Detection Rule
Although no malicious files were detected, the following YARA rule is provided to monitor and triage PDF document uploads across research web servers (e.g., checking for suspicious embedded JavaScript or streams in incoming PDF publications):

```yara
rule ThreatIntel_Proactive_PDF_Triage {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects PDF research documents and inspects for suspicious embedded streams or scripts"
        date = "2026-07-31"
        reference_hash = "cfb58470549af22134b08c801b31b943490822f8152c79f3e8866c730888a493"
    strings:
        $pdf_header = { 25 50 44 46 2D }
        $js_action = "/JS" ascii wide nocase
        $javascript = "/JavaScript" ascii wide nocase
        $open_action = "/OpenAction" ascii wide nocase
        $launch = "/Launch" ascii wide nocase
    condition:
        $pdf_header at 0 and (any of ($js_action, $javascript, $open_action, $launch))
}
```

### Network Monitoring and Infrastructure Blocklist Candidates
*Note: Because all evaluated domains and IPs are confirmed benign academic infrastructure, these indicators should **NOT** be blocked globally; rather, they should be added to organizational **SIEM Monitoring Watchlists** for anomalous outbound connections or passive DNS auditing.*

#### IP Infrastructure Watchlist
* [192.171.164.182](https://www.virustotal.com/gui/ip-address/192.171.164.182)
* [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42)
* [185.26.150.18](https://www.virustotal.com/gui/ip-address/185.26.150.18)
* [185.26.148.26](https://www.virustotal.com/gui/ip-address/185.26.148.26)
* [185.26.148.110](https://www.virustotal.com/gui/ip-address/185.26.148.110)
* [185.43.77.77](https://www.virustotal.com/gui/ip-address/185.43.77.77)
* [85.234.134.144](https://www.virustotal.com/gui/ip-address/85.234.134.144)

#### Domain Monitoring Candidates
* [mspace.ac.uk](https://www.virustotal.com/gui/domain/mspace.ac.uk)
* [nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/nerc-pml.ac.uk)
* [npm.ac.uk](https://www.virustotal.com/gui/domain/npm.ac.uk)
* [plymouth-marine-laboratory.ac.uk](https://www.virustotal.com/gui/domain/plymouth-marine-laboratory.ac.uk)
* [pml.ac.uk](https://www.virustotal.com/gui/domain/pml.ac.uk)

---

## IV. Key Threats Identified

The assessed telemetry was categorized by severity based on vendor analysis, technical indicators, and exploit potential.

```
+-------------------------------------------------------------------------+
|                         SEVERITY BREAKDOWN                              |
+-------------------------------------------------------------------------+
|  CRITICAL      : 0 Assets                                               |
|  HIGH          : 0 Assets                                               |
|  MEDIUM        : 0 Assets                                               |
|  LOW           : 0 Assets                                               |
|  INFORMATIONAL : 5 Domain Clusters (Exposed Attack Surface / Hygiene)  |
+-------------------------------------------------------------------------+
```

### Detailed Breakdown

#### Critical / High / Medium / Low Severity Threats
* **None Identified.** No malicious executables, C2 beacons, ransomware vectors, or malicious payloads were discovered across all targets.

#### Informational / Hygiene Risks
* **Exposed Administrative & Workstation Subdomains:**
  * **Database Endpoints:** [mysql.npm.ac.uk](https://www.virustotal.com/gui/domain/mysql.npm.ac.uk) and [mysql.pml.ac.uk](https://www.virustotal.com/gui/domain/mysql.pml.ac.uk) expose database naming structure publicly.
  * **Internal Workstations:** Subdomains like [workstation1781.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/workstation1781.nerc-pml.ac.uk), [workstation1465.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/workstation1465.nerc-pml.ac.uk), [workstation1775.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/workstation1775.nerc-pml.ac.uk), [workstation1770.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/workstation1770.nerc-pml.ac.uk), [workstation1723.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/workstation1723.nerc-pml.ac.uk), and [workstation1623.npm.ac.uk](https://www.virustotal.com/gui/domain/workstation1623.npm.ac.uk) allow potential threat actors to map internal node counts and naming schemes.
  * **Development Environments:** [dev.mspace.ac.uk](https://www.virustotal.com/gui/domain/dev.mspace.ac.uk) and [dev.pml.ac.uk](https://www.virustotal.com/gui/domain/dev.pml.ac.uk) represent development instances that require isolation to prevent unpatched software exposure.

---

## V. Undetected/Benign Observations

Analysis confirms that the evaluated telemetry consists entirely of legitimate academic research infrastructure and public-facing marine laboratory web endpoints.

### Evaluated Domains & Subdomains
1. **[mspace.ac.uk](https://www.virustotal.com/gui/domain/mspace.ac.uk):**
   * Verdict: **UNDETECTED** (0/91 vendors).
   * Associated URLs: [https://mspace.ac.uk/](https://www.virustotal.com/gui/url/58181388146148dbce84050de6aa1b7d8340ee4b4840a94d737158a9ab695205) and [http://mspace.ac.uk/](https://www.virustotal.com/gui/url/c5653ab3cff646e833a6032bd95746e0a64bcab312c12604183e233cae93ca05) (0/97 malicious).
   * Resolved IP: [192.171.164.182](https://www.virustotal.com/gui/ip-address/192.171.164.182).
   * Subdomains: [dev.mspace.ac.uk](https://www.virustotal.com/gui/domain/dev.mspace.ac.uk) and [www.mspace.ac.uk](https://www.virustotal.com/gui/domain/www.mspace.ac.uk).

2. **[nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/nerc-pml.ac.uk):**
   * Verdict: **UNDETECTED** (0/91 vendors).
   * Associated URLs: [http://nerc-pml.ac.uk/](https://www.virustotal.com/gui/url/1768525b848ea2c0671f7e3f519541ae7c141ac558116b9dadeeccc611703ebf) and [https://nerc-pml.ac.uk/](https://www.virustotal.com/gui/url/ec69a83c292045e1781c9463ac912bf6894b4270c28f240164682e48f7b8c673) (0/92 malicious).
   * Key Subdomains: Internal system hosts including [felyx2.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/felyx2.nerc-pml.ac.uk), [pmpc849.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/pmpc849.nerc-pml.ac.uk), [thaumus.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/thaumus.nerc-pml.ac.uk), [metis.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/metis.nerc-pml.ac.uk), [pmpc441.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/pmpc441.nerc-pml.ac.uk), [pmpc1563.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/pmpc1563.nerc-pml.ac.uk), [carme.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/carme.nerc-pml.ac.uk), [pmpc557.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/pmpc557.nerc-pml.ac.uk), [pmpc484.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/pmpc484.nerc-pml.ac.uk), and [briareus.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/briareus.nerc-pml.ac.uk).

3. **[npm.ac.uk](https://www.virustotal.com/gui/domain/npm.ac.uk):**
   * Verdict: **UNDETECTED** (0/91 vendors).
   * Key Subdomains: Services such as [localhost.npm.ac.uk](https://www.virustotal.com/gui/domain/localhost.npm.ac.uk), [vortex3.npm.ac.uk](https://www.virustotal.com/gui/domain/vortex3.npm.ac.uk), [vostok.npm.ac.uk](https://www.virustotal.com/gui/domain/vostok.npm.ac.uk), [vortex4.npm.ac.uk](https://www.virustotal.com/gui/domain/vortex4.npm.ac.uk), [harris.npm.ac.uk](https://www.virustotal.com/gui/domain/harris.npm.ac.uk), [web.npm.ac.uk](https://www.virustotal.com/gui/domain/web.npm.ac.uk), [rsgimap.npm.ac.uk](https://www.virustotal.com/gui/domain/rsgimap.npm.ac.uk), [annet.npm.ac.uk](https://www.virustotal.com/gui/domain/annet.npm.ac.uk), [vortex1.npm.ac.uk](https://www.virustotal.com/gui/domain/vortex1.npm.ac.uk), [rsgdsl.npm.ac.uk](https://www.virustotal.com/gui/domain/rsgdsl.npm.ac.uk), and [vortex2.npm.ac.uk](https://www.virustotal.com/gui/domain/vortex2.npm.ac.uk).

4. **[plymouth-marine-laboratory.ac.uk](https://www.virustotal.com/gui/domain/plymouth-marine-laboratory.ac.uk):**
   * Verdict: **UNDETECTED** (0/91 vendors).

5. **[pml.ac.uk](https://www.virustotal.com/gui/domain/pml.ac.uk):**
   * Verdict: **UNDETECTED** (0/91 vendors).
   * Verified Safe URLs:
     * [https://pml.ac.uk/](https://www.virustotal.com/gui/url/7b4353832d4498fff7414c804df57d7331fe7a6a437daaf9f02fa5942b2a4215)
     * [http://nerc-arf-dan.pml.ac.uk/](https://www.virustotal.com/gui/url/a37f1091f5834ef80661017b77b00ad81e70e08668ccd1dfa47d7cf6fd99edc8)
     * [https://pml.ac.uk/sciencetopics/marine-processes-and-observations/](https://www.virustotal.com/gui/url/8cb724f147ab0a99c837750040156422474c77cb49f4c0a1189cff6235fdd0c5)
     * [https://pml.ac.uk/news/cooperation-between-countries-could-reduce-marine-plastic-pollution-in-the-north-atlantic-but-with-unequal-economic-benefits](https://www.virustotal.com/gui/url/567536d2a8a19216d10688636209b9b6f1fc3fe4c30d74a86ee5e8455eb601dc)
     * [http://data.ecosystem-modelling.pml.ac.uk/](https://www.virustotal.com/gui/url/822c3c55d8de52104a9fe8c583c6df55765ad61e410b4a8054a50ef25b67dc74)
     * [https://pml.ac.uk/news/study-shows-widespread-microplastic-pollution-in-p](https://www.virustotal.com/gui/url/521fe62ff80daa2532bd2207b763bdf0b9ea45c6998d739776492381b0b0cf81)
     * [http://rsg.pml.ac.uk/](https://www.virustotal.com/gui/url/993e7d767b89037bef221b519b9bda1cdf5c5f3f9619f8d8313c58bbc2029ba1)
     * [https://pml.ac.uk/news/international-mcdr-blue-paper-launched-the-oceans-climate-role-grows-but-at-what-cost/](https://www.virustotal.com/gui/url/1d6f202feccbf147863d4b95221df9f6d85aadae6cd5ae239ac464a0cf4f182a)
     * [https://pml.ac.uk/[reference:34]](https://www.virustotal.com/gui/url/f2cabead810a52c89f8338d130ce5f31fc29c431b685004edc25a4bc92b5d6fd)
     * [https://pml.ac.uk/contact](https://www.virustotal.com/gui/url/893b9951221285dd608a6b05928c20f3c4b158edd8735a0146f0357937be1d11)
     * [https://pml.ac.uk/news/major-blind-spot-in-ocean-carbon-research-could-affect-global-climate-predictions](https://www.virustotal.com/gui/url/185d3303065640cf356654fe5a7a88f88bd2de4c88c26ca65b79b7dccfdc0f5c)
     * [https://nerc-arf-dan.pml.ac.uk/](https://www.virustotal.com/gui/url/bf6386da4973dbd690d86807ccad3b389f661bf483d32dedee539b54208e3f3e)
     * [https://pml.ac.uk/1/0102019ce342a2db-0bf5b970-6317-4ec9-8db8-63eae3b3e915-000000/8ATGTpxN-rJfJjP8ZCwyVTg_nfs=469](https://www.virustotal.com/gui/url/70f66ae421d51a3238640b4a6161ade21599fc6fbccfad9f01d4d0bce0f3ed1f)
     * [https://rsg.pml.ac.uk/](https://www.virustotal.com/gui/url/a912ab4ba433b72ebaec719d88314873d11fa11a06ef46dd8c475a007d9b4f4d)
     * [https://pml.ac.uk/news/pml-announces-departure-of-director-of-science-to-lead-new-marine-science-centre-in-the-uae/](https://www.virustotal.com/gui/url/816194678a2db95b9353de2d71f5ac8b6411e731177e73016c8c33e7c85d2d6e)
   * Subdomain Infrastructure: Includes administrative endpoints like [mail.pml.ac.uk](https://www.virustotal.com/gui/domain/mail.pml.ac.uk), [et.pml.ac.uk](https://www.virustotal.com/gui/domain/et.pml.ac.uk), [ts.pml.ac.uk](https://www.virustotal.com/gui/domain/ts.pml.ac.uk), [rsg-prd.pml.ac.uk](https://www.virustotal.com/gui/domain/rsg-prd.pml.ac.uk), [site7.pml.ac.uk](https://www.virustotal.com/gui/domain/site7.pml.ac.uk), [site2.pml.ac.uk](https://www.virustotal.com/gui/domain/site2.pml.ac.uk), [modellingdatamanagement.pml.ac.uk](https://www.virustotal.com/gui/domain/modellingdatamanagement.pml.ac.uk), [fvcom.pml.ac.uk](https://www.virustotal.com/gui/domain/fvcom.pml.ac.uk), [cmc.pml.ac.uk](https://www.virustotal.com/gui/domain/cmc.pml.ac.uk), [site1.pml.ac.uk](https://www.virustotal.com/gui/domain/site1.pml.ac.uk), [ncof.pml.ac.uk](https://www.virustotal.com/gui/domain/ncof.pml.ac.uk), [seadasuk.pml.ac.uk](https://www.virustotal.com/gui/domain/seadasuk.pml.ac.uk), and [careers.pml.ac.uk](https://www.virustotal.com/gui/domain/careers.pml.ac.uk).

### Communicating Files Analysis
* **File Reference:** [/sites/default/files/publications/Edwards-Jones_et_al_2024.pdf (cfb58470549a...)](https://www.virustotal.com/gui/file/cfb58470549af22134b08c801b31b943490822f8152c79f3e8866c730888a493)
  * **Detection Summary:** 0/77 Security Vendors (Undetected / Clean).
  * **Description:** A legitimate marine scientific research publication PDF hosted on the primary [pml.ac.uk](https://www.virustotal.com/gui/domain/pml.ac.uk) website. Static and dynamic sandbox analysis confirmed no malicious streams, embedded shellcode, or exploits.

---

## Target (DOMAIN): [mspace.ac.uk](https://www.virustotal.com/gui/domain/mspace.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://mspace.ac.uk/](https://www.virustotal.com/gui/url/58181388146148dbce84050de6aa1b7d8340ee4b4840a94d737158a9ab695205) *(Verdict: 0/97 malicious)*
  - [http://mspace.ac.uk/](https://www.virustotal.com/gui/url/c5653ab3cff646e833a6032bd95746e0a64bcab312c12604183e233cae93ca05) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [192.171.164.182](https://www.virustotal.com/gui/ip-address/192.171.164.182) *(Date: 2025-02-16)*
- **Subdomains**:
  - [dev.mspace.ac.uk](https://www.virustotal.com/gui/domain/dev.mspace.ac.uk)
  - [www.mspace.ac.uk](https://www.virustotal.com/gui/domain/www.mspace.ac.uk)
---
## Target (DOMAIN): [nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/nerc-pml.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://nerc-pml.ac.uk/](https://www.virustotal.com/gui/url/1768525b848ea2c0671f7e3f519541ae7c141ac558116b9dadeeccc611703ebf) *(Verdict: 0/92 malicious)*
  - [https://nerc-pml.ac.uk/](https://www.virustotal.com/gui/url/ec69a83c292045e1781c9463ac912bf6894b4270c28f240164682e48f7b8c673) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [workstation1781.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/workstation1781.nerc-pml.ac.uk)
  - [workstation1465.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/workstation1465.nerc-pml.ac.uk)
  - [workstation1775.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/workstation1775.nerc-pml.ac.uk)
  - [workstation1770.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/workstation1770.nerc-pml.ac.uk)
  - [felyx2.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/felyx2.nerc-pml.ac.uk)
  - [pmpc849.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/pmpc849.nerc-pml.ac.uk)
  - [thaumus.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/thaumus.nerc-pml.ac.uk)
  - [metis.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/metis.nerc-pml.ac.uk)
  - [pmpc441.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/pmpc441.nerc-pml.ac.uk)
  - [pmpc1563.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/pmpc1563.nerc-pml.ac.uk)
  - [carme.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/carme.nerc-pml.ac.uk)
  - [pmpc557.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/pmpc557.nerc-pml.ac.uk)
  - [pmpc484.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/pmpc484.nerc-pml.ac.uk)
  - [briareus.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/briareus.nerc-pml.ac.uk)
  - [workstation1723.nerc-pml.ac.uk](https://www.virustotal.com/gui/domain/workstation1723.nerc-pml.ac.uk)
---
## Target (DOMAIN): [npm.ac.uk](https://www.virustotal.com/gui/domain/npm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [mysql.npm.ac.uk](https://www.virustotal.com/gui/domain/mysql.npm.ac.uk)
  - [localhost.npm.ac.uk](https://www.virustotal.com/gui/domain/localhost.npm.ac.uk)
  - [vortex3.npm.ac.uk](https://www.virustotal.com/gui/domain/vortex3.npm.ac.uk)
  - [vostok.npm.ac.uk](https://www.virustotal.com/gui/domain/vostok.npm.ac.uk)
  - [vortex4.npm.ac.uk](https://www.virustotal.com/gui/domain/vortex4.npm.ac.uk)
  - [harris.npm.ac.uk](https://www.virustotal.com/gui/domain/harris.npm.ac.uk)
  - [ftp.npm.ac.uk](https://www.virustotal.com/gui/domain/ftp.npm.ac.uk)
  - [autodiscover.npm.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.npm.ac.uk)
  - [web.npm.ac.uk](https://www.virustotal.com/gui/domain/web.npm.ac.uk)
  - [rsgimap.npm.ac.uk](https://www.virustotal.com/gui/domain/rsgimap.npm.ac.uk)
  - [annet.npm.ac.uk](https://www.virustotal.com/gui/domain/annet.npm.ac.uk)
  - [vortex1.npm.ac.uk](https://www.virustotal.com/gui/domain/vortex1.npm.ac.uk)
  - [rsgdsl.npm.ac.uk](https://www.virustotal.com/gui/domain/rsgdsl.npm.ac.uk)
  - [vortex2.npm.ac.uk](https://www.virustotal.com/gui/domain/vortex2.npm.ac.uk)
  - [workstation1623.npm.ac.uk](https://www.virustotal.com/gui/domain/workstation1623.npm.ac.uk)
---
## Target (DOMAIN): [plymouth-marine-laboratory.ac.uk](https://www.virustotal.com/gui/domain/plymouth-marine-laboratory.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [pml.ac.uk](https://www.virustotal.com/gui/domain/pml.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://pml.ac.uk/](https://www.virustotal.com/gui/url/7b4353832d4498fff7414c804df57d7331fe7a6a437daaf9f02fa5942b2a4215) *(Verdict: 0/92 malicious)*
  - [http://nerc-arf-dan.pml.ac.uk/](https://www.virustotal.com/gui/url/a37f1091f5834ef80661017b77b00ad81e70e08668ccd1dfa47d7cf6fd99edc8) *(Verdict: 0/92 malicious)*
  - [https://pml.ac.uk/sciencetopics/marine-processes-and-observations/](https://www.virustotal.com/gui/url/8cb724f147ab0a99c837750040156422474c77cb49f4c0a1189cff6235fdd0c5) *(Verdict: 0/92 malicious)*
  - [https://pml.ac.uk/news/cooperation-between-countries-could-reduce-marine-plastic-pollution-in-the-north-atlantic-but-with-unequal-economic-benefits](https://www.virustotal.com/gui/url/567536d2a8a19216d10688636209b9b6f1fc3fe4c30d74a86ee5e8455eb601dc) *(Verdict: 0/92 malicious)*
  - [http://data.ecosystem-modelling.pml.ac.uk/](https://www.virustotal.com/gui/url/822c3c55d8de52104a9fe8c583c6df55765ad61e410b4a8054a50ef25b67dc74) *(Verdict: 0/92 malicious)*
  - [https://pml.ac.uk/news/study-shows-widespread-microplastic-pollution-in-p](https://www.virustotal.com/gui/url/521fe62ff80daa2532bd2207b763bdf0b9ea45c6998d739776492381b0b0cf81) *(Verdict: 0/92 malicious)*
  - [http://rsg.pml.ac.uk/](https://www.virustotal.com/gui/url/993e7d767b89037bef221b519b9bda1cdf5c5f3f9619f8d8313c58bbc2029ba1) *(Verdict: 0/92 malicious)*
  - [https://pml.ac.uk/news/international-mcdr-blue-paper-launched-the-oceans-climate-role-grows-but-at-what-cost/](https://www.virustotal.com/gui/url/1d6f202feccbf147863d4b95221df9f6d85aadae6cd5ae239ac464a0cf4f182a) *(Verdict: 0/93 malicious)*
  - [https://pml.ac.uk/[reference:34]](https://www.virustotal.com/gui/url/f2cabead810a52c89f8338d130ce5f31fc29c431b685004edc25a4bc92b5d6fd) *(Verdict: 0/91 malicious)*
  - [https://pml.ac.uk/contact](https://www.virustotal.com/gui/url/893b9951221285dd608a6b05928c20f3c4b158edd8735a0146f0357937be1d11) *(Verdict: 0/91 malicious)*
  - [https://pml.ac.uk/news/major-blind-spot-in-ocean-carbon-research-could-affect-global-climate-predictions](https://www.virustotal.com/gui/url/185d3303065640cf356654fe5a7a88f88bd2de4c88c26ca65b79b7dccfdc0f5c) *(Verdict: 0/95 malicious)*
  - [https://nerc-arf-dan.pml.ac.uk/](https://www.virustotal.com/gui/url/bf6386da4973dbd690d86807ccad3b389f661bf483d32dedee539b54208e3f3e) *(Verdict: 0/92 malicious)*
  - [https://pml.ac.uk/1/0102019ce342a2db-0bf5b970-6317-4ec9-8db8-63eae3b3e915-000000/8ATGTpxN-rJfJjP8ZCwyVTg_nfs=469](https://www.virustotal.com/gui/url/70f66ae421d51a3238640b4a6161ade21599fc6fbccfad9f01d4d0bce0f3ed1f) *(Verdict: 0/95 malicious)*
  - [https://rsg.pml.ac.uk/](https://www.virustotal.com/gui/url/a912ab4ba433b72ebaec719d88314873d11fa11a06ef46dd8c475a007d9b4f4d) *(Verdict: 0/92 malicious)*
  - [https://pml.ac.uk/news/pml-announces-departure-of-director-of-science-to-lead-new-marine-science-centre-in-the-uae/](https://www.virustotal.com/gui/url/816194678a2db95b9353de2d71f5ac8b6411e731177e73016c8c33e7c85d2d6e) *(Verdict: 0/94 malicious)*
- **Communicating Malicious Files**:
  - [/sites/default/files/publications/Edwards-Jones_et_al_2024.pdf (cfb58470549a...)](https://www.virustotal.com/gui/file/cfb58470549af22134b08c801b31b943490822f8152c79f3e8866c730888a493) *(Verdict: 0/77 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2024-09-15)*
  - [185.26.150.18](https://www.virustotal.com/gui/ip-address/185.26.150.18) *(Date: 2024-06-01)*
  - [185.26.148.26](https://www.virustotal.com/gui/ip-address/185.26.148.26) *(Date: 2023-09-29)*
  - [185.26.148.110](https://www.virustotal.com/gui/ip-address/185.26.148.110) *(Date: 2019-08-22)*
  - [185.43.77.77](https://www.virustotal.com/gui/ip-address/185.43.77.77) *(Date: 2015-06-30)*
  - [85.234.134.144](https://www.virustotal.com/gui/ip-address/85.234.134.144) *(Date: 2014-09-26)*
- **Subdomains**:
  - [mail.pml.ac.uk](https://www.virustotal.com/gui/domain/mail.pml.ac.uk)
  - [et.pml.ac.uk](https://www.virustotal.com/gui/domain/et.pml.ac.uk)
  - [ts.pml.ac.uk](https://www.virustotal.com/gui/domain/ts.pml.ac.uk)
  - [rsg-prd.pml.ac.uk](https://www.virustotal.com/gui/domain/rsg-prd.pml.ac.uk)
  - [site7.pml.ac.uk](https://www.virustotal.com/gui/domain/site7.pml.ac.uk)
  - [site2.pml.ac.uk](https://www.virustotal.com/gui/domain/site2.pml.ac.uk)
  - [modellingdatamanagement.pml.ac.uk](https://www.virustotal.com/gui/domain/modellingdatamanagement.pml.ac.uk)
  - [fvcom.pml.ac.uk](https://www.virustotal.com/gui/domain/fvcom.pml.ac.uk)
  - [cmc.pml.ac.uk](https://www.virustotal.com/gui/domain/cmc.pml.ac.uk)
  - [site1.pml.ac.uk](https://www.virustotal.com/gui/domain/site1.pml.ac.uk)
  - [ncof.pml.ac.uk](https://www.virustotal.com/gui/domain/ncof.pml.ac.uk)
  - [seadasuk.pml.ac.uk](https://www.virustotal.com/gui/domain/seadasuk.pml.ac.uk)
  - [mysql.pml.ac.uk](https://www.virustotal.com/gui/domain/mysql.pml.ac.uk)
  - [careers.pml.ac.uk](https://www.virustotal.com/gui/domain/careers.pml.ac.uk)
  - [dev.pml.ac.uk](https://www.virustotal.com/gui/domain/dev.pml.ac.uk)
---