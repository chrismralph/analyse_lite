# GTI Analysis Report
Generated on: 2026-07-31 12:52:24


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Infrastructure & Domain Risk Assessment

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Target Analyzed:** `[bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/bristol-baptist.ac.uk)`  
**Date of Assessment:** July 31, 2026  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the academic domain `[bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/bristol-baptist.ac.uk)` using global threat telemetry from VirusTotal and Google Threat Intelligence (GTI). 

### Key Findings & Security Posture
* **Vendor Verdict & Severity:** The target domain `[bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/bristol-baptist.ac.uk)` currently maintains an **UNDETECTED** status with **0/91 security vendors** flagging it as malicious (**Severity: NONE**).
* **Associated Web Endpoints:** Both HTTP (`[http://bristol-baptist.ac.uk/](https://www.virustotal.com/gui/url/82100f49dab265657f7874ac27e98fcdc9e0c9c9a003ad8078a92108af7c5145)`) and HTTPS (`[https://www.bristol-baptist.ac.uk/](https://www.virustotal.com/gui/url/b94eb5bb6b30039d6b1ca8ab75b185f5fe2572fdb154a6063b23c87f2d59b61f)`) interfaces show 0 malicious detections out of 96 and 92 vendor scans, respectively.
* **Infrastructure Footprint:** Analysis of resolving infrastructure identifies historical mapping to IP `[93.93.135.80](https://www.virustotal.com/gui/ip-address/93.93.135.80)` (as of January 17, 2023). A total of 12 subdomains were mapped, revealing internal service structures including email infrastructure, a Unified Threat Management (UTM) device, a cloud Virtual Private Server (VPS), and remote learning systems.

### Assessment Conclusion
While the domain exhibits no active malicious indicators or security vendor flags, its publicly accessible administrative, security control, and cloud computing assets expose an expanded attack surface common to academic institutions.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution Analysis
Based on current GTI telemetry, **no active Threat Actors or explicit advanced persistent threat (APT) groups** are currently linked to `[bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/bristol-baptist.ac.uk)`. Additionally, no active malicious campaigns have been indexed that utilize this infrastructure as command-and-control (C2) or payload delivery channels.

### Sector Threat Landscape & Contextual Exposure
Although no explicit actor signature is active, educational and religious academic institutions represent prime targets for specific threat actor profiles:
1. **Initial Access Brokers (IABs) & Phishing Operators:** Academic mail services such as `[webmail.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/webmail.bristol-baptist.ac.uk)` and `[mail.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/mail.bristol-baptist.ac.uk)` are routinely targeted via credential harvesting campaigns. High user turnover (students/faculty) increases vulnerability to credential theft.
2. **Infrastructure Hijacking:** Cloud infrastructure revealed in subdomains—specifically `[debian-s-1vcpu-1gb-lon1-01.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/debian-s-1vcpu-1gb-lon1-01.bristol-baptist.ac.uk)` (a DigitalOcean 1 vCPU, 1GB RAM Debian droplet in London)—presents an exploitation target for threat actors seeking proxy nodes, cryptomining capability, or hosting space for malicious redirectors.
3. **Perimeter Appliance Exploitation:** The presence of `[utm.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/utm.bristol-baptist.ac.uk)` indicates an edge network gateway. Edge devices are frequently targeted by ransomware affiliates leveraging unpatched zero-day or N-day vulnerabilities for network ingress.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Audit and Secure Public Subdomains:**
   * Evaluate exposure on `[debian-s-1vcpu-1gb-lon1-01.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/debian-s-1vcpu-1gb-lon1-01.bristol-baptist.ac.uk)`. Ensure SSH access is restricted via key-based authentication and IP whitelisting.
   * Review DNS naming conventions: Remove development/internal hostnames like `[localhost.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/localhost.bristol-baptist.ac.uk)` from public DNS zones to minimize information disclosure.

2. **Perimeter Device Hardening:**
   * Restrict access to the administrative login interfaces of `[utm.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/utm.bristol-baptist.ac.uk)` behind a private VPN or IP allowlist. Ensure firmware is updated against known vulnerabilities.

3. **Email & Identity Security Controls:**
   * Enforce Multi-Factor Authentication (MFA) across all authentication endpoints associated with `[webmail.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/webmail.bristol-baptist.ac.uk)` and `[smail.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/smail.bristol-baptist.ac.uk)`.
   * Enforce strict SPF, DKIM, and DMARC (`p=reject`) policies on `[bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/bristol-baptist.ac.uk)` to prevent email domain spoofing.

### Detection Engineering: YARA Rule

The following draft YARA rule monitors for potential credential phishing templates targeting users of the institution's webmail systems.

```yara
rule Phish_Bristol_Baptist_Credential_Harvesting {
    meta:
        description = "Detects spoofed login pages and HTML phishing templates impersonating Bristol Baptist webmail systems"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        target_domain = "bristol-baptist.ac.uk"

    strings:
        $domain_str = "bristol-baptist.ac.uk" ascii wide nocase
        $phish_kw1 = "Webmail Sign In" ascii wide nocase
        $phish_kw2 = "Bristol Baptist College" ascii wide nocase
        $form_post = "<form action=" ascii wide nocase
        $input_pass = "type=\"password\"" ascii wide nocase

    condition:
        uint16(0) == 0x213C or uint16(0) == 0x6874 // HTML documents (<! or <ht)
        and $domain_str
        and 1 of ($phish_kw*)
        and $form_post
        and $input_pass
}
```

### Network Monitoring Candidates

While no entities are currently blocked, the following IPs, domains, and URLs should be ingested into Security Information and Event Management (SIEM) systems for monitoring:

| Asset Type | Indicator Value | Monitoring Purpose / Risk Profile |
| :--- | :--- | :--- |
| **Domain Target** | `[bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/bristol-baptist.ac.uk)` | Base institutional domain baseline |
| **IP Address** | `[93.93.135.80](https://www.virustotal.com/gui/ip-address/93.93.135.80)` | Resolved web server address (Historical evaluation) |
| **Edge Gateway Domain** | `[utm.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/utm.bristol-baptist.ac.uk)` | Perimeter firewall/UTM portal monitor |
| **Cloud Endpoint** | `[debian-s-1vcpu-1gb-lon1-01.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/debian-s-1vcpu-1gb-lon1-01.bristol-baptist.ac.uk)` | Cloud droplet asset tracking |
| **Mail Portals** | `[webmail.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/webmail.bristol-baptist.ac.uk)` | Authentication attempt monitoring |
| **Communicating URL** | `[https://www.bristol-baptist.ac.uk/](https://www.virustotal.com/gui/url/b94eb5bb6b30039d6b1ca8ab75b185f5fe2572fdb154a6063b23c87f2d59b61f)` | Web traffic baseline monitoring |
| **Communicating URL** | `[http://bristol-baptist.ac.uk/](https://www.virustotal.com/gui/url/82100f49dab265657f7874ac27e98fcdc9e0c9c9a003ad8078a92108af7c5145)` | Plaintext redirect/traffic check |

---

## IV. Key Threats Identified

A deep review of telemetry associated with the domain and its linked resources yields no malicious binaries, trojans, or compromised files.

```
+------------------------------------------------------------------+
|                   THREAT SEVERITY BREAKDOWN                      |
+------------------------------------------------------------------+
| Critical Severity :  0 Identified                                |
| High Severity     :  0 Identified                                |
| Medium Severity   :  0 Identified                                |
| Low / Info Risk   :  0 Malicious Files (Infrastructure Exposure) |
+------------------------------------------------------------------+
```

### Categorized Analysis of File Telemetry
* **Critical & High Severity Artifacts:** None observed in this dataset.
* **Medium & Low Severity Artifacts:** None observed.
* **Domain Security Verdict:** The domain `[bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/bristol-baptist.ac.uk)` shows a score of **0/91** vendor detections. The communicating URLs `[https://www.bristol-baptist.ac.uk/](https://www.virustotal.com/gui/url/b94eb5bb6b30039d6b1ca8ab75b185f5fe2572fdb154a6063b23c87f2d59b61f)` (0/92) and `[http://bristol-baptist.ac.uk/](https://www.virustotal.com/gui/url/82100f49dab265657f7874ac27e98fcdc9e0c9c9a003ad8078a92108af7c5145)` (0/96) are currently clear of malicious scripts, redirects, or malicious payloads.

---

## V. Undetected/Benign Observations

Analysis of the non-flagged infrastructure provides valuable insight into the operational environment and asset architecture of the target organization.

### Infrastructure & Subdomain Breakdown

#### 1. Network Infrastructure & Web Presence
* **Primary IP Resolution:** The domain resolves to `[93.93.135.80](https://www.virustotal.com/gui/ip-address/93.93.135.80)` (recorded 2023-01-17), which hosts the primary website services.
* **Web Endpoints:** `[www.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/www.bristol-baptist.ac.uk)`, `[http://bristol-baptist.ac.uk/](https://www.virustotal.com/gui/url/82100f49dab265657f7874ac27e98fcdc9e0c9c9a003ad8078a92108af7c5145)`, and `[https://www.bristol-baptist.ac.uk/](https://www.virustotal.com/gui/url/b94eb5bb6b30039d6b1ca8ab75b185f5fe2572fdb154a6063b23c87f2d59b61f)` serve benign, non-malicious content representing the primary institution site.

#### 2. Mail & Identity Services
* `[mail.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/mail.bristol-baptist.ac.uk)` & `[smail.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/smail.bristol-baptist.ac.uk)`: Primary mail routing interfaces.
* `[webmail.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/webmail.bristol-baptist.ac.uk)`: Client web-based email access interface.
* `[autodiscover.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.bristol-baptist.ac.uk)` & `[autoconfig.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.bristol-baptist.ac.uk)`: Service discovery endpoints for Microsoft Exchange / Thunderbird client automatic email setup.

#### 3. Operational & Cloud Infrastructure
* `[debian-s-1vcpu-1gb-lon1-01.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/debian-s-1vcpu-1gb-lon1-01.bristol-baptist.ac.uk)`: Directly maps to default naming conventions of a DigitalOcean VPS droplet (1 vCPU, 1GB RAM, hosted in London `lon1` region). Indicates usage of external cloud hosting alongside traditional hosting servers.
* `[utm.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/utm.bristol-baptist.ac.uk)`: Represents a Unified Threat Management perimeter appliance (e.g., Sophos, Fortinet, or Cyberoam UTM firewall), used for network perimeter protection and VPN connectivity.
* `[community-learning.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/community-learning.bristol-baptist.ac.uk)`: Institutional Learning Management System (LMS) or community portal endpoint.
* `[bcs.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/bcs.bristol-baptist.ac.uk)`, `[wifi.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/wifi.bristol-baptist.ac.uk)`, and `[localhost.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/localhost.bristol-baptist.ac.uk)`: Internal management subdomains, wireless portal authenticators, and loopback DNS entries.

### Operational Summary
All observed subdomains and communicating links are clean and consistent with routine institutional IT infrastructure. No indicators of compromise (IOCs) are associated with this asset at the present time. Standard security hygiene and surface management are recommended to maintain this posture.

---

## Target (DOMAIN): [bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/bristol-baptist.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.bristol-baptist.ac.uk/](https://www.virustotal.com/gui/url/b94eb5bb6b30039d6b1ca8ab75b185f5fe2572fdb154a6063b23c87f2d59b61f) *(Verdict: 0/92 malicious)*
  - [http://bristol-baptist.ac.uk/](https://www.virustotal.com/gui/url/82100f49dab265657f7874ac27e98fcdc9e0c9c9a003ad8078a92108af7c5145) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [93.93.135.80](https://www.virustotal.com/gui/ip-address/93.93.135.80) *(Date: 2023-01-17)*
- **Subdomains**:
  - [wifi.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/wifi.bristol-baptist.ac.uk)
  - [localhost.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/localhost.bristol-baptist.ac.uk)
  - [autoconfig.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.bristol-baptist.ac.uk)
  - [autodiscover.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.bristol-baptist.ac.uk)
  - [mail.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/mail.bristol-baptist.ac.uk)
  - [debian-s-1vcpu-1gb-lon1-01.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/debian-s-1vcpu-1gb-lon1-01.bristol-baptist.ac.uk)
  - [bcs.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/bcs.bristol-baptist.ac.uk)
  - [smail.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/smail.bristol-baptist.ac.uk)
  - [utm.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/utm.bristol-baptist.ac.uk)
  - [community-learning.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/community-learning.bristol-baptist.ac.uk)
  - [webmail.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/webmail.bristol-baptist.ac.uk)
  - [www.bristol-baptist.ac.uk](https://www.virustotal.com/gui/domain/www.bristol-baptist.ac.uk)
---