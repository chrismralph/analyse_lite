# GTI Analysis Report
Generated on: 2026-07-31 13:38:07


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Target Evaluated:** [thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/thrive-skills.ac.uk)  
**Assessment Date:** July 31, 2026  
**Overall Threat Level:** **INFORMATIONAL / NONE** (0 Threat Detections across 91 Security Vendors)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the academic entity domain [thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/thrive-skills.ac.uk). Aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI) indicates a **NONE / CLEAN** risk posture, with **0 out of 91** security vendors flagging the primary domain or its associated infrastructure as malicious.

The host domain serves as an educational/academic endpoint (`.ac.uk` domain space in the United Kingdom). Historical network telemetry indicates multi-year infrastructure hosting transitions between European cloud IP ranges, specifically transitioning from IP [5.9.177.100](https://www.virustotal.com/gui/ip-address/5.9.177.100) (observed June 2025) to IP [167.235.11.224](https://www.virustotal.com/gui/ip-address/167.235.11.224) (observed May 2026). Associated endpoints, including [https://thrive-skills.ac.uk/](https://www.virustotal.com/gui/url/e072753c85f4f15102143437acd57ce1aead72ef9c798a8e2b91e6db001ed482) (0/94 vendor detections) and [http://thrive-skills.ac.uk/](https://www.virustotal.com/gui/url/50c75c7dbd076342cdbadd0b15c07cfdaa3ea00c3b3deb18f5e256f98b4a3bd1) (0/97 vendor detections), present no active malicious signatures, command-and-control (C2) activity, or malicious payload delivery mechanisms.

---

## II. Threat Actors and Campaigns

Based on current multi-engine intelligence telemetry, **no active Advanced Persistent Threat (APT) groups, known cybercrime syndicates, or specific malicious campaigns** are explicitly linked to [thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/thrive-skills.ac.uk) or its subdomains.

### Contextual Analysis
While no direct threat actor association exists in the dataset:
* **Target Sector Dynamics:** Academic and educational infrastructure (`.ac.uk`) is routinely targeted by credential harvesting campaigns (e.g., threat actors seeking access to institutional research, VPN credentials, or identity management portals).
* **Infra Abuse Risk:** Clean domain reputations on educational top-level domains make them potential candidates for typosquatting or sub-domain takeover if DNS records (such as those associated with [mail.thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/mail.thrive-skills.ac.uk)) are misconfigured.
* **Campaign Tracking:** Continuous passive DNS monitoring is recommended to ensure that [thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/thrive-skills.ac.uk) is not leveraged as a trusted hub in future spear-phishing campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **DNS & Infrastructure Monitoring:** Maintain regular passive DNS auditing on [thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/thrive-skills.ac.uk) and subdomains ([www.thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/www.thrive-skills.ac.uk) and [mail.thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/mail.thrive-skills.ac.uk)) to catch unauthorized IP migration away from legitimate hosts like [167.235.11.224](https://www.virustotal.com/gui/ip-address/167.235.11.224).
2. **Email Security Controls:** Implement strict SPF, DKIM, and DMARC enforcement policies on [mail.thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/mail.thrive-skills.ac.uk) to block domain spoofing attempts.
3. **Network Perimeter Visibility:** Include historic and active IP resolutions ([167.235.11.224](https://www.virustotal.com/gui/ip-address/167.235.11.224) and [5.9.177.100](https://www.virustotal.com/gui/ip-address/5.9.177.100)) in SIEM watchlist queries for anomalous outbound connections.

### Proactive Detection Rules (YARA)

The following proactive YARA rule is drafted for deployment on web proxies and email gateways to detect generic credential phishing templates abusing educational/skills portal branding referencing domain variants like [thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/thrive-skills.ac.uk):

```yara
rule Hunt_Academic_Phishing_ThriveSkills {
    meta:
        description = "Detects potential phishing pages or malicious scripts spoofing thrive-skills domain resources"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
        target_domain = "thrive-skills.ac.uk"

    strings:
        $domain_target = "thrive-skills.ac.uk" ascii wide nocase
        $sub_mail = "mail.thrive-skills.ac.uk" ascii wide nocase
        $sub_www = "www.thrive-skills.ac.uk" ascii wide nocase
        
        $phish_kw1 = "login" ascii wide nocase
        $phish_kw2 = "password" ascii wide nocase
        $phish_kw3 = "credential" ascii wide nocase

    condition:
        uint16(0) != 0x5A4D and
        any of ($domain_target, $sub_mail, $sub_www) and
        1 of ($phish_kw*)
}
```

### Network Blocklist & Watchlist Candidates

Because all assets are currently rated as benign (0 vendor detections), active blocking is **not recommended** to prevent operational disruption. Instead, these indicators should be added to an internal **Watchlist / Monitoring Category**:

| Asset Type | Indicator | Status / Assessment | Action Recommended |
| :--- | :--- | :--- | :--- |
| **Domain** | [thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/thrive-skills.ac.uk) | Clean (0/91) | Pass / Monitor |
| **Subdomain** | [mail.thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/mail.thrive-skills.ac.uk) | Clean | Monitor MX / Email Security |
| **Subdomain** | [www.thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/www.thrive-skills.ac.uk) | Clean | Pass |
| **URL** | [https://thrive-skills.ac.uk/](https://www.virustotal.com/gui/url/e072753c85f4f15102143437acd57ce1aead72ef9c798a8e2b91e6db001ed482) | Clean (0/94) | Pass |
| **URL** | [http://thrive-skills.ac.uk/](https://www.virustotal.com/gui/url/50c75c7dbd076342cdbadd0b15c07cfdaa3ea00c3b3deb18f5e256f98b4a3bd1) | Clean (0/97) | Pass |
| **IP Address** | [167.235.11.224](https://www.virustotal.com/gui/ip-address/167.235.11.224) | Active Host (2026-05-10) | Informational Watchlist |
| **IP Address** | [5.9.177.100](https://www.virustotal.com/gui/ip-address/5.9.177.100) | Historical Host (2025-06-27) | Informational Watchlist |

---

## IV. Key Threats Identified

A rigorous analysis of all telemetry entries yielded **no high, medium, or low-severity malicious files or payloads** directly associated with this domain.

### Severity Breakdown

* **CRITICAL SEVERITY THREATS:** None identified. No zero-day, ransomware, or active exploit activities observed.
* **HIGH SEVERITY THREATS:** None identified. No Trojan, C2 beacon, or banking malware artifacts located.
* **MEDIUM SEVERITY THREATS:** None identified. No adware, potentially unwanted applications (PUAs), or suspicious file drops recorded.
* **LOW SEVERITY THREATS:** None identified.

---

## V. Undetected / Benign Observations

All observed technical indicators connected to [thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/thrive-skills.ac.uk) are classified as benign or undetected by global threat intelligence feeds.

### Infrastructure & Telemetry Breakdown

1. **Primary Domain:**
   * **Domain:** [thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/thrive-skills.ac.uk)
   * **Verdict:** UNDETECTED (0/91 engine flags).
   * **Purpose:** Serves as the primary web domain for the organization.

2. **Web Endpoints:**
   * **[https://thrive-skills.ac.uk/](https://www.virustotal.com/gui/url/e072753c85f4f15102143437acd57ce1aead72ef9c798a8e2b91e6db001ed482)** (0/94 engines flagged as malicious).
   * **[http://thrive-skills.ac.uk/](https://www.virustotal.com/gui/url/50c75c7dbd076342cdbadd0b15c07cfdaa3ea00c3b3deb18f5e256f98b4a3bd1)** (0/97 engines flagged as malicious).
   * **Observation:** Standard web traffic endpoints operating securely over HTTP and HTTPS protocols.

3. **Subdomains:**
   * **[thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/thrive-skills.ac.uk)** (Apex domain entry).
   * **[www.thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/www.thrive-skills.ac.uk)** (Standard web portal redirection).
   * **[mail.thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/mail.thrive-skills.ac.uk)** (Dedicated mail routing hostname).

4. **IP Resolutions & Hosting Transitions:**
   * **[167.235.11.224](https://www.virustotal.com/gui/ip-address/167.235.11.224):** Most recent active resolution recorded on May 10, 2026. Hosted on Hetzner Online infrastructure.
   * **[5.9.177.100](https://www.virustotal.com/gui/ip-address/5.9.177.100):** Prior historical resolution recorded on June 27, 2025. Also associated with Hetzner Online hosting infrastructure.
   * **Observation:** The IP resolution shift indicates normal infrastructure maintenance/migration within the same hosting provider without malicious overlap.

**Conclusion:** [thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/thrive-skills.ac.uk) currently poses no active security threat to internal operations. Routine monitoring remains the recommended action plan.

---

## Target (DOMAIN): [thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/thrive-skills.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://thrive-skills.ac.uk/](https://www.virustotal.com/gui/url/e072753c85f4f15102143437acd57ce1aead72ef9c798a8e2b91e6db001ed482) *(Verdict: 0/94 malicious)*
  - [http://thrive-skills.ac.uk/](https://www.virustotal.com/gui/url/50c75c7dbd076342cdbadd0b15c07cfdaa3ea00c3b3deb18f5e256f98b4a3bd1) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [167.235.11.224](https://www.virustotal.com/gui/ip-address/167.235.11.224) *(Date: 2026-05-10)*
  - [5.9.177.100](https://www.virustotal.com/gui/ip-address/5.9.177.100) *(Date: 2025-06-27)*
- **Subdomains**:
  - [thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/thrive-skills.ac.uk)
  - [mail.thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/mail.thrive-skills.ac.uk)
  - [www.thrive-skills.ac.uk](https://www.virustotal.com/gui/domain/www.thrive-skills.ac.uk)
---