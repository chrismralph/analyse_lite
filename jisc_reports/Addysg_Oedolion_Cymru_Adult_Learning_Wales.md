# GTI Analysis Report
Generated on: 2026-07-31 12:17:21


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Scope:** Telemetry and Risk Analysis for Educational Domain Infrastructure ([alwcymru.ac.uk](https://www.virustotal.com/gui/domain/alwcymru.ac.uk) & [harlech.ac.uk](https://www.virustotal.com/gui/domain/harlech.ac.uk))

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on key academic domain assets, specifically focusing on [alwcymru.ac.uk](https://www.virustotal.com/gui/domain/alwcymru.ac.uk) and [harlech.ac.uk](https://www.virustotal.com/gui/domain/harlech.ac.uk). Across 91 security vendor engines aggregated via VirusTotal/GTI telemetry, both apex domains returned a clean evaluation verdict with **0 malicious detections** (**Assessment Verdict: UNDETECTED**, Severity: **NONE**).

While no immediate malicious activity or active payload distribution was identified, historical infrastructure mappings reveal significant internal domain expansion and exposure points associated with [harlech.ac.uk](https://www.virustotal.com/gui/domain/harlech.ac.uk). Historical DNS resolution connects [harlech.ac.uk](https://www.virustotal.com/gui/domain/harlech.ac.uk) to IP address [194.82.250.30](https://www.virustotal.com/gui/ip-address/194.82.250.30) (recorded on October 25, 2019), which belongs to the UK academic network backbone (JANET). 

A total of 15 subdomains were cataloged under [harlech.ac.uk](https://www.virustotal.com/gui/domain/harlech.ac.uk), including operational hosts such as [mailhost.harlech.ac.uk](https://www.virustotal.com/gui/domain/mailhost.harlech.ac.uk) and [ad10.harlech.ac.uk](https://www.virustotal.com/gui/domain/ad10.harlech.ac.uk), as well as unverified test nodes such as [test1.harlech.ac.uk](https://www.virustotal.com/gui/domain/test1.harlech.ac.uk) and [test3.harlech.ac.uk](https://www.virustotal.com/gui/domain/test3.harlech.ac.uk). Although these targets are currently benign, public-facing testing servers and legacy subdomains present a heightened surface area for potential subdomain takeover or targeted spear-phishing campaigns against educational institutions.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
At the time of analysis, **no known threat actors** (such as Advanced Persistent Threat groups or ransomware affiliates) have been explicitly tied to [alwcymru.ac.uk](https://www.virustotal.com/gui/domain/alwcymru.ac.uk) or [harlech.ac.uk](https://www.virustotal.com/gui/domain/harlech.ac.uk) within current threat intelligence feeds.

### Campaign Correlation
No active malicious campaigns or phishing infrastructure links were observed targeting or utilizing these domains. 

**Broader Context & Threat Landscape:**  
Despite the absence of direct campaign telemetry, educational domains ending in `.ac.uk` are high-value targets for:
1. **Phishing & Credential Harvesting:** Threat actors routinely build lookalike domains or attempt account takeover on legitimate academic email hosts like [mailhost.harlech.ac.uk](https://www.virustotal.com/gui/domain/mailhost.harlech.ac.uk) to bypass SPF/DKIM controls.
2. **Subdomain Hijacking:** Staging or abandoned test subdomains (e.g., [test1.harlech.ac.uk](https://www.virustotal.com/gui/domain/test1.harlech.ac.uk), [test3.harlech.ac.uk](https://www.virustotal.com/gui/domain/test3.harlech.ac.uk)) that point to external, deallocated CNAME services are prime candidates for subdomain takeover attacks.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Attack Surface Management & Subdomain Decommissioning:**
   * Review DNS records for exposed test/development subdomains, specifically [test1.harlech.ac.uk](https://www.virustotal.com/gui/domain/test1.harlech.ac.uk) and [test3.harlech.ac.uk](https://www.virustotal.com/gui/domain/test3.harlech.ac.uk). Ensure these entries do not point to dangling IP addresses or unallocated cloud services.
   * Verify access controls and authentication mechanisms on core infrastructure services including [ad10.harlech.ac.uk](https://www.virustotal.com/gui/domain/ad10.harlech.ac.uk) and [mailhost.harlech.ac.uk](https://www.virustotal.com/gui/domain/mailhost.harlech.ac.uk).

2. **Email Security Enforcement:**
   * Ensure strict SPF, DKIM, and DMARC enforcement policies (`p=reject`) are configured for [alwcymru.ac.uk](https://www.virustotal.com/gui/domain/alwcymru.ac.uk) and [harlech.ac.uk](https://www.virustotal.com/gui/domain/harlech.ac.uk) to prevent spoofing of academic communications.

3. **Continuous Monitoring:**
   * Implement automated domain monitoring for new subdomain registrations under [harlech.ac.uk](https://www.virustotal.com/gui/domain/harlech.ac.uk) and [alwcymru.ac.uk](https://www.virustotal.com/gui/domain/alwcymru.ac.uk).

### YARA Rule (Hunting / Infrastructure Detection)

Because no malicious binary artifacts were identified, the following YARA rule is designed for proactive hunting within email bodies, lure documents, or memory dumps to detect references to internal infrastructure associated with [harlech.ac.uk](https://www.virustotal.com/gui/domain/harlech.ac.uk) and [alwcymru.ac.uk](https://www.virustotal.com/gui/domain/alwcymru.ac.uk).

```yara
rule Hunt_Academic_Domain_Impersonation {
    meta:
        description = "Detects phishing artifacts or lure documents referencing internal Harlech and ALW Cymru infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "GTI Analysis Report"
        severity = "Low"
    strings:
        $d1 = "alwcymru.ac.uk" ascii wide nocase
        $d2 = "harlech.ac.uk" ascii wide nocase
        $s1 = "mailhost.harlech.ac.uk" ascii wide nocase
        $s2 = "ad10.harlech.ac.uk" ascii wide nocase
        $s3 = "test1.harlech.ac.uk" ascii wide nocase
        $s4 = "test3.harlech.ac.uk" ascii wide nocase
    condition:
        any of ($d*) or any of ($s*)
}
```

### Network Monitoring & Watchlist Candidates

The following assets are classified as **Watchlist Candidates** for internal security operations monitoring due to their role in organizational exposure:

* **Domains / Subdomains to Audit:**
  * [alwcymru.ac.uk](https://www.virustotal.com/gui/domain/alwcymru.ac.uk)
  * [harlech.ac.uk](https://www.virustotal.com/gui/domain/harlech.ac.uk)
  * [mailhost.harlech.ac.uk](https://www.virustotal.com/gui/domain/mailhost.harlech.ac.uk)
  * [ad10.harlech.ac.uk](https://www.virustotal.com/gui/domain/ad10.harlech.ac.uk)
  * [test1.harlech.ac.uk](https://www.virustotal.com/gui/domain/test1.harlech.ac.uk)
  * [test3.harlech.ac.uk](https://www.virustotal.com/gui/domain/test3.harlech.ac.uk)
  * [its01.harlech.ac.uk](https://www.virustotal.com/gui/domain/its01.harlech.ac.uk)
  * [its05.harlech.ac.uk](https://www.virustotal.com/gui/domain/its05.harlech.ac.uk)
* **IP Addresses to Monitor:**
  * [194.82.250.30](https://www.virustotal.com/gui/ip-address/194.82.250.30) (Historical JANET academic network resolution)

---

## IV. Key Threats Identified

### Malicious Files Assessment
* **High/Critical/Medium/Low Severity Malicious Files:** None identified in current telemetry dataset.

### Technical & Environmental Risk Assessment
Although no active malware samples were submitted or associated with these assets, technical risk stems from the potential misuse of exposed subdomains:

1. **Exposed Test Subdomains:**
   Nodes such as [test1.harlech.ac.uk](https://www.virustotal.com/gui/domain/test1.harlech.ac.uk) and [test3.harlech.ac.uk](https://www.virustotal.com/gui/domain/test3.harlech.ac.uk) often lack strict security baselines, standard firewall protections, or up-to-date TLS/SSL certificates, making them vulnerable to initial access vectors.

2. **Mail Infrastructure Exposure:**
   The host [mailhost.harlech.ac.uk](https://www.virustotal.com/gui/domain/mailhost.harlech.ac.uk) represents critical messaging infrastructure. Any misconfiguration in authentication headers could allow threat actors to perform domain spoofing against academic staff or students.

3. **Active Directory / Identity System Indicators:**
   Subdomains such as [ad10.harlech.ac.uk](https://www.virustotal.com/gui/domain/ad10.harlech.ac.uk) indicate potential external visibility into internal administrative naming conventions, aiding adversary reconnaissance during pre-attack stages.

---

## V. Undetected/Benign Observations

All infrastructure queried returned **0 flags across 91 security vendor engines**. A detailed breakdown of the validated benign infrastructure includes:

### Target Domains
* **[alwcymru.ac.uk](https://www.virustotal.com/gui/domain/alwcymru.ac.uk):** Apex domain for Adult Learning Wales. Returned 0/91 vendor flags; assessed as entirely **UNDETECTED / BENIGN**.
* **[harlech.ac.uk](https://www.virustotal.com/gui/domain/harlech.ac.uk):** Apex domain for Coleg Harlech. Returned 0/91 vendor flags; assessed as entirely **UNDETECTED / BENIGN**.

### Historical Resolution
* **[194.82.250.30](https://www.virustotal.com/gui/ip-address/194.82.250.30):** Associated historically with [harlech.ac.uk](https://www.virustotal.com/gui/domain/harlech.ac.uk) on October 25, 2019. Part of the legitimate UK Higher Education IP allocation space managed by JANET.

### Subdomain Enumeration Analysis
The following subdomains of [harlech.ac.uk](https://www.virustotal.com/gui/domain/harlech.ac.uk) were identified as active or legacy DNS records:
* **Web Services:** [www.harlech.ac.uk](https://www.virustotal.com/gui/domain/www.harlech.ac.uk)
* **IT Services / Systems Administration:** [its01.harlech.ac.uk](https://www.virustotal.com/gui/domain/its01.harlech.ac.uk), [its05.harlech.ac.uk](https://www.virustotal.com/gui/domain/its05.harlech.ac.uk), [ad10.harlech.ac.uk](https://www.virustotal.com/gui/domain/ad10.harlech.ac.uk)
* **Academic / Departmental Servers:** [ac06.harlech.ac.uk](https://www.virustotal.com/gui/domain/ac06.harlech.ac.uk), [ac08.harlech.ac.uk](https://www.virustotal.com/gui/domain/ac08.harlech.ac.uk), [ac19.harlech.ac.uk](https://www.virustotal.com/gui/domain/ac19.harlech.ac.uk), [f04.harlech.ac.uk](https://www.virustotal.com/gui/domain/f04.harlech.ac.uk), [ll10.harlech.ac.uk](https://www.virustotal.com/gui/domain/ll10.harlech.ac.uk), [sgil20.harlech.ac.uk](https://www.virustotal.com/gui/domain/sgil20.harlech.ac.uk), [kef2.harlech.ac.uk](https://www.virustotal.com/gui/domain/kef2.harlech.ac.uk)
* **Library Resources:** [lib06.harlech.ac.uk](https://www.virustotal.com/gui/domain/lib06.harlech.ac.uk)
* **Mail Infrastructure:** [mailhost.harlech.ac.uk](https://www.virustotal.com/gui/domain/mailhost.harlech.ac.uk)
* **Development / Testing Environments:** [test1.harlech.ac.uk](https://www.virustotal.com/gui/domain/test1.harlech.ac.uk), [test3.harlech.ac.uk](https://www.virustotal.com/gui/domain/test3.harlech.ac.uk)

**Conclusion:**  
The analyzed entities pose no active malware or phishing risk today. Security teams should focus on routine external attack surface hygiene to prevent structural decay or domain misuse.

---

## Target (DOMAIN): [alwcymru.ac.uk](https://www.virustotal.com/gui/domain/alwcymru.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [harlech.ac.uk](https://www.virustotal.com/gui/domain/harlech.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.82.250.30](https://www.virustotal.com/gui/ip-address/194.82.250.30) *(Date: 2019-10-25)*
- **Subdomains**:
  - [its05.harlech.ac.uk](https://www.virustotal.com/gui/domain/its05.harlech.ac.uk)
  - [ac06.harlech.ac.uk](https://www.virustotal.com/gui/domain/ac06.harlech.ac.uk)
  - [ac19.harlech.ac.uk](https://www.virustotal.com/gui/domain/ac19.harlech.ac.uk)
  - [sgil20.harlech.ac.uk](https://www.virustotal.com/gui/domain/sgil20.harlech.ac.uk)
  - [www.harlech.ac.uk](https://www.virustotal.com/gui/domain/www.harlech.ac.uk)
  - [f04.harlech.ac.uk](https://www.virustotal.com/gui/domain/f04.harlech.ac.uk)
  - [lib06.harlech.ac.uk](https://www.virustotal.com/gui/domain/lib06.harlech.ac.uk)
  - [its01.harlech.ac.uk](https://www.virustotal.com/gui/domain/its01.harlech.ac.uk)
  - [kef2.harlech.ac.uk](https://www.virustotal.com/gui/domain/kef2.harlech.ac.uk)
  - [test3.harlech.ac.uk](https://www.virustotal.com/gui/domain/test3.harlech.ac.uk)
  - [mailhost.harlech.ac.uk](https://www.virustotal.com/gui/domain/mailhost.harlech.ac.uk)
  - [ad10.harlech.ac.uk](https://www.virustotal.com/gui/domain/ad10.harlech.ac.uk)
  - [ll10.harlech.ac.uk](https://www.virustotal.com/gui/domain/ll10.harlech.ac.uk)
  - [test1.harlech.ac.uk](https://www.virustotal.com/gui/domain/test1.harlech.ac.uk)
  - [ac08.harlech.ac.uk](https://www.virustotal.com/gui/domain/ac08.harlech.ac.uk)
---