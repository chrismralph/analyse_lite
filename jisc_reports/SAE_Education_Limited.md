# GTI Analysis Report
Generated on: 2026-07-31 13:32:06


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment for [sae.ac.uk](https://www.virustotal.com/gui/domain/sae.ac.uk)

**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Target Assessed:** Academic Domain Infrastructure — [sae.ac.uk](https://www.virustotal.com/gui/domain/sae.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain infrastructure belonging to [sae.ac.uk](https://www.virustotal.com/gui/domain/sae.ac.uk). Current telemetry and multi-vendor security analytics categorize the primary domain target as **UNDETECTED** with a overall risk verdict of **NONE** (0/91 security vendors flagging malicious activity).

The broader infrastructure analysis reveals standard educational and corporate digital footprint characteristics, including hosting resolutions, employee/HR portals, and email distribution/click-tracking subdomains. A single web endpoint, [http://sae.ac.uk/](https://www.virustotal.com/gui/url/aecf8510505b9120903f7229343d329f2165b477dd7c11c7e2c2ec06a4a46294), triggered a isolated single-vendor flag (1/88 engines flagging malicious), which current intelligence assesses with high confidence to be a false positive or low-risk heuristic anomaly stemming from automated redirection tracking.

Infrastructure hosting has transitioned between historical and active IP allocations, specifically [149.255.58.114](https://www.virustotal.com/gui/ip-address/149.255.58.114) (observed April 2026) and [185.122.70.205](https://www.virustotal.com/gui/ip-address/185.122.70.205) (observed June 2026). Overall operational risk to the organization remains minimal, provided standard email and web security controls remain properly configured.

---

## II. Threat Actors and Campaigns

Based on current Global Threat Intelligence (GTI) data and correlation analysis:

*   **Threat Actor Attribution:** No known advanced persistent threat (APT) groups, financially motivated cybercrime collectives, or specific threat actors are currently associated with [sae.ac.uk](https://www.virustotal.com/gui/domain/sae.ac.uk) or its resolved IP assets ([185.122.70.205](https://www.virustotal.com/gui/ip-address/185.122.70.205) and [149.255.58.114](https://www.virustotal.com/gui/ip-address/149.255.58.114)).
*   **Active Campaigns:** No tracked malware distribution campaigns, credential harvesting operations, or active command-and-control (C2) infrastructure directly leverage these specific domain assets at this time.

Continuous telemetry monitoring is recommended to ensure high-value endpoints such as [hr.sae.ac.uk](https://www.virustotal.com/gui/domain/hr.sae.ac.uk) do not become targets for credential phishing campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Risk Mitigation Steps

1.  **Perform URL Whitelisting Review:** Review the single vendor flag on [http://sae.ac.uk/](https://www.virustotal.com/gui/url/aecf8510505b9120903f7229343d329f2165b477dd7c11c7e2c2ec06a4a46294) and submit a false-positive re-categorization request to the reporting vendor if legitimate traffic is impacted.
2.  **Harden High-Value Subdomains:** Ensure strict access controls, Multi-Factor Authentication (MFA), and modern Web Application Firewall (WAF) protection are applied to sensitive subdomains, specifically the HR infrastructure located at [hr.sae.ac.uk](https://www.virustotal.com/gui/domain/hr.sae.ac.uk).
3.  **Validate Email Delivery Infrastructure:** Secure tracking subdomains like [url1362.sae.ac.uk](https://www.virustotal.com/gui/domain/url1362.sae.ac.uk) using explicit SPF, DKIM, and DMARC enforcement policies to prevent domain spoofing and misuse by unauthorized senders.

### YARA Detection Syntax

The following YARA rule can be deployed within Network Intrusion Detection Systems (NIDS), WAFs, or content scanners to hunt for external brand abuse, domain spoofing, or unauthorized web content referencing these educational domain structures.

```yara
rule Detect_SAE_Educational_Domain_Impersonation {
    meta:
        description = "Detects web content, phishing templates, or artifacts spoofing SAE academic domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        reference = "GTI Analysis sae.ac.uk"

    strings:
        $domain_root = "sae.ac.uk" ascii wide nocase
        $sub_hr = "hr.sae.ac.uk" ascii wide nocase
        $sub_track = "url1362.sae.ac.uk" ascii wide nocase
        $url_full = "http://sae.ac.uk/" ascii wide nocase

    condition:
        any of ($domain_root, $sub_hr, $sub_track, $url_full)
}
```

### Network Blocklist / Monitoring Candidates

While no critical threats were identified, the following indicators should be monitored in SIEM/NTA platforms or evaluated for soft-blocking depending on organizational security posture:

*   **URL (Monitoring / FP Review):**
    *   [http://sae.ac.uk/](https://www.virustotal.com/gui/url/aecf8510505b9120903f7229343d329f2165b477dd7c11c7e2c2ec06a4a46294) *(1/88 Vendor Flag)*
*   **IP Resolutions (Network Log Correlation):**
    *   [185.122.70.205](https://www.virustotal.com/gui/ip-address/185.122.70.205) *(Active Resolution - June 2026)*
    *   [149.255.58.114](https://www.virustotal.com/gui/ip-address/149.255.58.114) *(Historical Resolution - April 2026)*
*   **Domains (Infrastructure Monitoring):**
    *   [sae.ac.uk](https://www.virustotal.com/gui/domain/sae.ac.uk)
    *   [url1362.sae.ac.uk](https://www.virustotal.com/gui/domain/url1362.sae.ac.uk)
    *   [www.sae.ac.uk](https://www.virustotal.com/gui/domain/www.sae.ac.uk)
    *   [hr.sae.ac.uk](https://www.virustotal.com/gui/domain/hr.sae.ac.uk)

---

## IV. Key Threats Identified

### Low Severity Threats

#### Isolated URL Detection: [http://sae.ac.uk/](https://www.virustotal.com/gui/url/aecf8510505b9120903f7229343d329f2165b477dd7c11c7e2c2ec06a4a46294)

*   **Vendor Verdict:** 1/88 Malicious Flag
*   **Analysis:** The root HTTP endpoint [http://sae.ac.uk/](https://www.virustotal.com/gui/url/aecf8510505b9120903f7229343d329f2165b477dd7c11c7e2c2ec06a4a46294) carries a minimal detection ratio of 1 out of 88 engines. In enterprise threat intelligence context, a single vendor detection without accompanying corroborating signals (such as malicious payload hosting, C2 traffic patterns, or active phishing heuristics) typically signifies a False Positive. 
*   **Technical Context:** This single detection is likely caused by aggressive heuristic filtering triggered by an HTTP-to-HTTPS redirect chain, tracking parameters, or an unflagged legacy reputation score on a shared IP address. It represents a negligible operational threat.

---

## V. Undetected / Benign Observations

The core operational infrastructure of the targeted entity displays benign characteristics consistent with standard corporate and educational web administration:

1.  **Root Target — [sae.ac.uk](https://www.virustotal.com/gui/domain/sae.ac.uk):**
    *   **Verdict:** 0/91 Security Vendors (Undetected).
    *   **Purpose:** Primary domain zone serving as the main educational institution namespace.
2.  **Public Web Front — [www.sae.ac.uk](https://www.virustotal.com/gui/domain/www.sae.ac.uk):**
    *   **Purpose:** Primary web portal hosting public information, student resources, and general web content.
3.  **Human Resources Service — [hr.sae.ac.uk](https://www.virustotal.com/gui/domain/hr.sae.ac.uk):**
    *   **Purpose:** Subdomain dedicated to staff/HR management services. High business value; requires standard protective measures against brute-forcing and phishing.
4.  **Email Marketing & Analytics Infrastructure — [url1362.sae.ac.uk](https://www.virustotal.com/gui/domain/url1362.sae.ac.uk):**
    *   **Purpose:** standard `urlXXXX` naming convention typical of SendGrid or similar bulk email service provider click-tracking CNAME configurations.
5.  **IP Infrastructure:**
    *   [185.122.70.205](https://www.virustotal.com/gui/ip-address/185.122.70.205) (Resolved June 30, 2026): Active web hosting server.
    *   [149.255.58.114](https://www.virustotal.com/gui/ip-address/149.255.58.114) (Resolved April 22, 2026): Historical host server allocation.

---

## Target (DOMAIN): [sae.ac.uk](https://www.virustotal.com/gui/domain/sae.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://sae.ac.uk/](https://www.virustotal.com/gui/url/aecf8510505b9120903f7229343d329f2165b477dd7c11c7e2c2ec06a4a46294) *(Verdict: 1/88 malicious)*
- **IP / Domain Resolutions**:
  - [185.122.70.205](https://www.virustotal.com/gui/ip-address/185.122.70.205) *(Date: 2026-06-30)*
  - [149.255.58.114](https://www.virustotal.com/gui/ip-address/149.255.58.114) *(Date: 2026-04-22)*
- **Subdomains**:
  - [url1362.sae.ac.uk](https://www.virustotal.com/gui/domain/url1362.sae.ac.uk)
  - [www.sae.ac.uk](https://www.virustotal.com/gui/domain/www.sae.ac.uk)
  - [hr.sae.ac.uk](https://www.virustotal.com/gui/domain/hr.sae.ac.uk)
---