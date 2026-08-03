# GTI Analysis Report
Generated on: 2026-07-31 13:23:48


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

## I. Executive Summary

This Executive Risk Report evaluates threat intelligence telemetry associated with the domain [oceancitycollege.ac.uk](https://www.virustotal.com/gui/domain/oceancitycollege.ac.uk). As of July 31, 2026, automated analysis and multi-engine antivirus telemetry indicate an overall security assessment verdict of **UNDETECTED** with a **NONE** (0/91 vendor flags) severity rating. 

The domain appears to represent legitimate academic institution infrastructure within the UK higher education namespace (`.ac.uk`). Historical IP resolution data tracks the domain across two infrastructure nodes: [91.204.209.13](https://www.virustotal.com/gui/ip-address/91.204.209.13) (active as of May 2025) and [109.70.148.42](https://www.virustotal.com/gui/ip-address/109.70.148.42) (active as of November 2023). Associated HTTP and HTTPS URLs display zero malicious detections across 93 to 95 security vendors. At this time, there is no evidence of active malicious hosting, domain spoofing, command-and-control (C2) activity, or compromise associated with this target.

---

## II. Threat Actors and Campaigns

Based on current telemetry provided in the dataset, there are **no threat actors or ongoing campaigns explicitly linked** to [oceancitycollege.ac.uk](https://www.virustotal.com/gui/domain/oceancitycollege.ac.uk) or its sub-infrastructure. 

### Strategic Risk Considerations
While no active threat actors have been attributed to this domain, academic infrastructure (`.ac.uk` domains) often represents a desirable target for threat actors engaging in:
1. **Credential Harvesting & Phishing Campaigns**: Leveraging legitimate academic domain reputations to bypass secure email gateways (SEGs).
2. **Infrastructure Abuse / Subdomain Takeover**: Exploiting stale DNS entries or unmanaged subdomains to host malicious payloads.

Continuous monitoring of DNS resolutions and certificate transparency logs is recommended to ensure no unauthorized subdomains or infrastructure shifts occur.

---

## III. Actionable Summary

### Prioritized Remediation & Defensive Actions
1. **Baseline Monitoring**: Maintain [oceancitycollege.ac.uk](https://www.virustotal.com/gui/domain/oceancitycollege.ac.uk) in standard DNS and URL monitoring workflows to detect unexpected changes in security vendor scoring or hosting infrastructure.
2. **Infrastructure Audit**: Verify ownership and administrative control over historical and current IP resolutions, including [91.204.209.13](https://www.virustotal.com/gui/ip-address/91.204.209.13) and [109.70.148.42](https://www.virustotal.com/gui/ip-address/109.70.148.42).
3. **Phishing Protection**: Implement SPF, DKIM, and DMARC policies for the domain to prevent unauthorized email spoofing using the institution's branding.

### Draft YARA Rule
The following rule provides a template to hunt for potential HTML/JS phishing kits targeting educational infrastructure matching this domain string within web traffic or file payloads.

```yara
rule Detect_Academic_Phishing_OceanCityCollege {
    meta:
        description = "Detects potential phishing landing pages targeting Ocean City College infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Threat Intelligence Assessment"

    strings:
        $domain1 = "oceancitycollege.ac.uk" ascii wide nocase
        $domain2 = "www.oceancitycollege.ac.uk" ascii wide nocase
        $phish_kw1 = "login" ascii wide nocase
        $phish_kw2 = "password" ascii wide nocase
        $phish_kw3 = "portal" ascii wide nocase

    condition:
        uint16(0) == 0x3C21 or uint16(0) == 0x6874 // Starts with '<!' or 'ht' (HTML)
        and (any of ($domain*))
        and (2 of ($phish_kw*))
}
```

### Network Blocklist / Telemetry Candidates
Because all indicators are clean, blocking is **not recommended** to prevent false positives and disruption of legitimate traffic. However, the following indicators should be logged for situational awareness:

*   **Domains**:
    *   [oceancitycollege.ac.uk](https://www.virustotal.com/gui/domain/oceancitycollege.ac.uk) *(Telemetry/Allowlist Candidate)*
    *   [www.oceancitycollege.ac.uk](https://www.virustotal.com/gui/domain/www.oceancitycollege.ac.uk) *(Telemetry/Allowlist Candidate)*
*   **IP Addresses**:
    *   [91.204.209.13](https://www.virustotal.com/gui/ip-address/91.204.209.13) *(Current Resolution)*
    *   [109.70.148.42](https://www.virustotal.com/gui/ip-address/109.70.148.42) *(Historical Resolution)*

---

## IV. Key Threats Identified

Threat evaluation of the provided data yields no high-severity or malicious file artifacts. Findings are categorized below by severity level:

### Critical / High / Medium / Low Severity
*   **None Identified**: No malicious file hashes, payloads, malware samples, or exploits were identified in connection to the target domain.

### Informational Severity
*   **Target Domain**: [oceancitycollege.ac.uk](https://www.virustotal.com/gui/domain/oceancitycollege.ac.uk)
    *   **Vendor Detection Rate**: 0/91
    *   **Verdict**: UNDETECTED
    *   **Assessment**: Benign educational web domain.
*   **Associated URLs**:
    *   [http://oceancitycollege.ac.uk/](https://www.virustotal.com/gui/url/f5c88649232d8c2b0f72074d42efebe49721d3e57197a285b15a22f5d69beebb) (0/93 vendors flagged)
    *   [http://www.oceancitycollege.ac.uk/](https://www.virustotal.com/gui/url/0bafe22f7a41f9bd59d4e2770269a734d82d66e16d26abe841707e25f9b66693) (0/93 vendors flagged)
    *   [https://oceancitycollege.ac.uk/](https://www.virustotal.com/gui/url/f1af9a4bf9934deb56431e09492f8ccb3215e5bb7976831b052fee21b7bdb0d9) (0/95 vendors flagged)

---

## V. Undetected/Benign Observations

Detailed investigation of the benign infrastructure reveals consistent historical usage and clean security posture:

1. **Domain & Subdomain Structure**:
   The apex domain [oceancitycollege.ac.uk](https://www.virustotal.com/gui/domain/oceancitycollege.ac.uk) and its primary subdomain [www.oceancitycollege.ac.uk](https://www.virustotal.com/gui/domain/www.oceancitycollege.ac.uk) operate in tandem as primary web entry points. Neither hostname shows evidence of malicious redirect chains, drive-by download staging, or malicious script injection.

2. **Network Infrastructure & Hosting**:
   * **[91.204.209.13](https://www.virustotal.com/gui/ip-address/91.204.209.13)**: Identified as the active IP resolution for [oceancitycollege.ac.uk](https://www.virustotal.com/gui/domain/oceancitycollege.ac.uk) since May 9, 2025.
   * **[109.70.148.42](https://www.virustotal.com/gui/ip-address/109.70.148.42)**: Historical IP resolution logged on November 23, 2023, reflecting previous web hosting or server migration.

3. **URL Analysis**:
   All scanned endpoints ([http://oceancitycollege.ac.uk/](https://www.virustotal.com/gui/url/f5c88649232d8c2b0f72074d42efebe49721d3e57197a285b15a22f5d69beebb), [http://www.oceancitycollege.ac.uk/](https://www.virustotal.com/gui/url/0bafe22f7a41f9bd59d4e2770269a734d82d66e16d26abe841707e25f9b66693), and [https://oceancitycollege.ac.uk/](https://www.virustotal.com/gui/url/f1af9a4bf9934deb56431e09492f8ccb3215e5bb7976831b052fee21b7bdb0d9)) show clean responses across all evaluation engines, confirming proper HTTPS encryption support and no malicious web content delivery.

---

## Target (DOMAIN): [oceancitycollege.ac.uk](https://www.virustotal.com/gui/domain/oceancitycollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://oceancitycollege.ac.uk/](https://www.virustotal.com/gui/url/f5c88649232d8c2b0f72074d42efebe49721d3e57197a285b15a22f5d69beebb) *(Verdict: 0/93 malicious)*
  - [http://www.oceancitycollege.ac.uk/](https://www.virustotal.com/gui/url/0bafe22f7a41f9bd59d4e2770269a734d82d66e16d26abe841707e25f9b66693) *(Verdict: 0/93 malicious)*
  - [https://oceancitycollege.ac.uk/](https://www.virustotal.com/gui/url/f1af9a4bf9934deb56431e09492f8ccb3215e5bb7976831b052fee21b7bdb0d9) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [91.204.209.13](https://www.virustotal.com/gui/ip-address/91.204.209.13) *(Date: 2025-05-09)*
  - [109.70.148.42](https://www.virustotal.com/gui/ip-address/109.70.148.42) *(Date: 2023-11-23)*
- **Subdomains**:
  - [oceancitycollege.ac.uk](https://www.virustotal.com/gui/domain/oceancitycollege.ac.uk)
  - [www.oceancitycollege.ac.uk](https://www.virustotal.com/gui/domain/www.oceancitycollege.ac.uk)
---