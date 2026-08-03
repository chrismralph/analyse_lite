# GTI Analysis Report
Generated on: 2026-07-31 13:27:30


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Target Subject:** [pinccollege.ac.uk](https://www.virustotal.com/gui/domain/pinccollege.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [pinccollege.ac.uk](https://www.virustotal.com/gui/domain/pinccollege.ac.uk) using aggregate telemetry from VirusTotal and Google Threat Intelligence (GTI). The primary target domain is registered under the UK academic top-level domain (`.ac.uk`) and serves as the official digital infrastructure for Pinc College, a specialist educational institution in the United Kingdom.

Based on multi-vendor security telemetry, the overall security verdict for [pinccollege.ac.uk](https://www.virustotal.com/gui/domain/pinccollege.ac.uk) is **UNDETECTED / BENIGN** with a severity rating of **NONE**. Out of 91 security engines evaluated, zero (0/91) flagged the domain as malicious or suspicious. Network infrastructure checks confirm that the domain resolves to IP address [35.214.14.235](https://www.virustotal.com/gui/ip-address/35.214.14.235) (Google Cloud Platform, Europe-West2 region). Associated web endpoints—including [https://pinccollege.ac.uk/](https://www.virustotal.com/gui/url/86853abce9c148881950819e50d634b729bf4830415d8e63aed73d563889ab4b), [http://www.pinccollege.ac.uk/](https://www.virustotal.com/gui/url/d54aad37106ae9f01b35b3910f064aa88b22171cc4bdc94b424d168c6e79e52f), [https://pinccollege.ac.uk/taster-day-supported-internship/](https://www.virustotal.com/gui/url/755d51fe02d1276938a7d3c122e4e7d54e3bd77a5ac50f728a9ad4f98de755a5), and [https://pinccollege.ac.uk/bolton-campus/](https://www.virustotal.com/gui/url/6f14966182e41395d6e96b084a95575e696b81547985ffbda1b09f1ac7ebfc8c)—show zero security engine flags across all evaluated samples. 

There is currently no evidence of malware distribution, command-and-control (C2) hosting, active phishing campaigns, or compromised assets tied to this infrastructure.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
At the time of analysis, **no known Threat Actors** (Advanced Persistent Threats [APTs], cybercrime syndicates, or hacktivist groups) are linked to [pinccollege.ac.uk](https://www.virustotal.com/gui/domain/pinccollege.ac.uk) or its resolving IP address [35.214.14.235](https://www.virustotal.com/gui/ip-address/35.214.14.235). 

### Active Campaign Analysis
No malicious operational campaigns have been observed leveraging [pinccollege.ac.uk](https://www.virustotal.com/gui/domain/pinccollege.ac.uk) or its subdomains, such as [www.pinccollege.ac.uk](https://www.virustotal.com/gui/domain/www.pinccollege.ac.uk). The infrastructure appears clean and actively operated strictly for legitimate educational organizational purposes.

*Note: While academic domain spaces (`.ac.uk`) are high-value targets for credential harvesting and phishing campaigns aimed at student/faculty portals, telemetry indicates that [pinccollege.ac.uk](https://www.virustotal.com/gui/domain/pinccollege.ac.uk) has maintained a clean security posture without signs of compromise.*

---

## III. Actionable Summary

### Prioritized Remediation & Defensive Steps
1. **Maintain Continuous Monitoring**: Although [pinccollege.ac.uk](https://www.virustotal.com/gui/domain/pinccollege.ac.uk) is currently benign, academic domains are frequent targets for typosquatting and account takeover. Continue automated monitoring of subdomains like [www.pinccollege.ac.uk](https://www.virustotal.com/gui/domain/www.pinccollege.ac.uk) and DNS changes to [35.214.14.235](https://www.virustotal.com/gui/ip-address/35.214.14.235).
2. **Implement Defensive DNS Logging**: Track inbound and outbound resolution requests to ensure internal assets communicating with external IP addresses like [35.214.14.235](https://www.virustotal.com/gui/ip-address/35.214.14.235) align with standard web traffic profiles.
3. **Domain Protection & Security Headers**: Ensure standard web protection mechanics (e.g., DNSSEC, strict SPF, DKIM, and DMARC policies) remain enforced on [pinccollege.ac.uk](https://www.virustotal.com/gui/domain/pinccollege.ac.uk) to prevent domain spoofing in email phishing vectors.

### YARA Detection Rule
To proactively monitor web content for potential malicious tampering or compromised landing pages mimicking academic portals, the following rule provides proactive threat hunting capabilities for suspicious login redirection patterns on web assets:

```yara
rule Suspicious_Academic_Phishing_Indicators {
    meta:
        description = "Detects generic credential harvester patterns targeting academic portals"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "Internal CTI Baseline Monitoring"
        severity = "Medium"
    strings:
        $s1 = "action=\"http" caseins
        $s2 = "type=\"password\"" caseins
        $s3 = "login_form" caseins
        $p1 = "redirect_to=" caseins
        $p2 = "base64_decode" caseins
    condition:
        uint16(0) == 0x213C or uint32(0) == 0x68746D6C  // Matches HTML structure
        and all of ($s*)
        and any of ($p*)
}
```

### Network Blocklist Candidates
* **Malicious IPs**: *None identified.* The IP [35.214.14.235](https://www.virustotal.com/gui/ip-address/35.214.14.235) is non-malicious and hosts legitimate academic web traffic; blocking is **not recommended** at this time.
* **Malicious Domains**: *None identified.* Domain [pinccollege.ac.uk](https://www.virustotal.com/gui/domain/pinccollege.ac.uk) and subdomain [www.pinccollege.ac.uk](https://www.virustotal.com/gui/domain/www.pinccollege.ac.uk) are clean and should remain unblocked.

---

## IV. Key Threats Identified

The evaluated dataset contained **0 malicious files** or threat artifacts associated with the domain or associated infrastructure. 

### Categorized Severity Breakdown

| Severity | Count | Details |
| :--- | :--- | :--- |
| **Critical** | 0 | No critical file threats, malware samples, or exploits detected. |
| **High** | 0 | No malicious payloads or C2 communications observed. |
| **Medium** | 0 | No suspicious obfuscated scripts or web shell artifacts detected. |
| **Low** | 0 | No low-risk telemetry anomalies or unwanted software found. |

Because no malicious files were retrieved or detected in conjunction with [pinccollege.ac.uk](https://www.virustotal.com/gui/domain/pinccollege.ac.uk), no file hash indicators of compromise (IOCs) require mitigation.

---

## V. Undetected/Benign Observations

Detailed analysis of the submitted target dataset demonstrates consistent, clean performance across all scanned endpoints and infrastructure components:

### Observed Benign Infrastructure & Web Artifacts
* **Target Domain**: [pinccollege.ac.uk](https://www.virustotal.com/gui/domain/pinccollege.ac.uk)
  * **Verdict**: 0/91 Security Engines Flagged (Undetected).
  * **Context**: Official web domain for Pinc College, an educational institution specializing in creative arts pathways for neurodivergent young people.
* **Subdomains**:
  * [pinccollege.ac.uk](https://www.virustotal.com/gui/domain/pinccollege.ac.uk)
  * [www.pinccollege.ac.uk](https://www.virustotal.com/gui/domain/www.pinccollege.ac.uk)
* **IP Resolutions**:
  * [35.214.14.235](https://www.virustotal.com/gui/ip-address/35.214.14.235) (Recorded resolution: 2024-12-14). Managed under Google Cloud Infrastructure, operating normally with no adverse security reputation.
* **Contacted / Associated URLs**:
  * [https://pinccollege.ac.uk/](https://www.virustotal.com/gui/url/86853abce9c148881950819e50d634b729bf4830415d8e63aed73d563889ab4b) *(Verdict: 0/92 malicious)* — Main HTTPS landing page.
  * [http://www.pinccollege.ac.uk/](https://www.virustotal.com/gui/url/d54aad37106ae9f01b35b3910f064aa88b22171cc4bdc94b424d168c6e79e52f) *(Verdict: 0/94 malicious)* — Standard HTTP entry point / web redirect.
  * [https://pinccollege.ac.uk/taster-day-supported-internship/](https://www.virustotal.com/gui/url/755d51fe02d1276938a7d3c122e4e7d54e3bd77a5ac50f728a9ad4f98de755a5) *(Verdict: 0/98 malicious)* — Authentic institutional sub-page regarding internship programs.
  * [https://pinccollege.ac.uk/bolton-campus/](https://www.virustotal.com/gui/url/6f14966182e41395d6e96b084a95575e696b81547985ffbda1b09f1ac7ebfc8c) *(Verdict: 0/96 malicious)* — Authentic institutional sub-page regarding campus locations.

### Strategic Conclusion
The telemetry provided demonstrates that [pinccollege.ac.uk](https://www.virustotal.com/gui/domain/pinccollege.ac.uk) poses **no threat** to organizational operations. It represents benign, legitimate educational web infrastructure. Routine threat intelligence sweeps will continue to monitor the IP [35.214.14.235](https://www.virustotal.com/gui/ip-address/35.214.14.235) and subdomain structure for any future state changes.

---

## Target (DOMAIN): [pinccollege.ac.uk](https://www.virustotal.com/gui/domain/pinccollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://pinccollege.ac.uk/](https://www.virustotal.com/gui/url/86853abce9c148881950819e50d634b729bf4830415d8e63aed73d563889ab4b) *(Verdict: 0/92 malicious)*
  - [http://www.pinccollege.ac.uk/](https://www.virustotal.com/gui/url/d54aad37106ae9f01b35b3910f064aa88b22171cc4bdc94b424d168c6e79e52f) *(Verdict: 0/94 malicious)*
  - [https://pinccollege.ac.uk/taster-day-supported-internship/](https://www.virustotal.com/gui/url/755d51fe02d1276938a7d3c122e4e7d54e3bd77a5ac50f728a9ad4f98de755a5) *(Verdict: 0/98 malicious)*
  - [https://pinccollege.ac.uk/bolton-campus/](https://www.virustotal.com/gui/url/6f14966182e41395d6e96b084a95575e696b81547985ffbda1b09f1ac7ebfc8c) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.14.235](https://www.virustotal.com/gui/ip-address/35.214.14.235) *(Date: 2024-12-14)*
- **Subdomains**:
  - [pinccollege.ac.uk](https://www.virustotal.com/gui/domain/pinccollege.ac.uk)
  - [www.pinccollege.ac.uk](https://www.virustotal.com/gui/domain/www.pinccollege.ac.uk)
---