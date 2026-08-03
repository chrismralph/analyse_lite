# GTI Analysis Report
Generated on: 2026-07-31 13:48:14


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

This Executive Risk Report provides a strategic assessment of the threat telemetry and operational posture associated with the domain [vcad.ac.uk](https://www.virustotal.com/gui/domain/vcad.ac.uk). Analysis of recent threat intelligence data indicates that [vcad.ac.uk](https://www.virustotal.com/gui/domain/vcad.ac.uk) maintains an **UNDETECTED** security status with a overall risk severity level of **NONE**. Out of 91 global security vendors evaluated, 0 vendors have flagged the domain or its infrastructure as malicious.

Associated web endpoints, including [https://www.vcad.ac.uk/](https://www.virustotal.com/gui/url/e593242ca39a969c0f7c1e9b1307cb085dce568b9c9243d46ce9296bb04b11fe) and [http://vcad.ac.uk/](https://www.virustotal.com/gui/url/f66e95a19fee3be1b5855113292e7b263b3c030b99db3d16733fb7bbbbeca57a), reflect clean verdicts across 92 and 95 security engines respectively. The domain's underlying hosting infrastructure relies on modern content delivery networks (CDNs) and cloud hosting services, including IP resolutions to [76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21) and [91.197.228.49](https://www.virustotal.com/gui/ip-address/91.197.228.49). No active malicious payloads, host-based threat artifacts, or command-and-control (C2) operations were identified in this evaluation window.

---

## II. Threat Actors and Campaigns

Based on current multi-source telemetry and threat attribution models, **no specific Threat Actors or cyber campaigns** are currently linked to [vcad.ac.uk](https://www.virustotal.com/gui/domain/vcad.ac.uk) or its subdomains ([www.vcad.ac.uk](https://www.virustotal.com/gui/domain/www.vcad.ac.uk), [myvcad.vcad.ac.uk](https://www.virustotal.com/gui/domain/myvcad.vcad.ac.uk)).

* **Actor Analysis**: There is zero correlation to known Advanced Persistent Threat (APT) groups, financially motivated cybercrime actors, or threat syndicates leveraging academic domains for spear-phishing or watering-hole attacks.
* **Campaign Risk Assessment**: While academic (.ac.uk) domains and student/staff access portals like [myvcad.vcad.ac.uk](https://www.virustotal.com/gui/domain/myvcad.vcad.ac.uk) are inherently attractive targets for credential harvesting campaigns, there is no evidence indicating an active exploitation or impersonation campaign targeting this infrastructure.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Continuous Domain Infrastructure Monitoring**: Set up continuous DNS and passive TLS/SSL certificate monitoring for [vcad.ac.uk](https://www.virustotal.com/gui/domain/vcad.ac.uk) and subdomains such as [myvcad.vcad.ac.uk](https://www.virustotal.com/gui/domain/myvcad.vcad.ac.uk) to detect unauthorized subdomain creation or DNS hijacking.
2. **Third-Party CDN Governance**: Regularly audit cloud hosting deployment configurations on shared IP infrastructure, such as [76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21), to ensure routing security and edge authentication standards are maintained.
3. **Subdomain Hardening**: Implement strict HTTP Strict Transport Security (HSTS) and Content Security Policies (CSP) across [www.vcad.ac.uk](https://www.virustotal.com/gui/domain/www.vcad.ac.uk) and [myvcad.vcad.ac.uk](https://www.virustotal.com/gui/domain/myvcad.vcad.ac.uk) to prevent potential cross-site scripting or credential-scraping attempts.

### Draft YARA Rule
Although no malicious payloads were identified in the telemetry, the following detection rule provides defensive posture monitoring for unauthorized phishing pages or landing page assets attempting to spoof the institution's portals:

```yara
rule ThreatIntel_Academic_Portal_Monitoring {
    meta:
        description = "Detects potential phishing frameworks or unauthorized landing pages targeting VCAD portal assets"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        target_domain = "vcad.ac.uk"
    strings:
        $domain = "vcad.ac.uk" ascii wide nocase
        $subdomain = "myvcad.vcad.ac.uk" ascii wide nocase
        $phish_form = "action=\"login.php\"" ascii wide nocase
        $auth_token = "password" ascii wide nocase
    condition:
        any of ($domain, $subdomain) and all of ($phish_form, $auth_token)
}
```

### Network Blocklist Candidates
*Note: The following infrastructure indicators evaluated during this investigation returned 100% benign vendor scores. Blocklisting is **not** recommended at this time, but these IPs/Domains should be added to monitoring allowlists or low-priority passive logging rules.*

* **Domains/Subdomains for Monitoring**:
  * [vcad.ac.uk](https://www.virustotal.com/gui/domain/vcad.ac.uk)
  * [www.vcad.ac.uk](https://www.virustotal.com/gui/domain/www.vcad.ac.uk)
  * [myvcad.vcad.ac.uk](https://www.virustotal.com/gui/domain/myvcad.vcad.ac.uk)
* **Associated IP Infrastructure**:
  * [76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21) (Vercel Anycast Infrastructure)
  * [91.197.228.49](https://www.virustotal.com/gui/ip-address/91.197.228.49) (Historical IP Resolution)

---

## IV. Key Threats Identified

No malicious files, maldoc attachments, executable binaries, or severe software vulnerabilities were detected in association with [vcad.ac.uk](https://www.virustotal.com/gui/domain/vcad.ac.uk). 

| Severity Level | Threat Count | Status / Analysis |
| :--- | :--- | :--- |
| **Critical** | 0 | No severe file threats, ransomware, or active C2 channels identified. |
| **High** | 0 | No trojans, loaders, or credential thieves observed. |
| **Medium** | 0 | No suspicious utilities or potentially unwanted applications (PUAs). |
| **Low** | 0 | No minor configuration anomalies or benign threat indicators. |

---

## V. Undetected/Benign Observations

Analysis of the target domain and associated network objects demonstrates standard operational activity with no indications of compromise:

1. **Primary Domain & URLs**:
   * The primary domain [vcad.ac.uk](https://www.virustotal.com/gui/domain/vcad.ac.uk) is benign across all 91 security vendors.
   * Specific web access points [https://www.vcad.ac.uk/](https://www.virustotal.com/gui/url/e593242ca39a969c0f7c1e9b1307cb085dce568b9c9243d46ce9296bb04b11fe) (0/92 malicious) and [http://vcad.ac.uk/](https://www.virustotal.com/gui/url/f66e95a19fee3be1b5855113292e7b263b3c030b99db3d16733fb7bbbbeca57a) (0/95 malicious) show valid web server behavior, proper redirection standards, and no malicious script injection.

2. **Domain Architecture & Subdomains**:
   * Telemetry identifies key active subdomains including [www.vcad.ac.uk](https://www.virustotal.com/gui/domain/www.vcad.ac.uk) and the institutional portal entry point [myvcad.vcad.ac.uk](https://www.virustotal.com/gui/domain/myvcad.vcad.ac.uk). Both operate normally within benign parameters.

3. **IP Resolution Details**:
   * **[76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21)**: Active resolution recorded on 2025-01-18. This IP belongs to Vercel's global CDN/Edge cloud platform, reflecting modern serverless front-end web deployment practices.
   * **[91.197.228.49](https://www.virustotal.com/gui/ip-address/91.197.228.49)**: Secondary IP resolution recorded on 2024-12-23 representing legacy or secondary hosting infrastructure, maintaining a benign reputation score across threat feeds.

---

## Target (DOMAIN): [vcad.ac.uk](https://www.virustotal.com/gui/domain/vcad.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.vcad.ac.uk/](https://www.virustotal.com/gui/url/e593242ca39a969c0f7c1e9b1307cb085dce568b9c9243d46ce9296bb04b11fe) *(Verdict: 0/92 malicious)*
  - [http://vcad.ac.uk/](https://www.virustotal.com/gui/url/f66e95a19fee3be1b5855113292e7b263b3c030b99db3d16733fb7bbbbeca57a) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21) *(Date: 2025-01-18)*
  - [91.197.228.49](https://www.virustotal.com/gui/ip-address/91.197.228.49) *(Date: 2024-12-23)*
- **Subdomains**:
  - [vcad.ac.uk](https://www.virustotal.com/gui/domain/vcad.ac.uk)
  - [myvcad.vcad.ac.uk](https://www.virustotal.com/gui/domain/myvcad.vcad.ac.uk)
  - [www.vcad.ac.uk](https://www.virustotal.com/gui/domain/www.vcad.ac.uk)
---