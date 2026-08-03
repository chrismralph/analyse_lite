# GTI Analysis Report
Generated on: 2026-07-31 13:29:27


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Subject Infrastructure:** [huish.ac.uk](https://www.virustotal.com/gui/domain/huish.ac.uk) & [richuish.ac.uk](https://www.virustotal.com/gui/domain/richuish.ac.uk)

---

## I. Executive Summary

This Executive Risk Report delivers an analysis of threat telemetry associated with the domain infrastructure of Richard Huish College, specifically focusing on the primary registered domains [huish.ac.uk](https://www.virustotal.com/gui/domain/huish.ac.uk) and [richuish.ac.uk](https://www.virustotal.com/gui/domain/richuish.ac.uk). 

Overall, the automated analysis across 91 distinct security vendors yields an assessment verdict of **UNDETECTED** with a threat severity rating of **NONE** for both root domains. None of the evaluated URLs, web endpoints, or historical IP resolutions exhibit active malicious scoring or telemetry indicating compromised infrastructure. 

However, passive DNS telemetry reveals significant attack surface exposure across critical infrastructure components, including Active Directory Federation Services ([adfs.richuish.ac.uk](https://www.virustotal.com/gui/domain/adfs.richuish.ac.uk)), Exchange mail gateways ([exchange.richuish.ac.uk](https://www.virustotal.com/gui/domain/exchange.richuish.ac.uk)), Remote Desktop Gateways ([rdg.richuish.ac.uk](https://www.virustotal.com/gui/domain/rdg.richuish.ac.uk)), and backend SQL servers ([sqlcis01.huish.ac.uk](https://www.virustotal.com/gui/domain/sqlcis01.huish.ac.uk) and [sqlcis01.richuish.ac.uk](https://www.virustotal.com/gui/domain/sqlcis01.richuish.ac.uk)). While no active campaigns or malware associations were identified in the GTI/VirusTotal dataset, the exposed exposure footprint warrants proactive defensive hardening to mitigate initial access risks commonly targeted in the higher education sector.

---

## II. Threat Actors and Campaigns

Based strictly on the provided intelligence dataset:
* **Identified Threat Actors:** None. No threat actor attribution tags, nation-state involvement (APT), or cybercrime syndicate signatures (e.g., Ransomware-as-a-Service groups) are currently linked to [huish.ac.uk](https://www.virustotal.com/gui/domain/huish.ac.uk) or [richuish.ac.uk](https://www.virustotal.com/gui/domain/richuish.ac.uk).
* **Identified Campaigns:** None. The infrastructure is not participating in any known malicious campaigns, phishing clusters, or command-and-control (C2) operations.

**Sector Context Analysis:**  
Although no threat actors are actively linked to this infrastructure in current telemetry, educational institutions in the UK are frequent targets of opportunistic adversaries utilizing credential harvesting (targeting identity providers such as [adfs.richuish.ac.uk](https://www.virustotal.com/gui/domain/adfs.richuish.ac.uk)) and brute-force campaigns against remote services (targeting endpoints like [remote.richuish.ac.uk](https://www.virustotal.com/gui/domain/remote.richuish.ac.uk) and [gateway.richuish.ac.uk](https://www.virustotal.com/gui/domain/gateway.richuish.ac.uk)). Defensive posture should remain proactive despite the absence of immediate indicators.

---

## III. Actionable Summary

### Remediation & Threat Mitigation Steps
1. **Restrict Internal-Only Subdomains:** Audit subdomains such as [sqlcis01.huish.ac.uk](https://www.virustotal.com/gui/domain/sqlcis01.huish.ac.uk), [sqlcis01.richuish.ac.uk](https://www.virustotal.com/gui/domain/sqlcis01.richuish.ac.uk), and [hrpayroll.richuish.ac.uk](https://www.virustotal.com/gui/domain/hrpayroll.richuish.ac.uk). Ensure these are not publicly accessible or resolving outside internal corporate/VPN boundaries.
2. **Enforce Multi-Factor Authentication (MFA):** Mandate phishing-resistant MFA across remote access points, notably [adfs.richuish.ac.uk](https://www.virustotal.com/gui/domain/adfs.richuish.ac.uk), [exchange.richuish.ac.uk](https://www.virustotal.com/gui/domain/exchange.richuish.ac.uk), [rdg.richuish.ac.uk](https://www.virustotal.com/gui/domain/rdg.richuish.ac.uk), and [moodle.richuish.ac.uk](https://www.virustotal.com/gui/domain/moodle.richuish.ac.uk).
3. **Continuous Monitoring:** Implement strict access control lists (ACLs) and logging around test/staging environments, such as [hubtest.huish.ac.uk](https://www.virustotal.com/gui/domain/hubtest.huish.ac.uk) and [hubtest.richuish.ac.uk](https://www.virustotal.com/gui/domain/hubtest.richuish.ac.uk).

### Proactive Threat Hunting YARA Rule
Because no malicious payload files were present in the provided dataset, the following YARA rule is designed for threat hunting and monitoring for external phishing kits or malicious HTML/JS pages attempting to impersonate the target organizational portals.

```yara
rule ThreatHunt_Academic_Phishing_Impersonation
{
    meta:
        description = "Detects phishing templates spoofing Richard Huish College portals or authentication forms"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"

    strings:
        $brand1 = "Richard Huish College" ascii wide nocase
        $brand2 = "huish.ac.uk" ascii wide nocase
        $brand3 = "richuish.ac.uk" ascii wide nocase
        
        $auth1 = "adfs.richuish.ac.uk" ascii wide nocase
        $auth2 = "Sign in with your organizational account" ascii wide nocase
        $auth3 = "type=\"password\"" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D or
        ( any of ($brand*) and 2 of ($auth*) )
}
```

### Network Monitoring & Blocklist Candidates
While all current vendor verdicts are **0/91** (Clean/Undetected), the historical and current IP associations should be placed on internal SOC monitoring lists for abnormal volume or unexpected protocol activity:

* **Monitored Domain Assets:**
  * [huish.ac.uk](https://www.virustotal.com/gui/domain/huish.ac.uk)
  * [richuish.ac.uk](https://www.virustotal.com/gui/domain/richuish.ac.uk)
* **Associated Network Infrastructure (IP Address Telemetry):**
  * [185.230.220.151](https://www.virustotal.com/gui/ip-address/185.230.220.151) (Wix.com hosting resolution - 2026-05-06)
  * [83.223.113.221](https://www.virustotal.com/gui/ip-address/83.223.113.221) (Historical resolution)
  * [212.38.191.151](https://www.virustotal.com/gui/ip-address/212.38.191.151) (Historical resolution)
  * [212.219.90.70](https://www.virustotal.com/gui/ip-address/212.219.90.70) (JANET Academic Network - Historical resolution)

---

## IV. Key Threats Identified

No malicious binaries, scripts, or infected endpoints were detected in the telemetry. However, categorizing the subdomains by potential operational risk highlight potential vector vulnerabilities:

```
+-----------------------------------------------------------------------------------------+
|                                    RISK CATEGORIZATION                                  |
+------------------------------------+----------------------------------------------------+
| SEVERITY LEVEL                     | DOMAIN / SUBDOMAIN TARGETS                         |
+------------------------------------+----------------------------------------------------+
| HIGH (Attack Surface Exposure)     | adfs.richuish.ac.uk, exchange.richuish.ac.uk,      |
|                                    | rdg.richuish.ac.uk, gateway.richuish.ac.uk,        |
|                                    | remote.richuish.ac.uk                              |
+------------------------------------+----------------------------------------------------+
| MEDIUM (Sensitive Data / Mgmt)     | sqlcis01.huish.ac.uk, sqlcis01.richuish.ac.uk,     |
|                                    | hrpayroll.huish.ac.uk, hrpayroll.richuish.ac.uk,   |
|                                    | jamf.richuish.ac.uk                                |
+------------------------------------+----------------------------------------------------+
| LOW / INFORMATIONAL (Public Services)| www.huish.ac.uk, store.huish.ac.uk,               |
|                                    | weather.richuish.ac.uk, moodle.richuish.ac.uk      |
+------------------------------------+----------------------------------------------------+
```

### High-Risk Exposure Surface (Authentication & Remote Gateways)
* [adfs.richuish.ac.uk](https://www.virustotal.com/gui/domain/adfs.richuish.ac.uk): Central Single Sign-On (SSO) engine. High-value target for identity theft.
* [exchange.richuish.ac.uk](https://www.virustotal.com/gui/domain/exchange.richuish.ac.uk): Mail server portal, frequently targeted via zero-day vulnerabilities (e.g., ProxyShell/ProxyNotShell variants).
* [rdg.richuish.ac.uk](https://www.virustotal.com/gui/domain/rdg.richuish.ac.uk) & [remote.richuish.ac.uk](https://www.virustotal.com/gui/domain/remote.richuish.ac.uk): Remote Desktop Services infrastructure susceptible to brute-forcing if unpatched or unmonitored.

### Medium-Risk Exposure Surface (Database & Internal Enterprise Tools)
* [sqlcis01.huish.ac.uk](https://www.virustotal.com/gui/domain/sqlcis01.huish.ac.uk) & [sqlcis01.richuish.ac.uk](https://www.virustotal.com/gui/domain/sqlcis01.richuish.ac.uk): Database hosting naming conventions exposed via DNS records. Public DNS resolution should be removed if non-essential.
* [hrpayroll.huish.ac.uk](https://www.virustotal.com/gui/domain/hrpayroll.huish.ac.uk) & [hrpayroll.richuish.ac.uk](https://www.virustotal.com/gui/domain/hrpayroll.richuish.ac.uk): Human Resources and Payroll systems containing high-value personally identifiable information (PII).
* [jamf.richuish.ac.uk](https://www.virustotal.com/gui/domain/jamf.richuish.ac.uk): Mobile Device Management (MDM) portal controlling Apple endpoints.

---

## V. Undetected/Benign Observations

All sampled web endpoints and domain resolutions yielded clean results across security scanners:

### Validated URLs (All 0-Detection Verdicts)
* [https://www.huish.ac.uk/](https://www.virustotal.com/gui/url/bdc90f4aa5af9df5f68aafb5e7e518572326a975b30abba285fc278b92129ab5) (0/92 vendors flagged as malicious) – Standard HTTPS root portal.
* [https://shop.huish.ac.uk/](https://www.virustotal.com/gui/url/d6b3d661da195f3a211d76b026be2206f84c1dc12c34a6ddbe54a2cbf7968721) (0/97 vendors flagged as malicious) – Commercial platform endpoint.
* [https://store.huish.ac.uk/](https://www.virustotal.com/gui/url/71b8fdf9c8dfcab936b4220062c084b963b2d87f630e067ca4892260f4d62d5d) (0/97 vendors flagged as malicious) – Store service portal.
* [http://huish.ac.uk/](https://www.virustotal.com/gui/url/5a9aeb6dc1752b66c2bd0680815eb51f2ae3f93bb2fe93ec63d89ada3fc9a918) (0/95 vendors flagged as malicious) – HTTP redirect endpoint.
* [https://huish.ac.uk/](https://www.virustotal.com/gui/url/da4462534bd16347eee8ae06197c0beb60f13ef4e626e98216a4356338c6c67b) (0/90 vendors flagged as malicious) – Secure apex URL.
* [https://hub.richuish.ac.uk/](https://www.virustotal.com/gui/url/5b9adbbd4411d18a6493b59d849e4e029666e3468b3beed0556e87e2907a1242) (0/97 vendors flagged as malicious) – Internal student/staff hub.

### Subdomain Mapping & Intended Functions
The secondary domain infrastructure ([richuish.ac.uk](https://www.virustotal.com/gui/domain/richuish.ac.uk) and [huish.ac.uk](https://www.virustotal.com/gui/domain/huish.ac.uk)) serves standard operational functions:
* **Academic Portals:** [moodle.richuish.ac.uk](https://www.virustotal.com/gui/domain/moodle.richuish.ac.uk), [parenthub.huish.ac.uk](https://www.virustotal.com/gui/domain/parenthub.huish.ac.uk), [parenthub.richuish.ac.uk](https://www.virustotal.com/gui/domain/parenthub.richuish.ac.uk), [hub.huish.ac.uk](https://www.virustotal.com/gui/domain/hub.huish.ac.uk), [online.huish.ac.uk](https://www.virustotal.com/gui/domain/online.huish.ac.uk).
* **Administrative & Test Services:** [autodiscover.huish.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.huish.ac.uk), [enterpriseenrollment.huish.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.huish.ac.uk), [parking.huish.ac.uk](https://www.virustotal.com/gui/domain/parking.huish.ac.uk), [parking.richuish.ac.uk](https://www.virustotal.com/gui/domain/parking.richuish.ac.uk), [booking.huish.ac.uk](https://www.virustotal.com/gui/domain/booking.huish.ac.uk), [booking.richuish.ac.uk](https://www.virustotal.com/gui/domain/booking.richuish.ac.uk), [weather.richuish.ac.uk](https://www.virustotal.com/gui/domain/weather.richuish.ac.uk), [extra.huish.ac.uk](https://www.virustotal.com/gui/domain/extra.huish.ac.uk), [home.richuish.ac.uk](https://www.virustotal.com/gui/domain/home.richuish.ac.uk).

**Conclusion:** The domains [huish.ac.uk](https://www.virustotal.com/gui/domain/huish.ac.uk) and [richuish.ac.uk](https://www.virustotal.com/gui/domain/richuish.ac.uk) represent standard, uncompromised educational institution infrastructure with no indications of current malicious activity or threat actor staging. Proactive security controls should remain focused on limiting public exposure of critical enterprise subdomains.

---

## Target (DOMAIN): [huish.ac.uk](https://www.virustotal.com/gui/domain/huish.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.huish.ac.uk/](https://www.virustotal.com/gui/url/bdc90f4aa5af9df5f68aafb5e7e518572326a975b30abba285fc278b92129ab5) *(Verdict: 0/92 malicious)*
  - [https://shop.huish.ac.uk/](https://www.virustotal.com/gui/url/d6b3d661da195f3a211d76b026be2206f84c1dc12c34a6ddbe54a2cbf7968721) *(Verdict: 0/97 malicious)*
  - [https://store.huish.ac.uk/](https://www.virustotal.com/gui/url/71b8fdf9c8dfcab936b4220062c084b963b2d87f630e067ca4892260f4d62d5d) *(Verdict: 0/97 malicious)*
  - [http://huish.ac.uk/](https://www.virustotal.com/gui/url/5a9aeb6dc1752b66c2bd0680815eb51f2ae3f93bb2fe93ec63d89ada3fc9a918) *(Verdict: 0/95 malicious)*
  - [https://huish.ac.uk/](https://www.virustotal.com/gui/url/da4462534bd16347eee8ae06197c0beb60f13ef4e626e98216a4356338c6c67b) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [185.230.220.151](https://www.virustotal.com/gui/ip-address/185.230.220.151) *(Date: 2026-05-06)*
  - [83.223.113.221](https://www.virustotal.com/gui/ip-address/83.223.113.221) *(Date: 2020-11-02)*
  - [212.38.191.151](https://www.virustotal.com/gui/ip-address/212.38.191.151) *(Date: 2019-10-13)*
  - [212.219.90.70](https://www.virustotal.com/gui/ip-address/212.219.90.70) *(Date: 2019-06-14)*
- **Subdomains**:
  - [autodiscover.huish.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.huish.ac.uk)
  - [store.huish.ac.uk](https://www.virustotal.com/gui/domain/store.huish.ac.uk)
  - [enterpriseenrollment.huish.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.huish.ac.uk)
  - [parking.huish.ac.uk](https://www.virustotal.com/gui/domain/parking.huish.ac.uk)
  - [sqlcis01.huish.ac.uk](https://www.virustotal.com/gui/domain/sqlcis01.huish.ac.uk)
  - [parenthub.huish.ac.uk](https://www.virustotal.com/gui/domain/parenthub.huish.ac.uk)
  - [hubtest.huish.ac.uk](https://www.virustotal.com/gui/domain/hubtest.huish.ac.uk)
  - [booking.huish.ac.uk](https://www.virustotal.com/gui/domain/booking.huish.ac.uk)
  - [extra.huish.ac.uk](https://www.virustotal.com/gui/domain/extra.huish.ac.uk)
  - [hrpayroll.huish.ac.uk](https://www.virustotal.com/gui/domain/hrpayroll.huish.ac.uk)
  - [portal.huish.ac.uk](https://www.virustotal.com/gui/domain/portal.huish.ac.uk)
  - [shop.huish.ac.uk](https://www.virustotal.com/gui/domain/shop.huish.ac.uk)
  - [hub.huish.ac.uk](https://www.virustotal.com/gui/domain/hub.huish.ac.uk)
  - [online.huish.ac.uk](https://www.virustotal.com/gui/domain/online.huish.ac.uk)
  - [www.huish.ac.uk](https://www.virustotal.com/gui/domain/www.huish.ac.uk)
---
## Target (DOMAIN): [richuish.ac.uk](https://www.virustotal.com/gui/domain/richuish.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://hub.richuish.ac.uk/](https://www.virustotal.com/gui/url/5b9adbbd4411d18a6493b59d849e4e029666e3468b3beed0556e87e2907a1242) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [185.230.220.151](https://www.virustotal.com/gui/ip-address/185.230.220.151) *(Date: 2026-04-05)*
  - [83.223.113.221](https://www.virustotal.com/gui/ip-address/83.223.113.221) *(Date: 2021-02-28)*
  - [212.38.191.151](https://www.virustotal.com/gui/ip-address/212.38.191.151) *(Date: 2019-11-21)*
  - [212.219.90.70](https://www.virustotal.com/gui/ip-address/212.219.90.70) *(Date: 2019-05-30)*
- **Subdomains**:
  - [weather.richuish.ac.uk](https://www.virustotal.com/gui/domain/weather.richuish.ac.uk)
  - [remote.richuish.ac.uk](https://www.virustotal.com/gui/domain/remote.richuish.ac.uk)
  - [jamf.richuish.ac.uk](https://www.virustotal.com/gui/domain/jamf.richuish.ac.uk)
  - [moodle.richuish.ac.uk](https://www.virustotal.com/gui/domain/moodle.richuish.ac.uk)
  - [parenthub.richuish.ac.uk](https://www.virustotal.com/gui/domain/parenthub.richuish.ac.uk)
  - [sqlcis01.richuish.ac.uk](https://www.virustotal.com/gui/domain/sqlcis01.richuish.ac.uk)
  - [rdg.richuish.ac.uk](https://www.virustotal.com/gui/domain/rdg.richuish.ac.uk)
  - [hubtest.richuish.ac.uk](https://www.virustotal.com/gui/domain/hubtest.richuish.ac.uk)
  - [parking.richuish.ac.uk](https://www.virustotal.com/gui/domain/parking.richuish.ac.uk)
  - [adfs.richuish.ac.uk](https://www.virustotal.com/gui/domain/adfs.richuish.ac.uk)
  - [booking.richuish.ac.uk](https://www.virustotal.com/gui/domain/booking.richuish.ac.uk)
  - [exchange.richuish.ac.uk](https://www.virustotal.com/gui/domain/exchange.richuish.ac.uk)
  - [gateway.richuish.ac.uk](https://www.virustotal.com/gui/domain/gateway.richuish.ac.uk)
  - [home.richuish.ac.uk](https://www.virustotal.com/gui/domain/home.richuish.ac.uk)
  - [hrpayroll.richuish.ac.uk](https://www.virustotal.com/gui/domain/hrpayroll.richuish.ac.uk)
---