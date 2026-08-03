# GTI Analysis Report
Generated on: 2026-07-31 13:13:26


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for `landmarks.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Date:** July 31, 2026  
**Target Entity:** [landmarks.ac.uk](https://www.virustotal.com/gui/domain/landmarks.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [landmarks.ac.uk](https://www.virustotal.com/gui/domain/landmarks.ac.uk), representing a UK higher education/academic institution infrastructure. Across 91 security vendor engines, the primary domain maintains a clean security posture with an assessment verdict of **UNDETECTED** and a severity score of **NONE**.

Key findings from the analysis of associated infrastructure, historic IP resolutions, and subdomains include:
- **Clean Reputation:** None of the associated web resources, including [https://www.landmarks.ac.uk/](https://www.virustotal.com/gui/url/d2e09a4ef38efc5b5b28d191235873d210f7c6841d5b96093cbc9dc2a5d93873), [http://landmarks.ac.uk/](https://www.virustotal.com/gui/url/252b365fd0cfd684416e962ae8f4cde6b3dd56e5a19f5e3ed727980cd93a6582), or [http://assets.email.landmarks.ac.uk/](https://www.virustotal.com/gui/url/d78ab7a635672af94c05907f13979d4314eb2c8be20e0ceb23c9b35ccf9ecab5), display flags for malicious activity across 90+ security scanning engines.
- **Infrastructure Evolution:** The target infrastructure has migrated over time from legacy hosted addresses—such as [92.243.13.207](https://www.virustotal.com/gui/ip-address/92.243.13.207) (2017), [92.243.16.77](https://www.virustotal.com/gui/ip-address/92.243.16.77) (2018), and [91.197.229.244](https://www.virustotal.com/gui/ip-address/91.197.229.244) (2019)—to modern cloud hosting environments represented by [35.214.49.222](https://www.virustotal.com/gui/ip-address/35.214.49.222) (2024) and [35.214.38.86](https://www.virustotal.com/gui/ip-address/35.214.38.86) (2025).
- **Attack Surface Exposure:** Ten active subdomains were enumerated. While benign, public-facing non-production environments such as [staging.landmarks.ac.uk](https://www.virustotal.com/gui/domain/staging.landmarks.ac.uk) and [landing-test.landmarks.ac.uk](https://www.virustotal.com/gui/domain/landing-test.landmarks.ac.uk) represent informational attack surface exposure that requires routine access controls.

---

## II. Threat Actors and Campaigns

Based on current multi-engine telemetry and global threat intelligence correlation, **no active threat actors or campaign attributions** are linked to [landmarks.ac.uk](https://www.virustotal.com/gui/domain/landmarks.ac.uk). 

### Threat Landscape Context:
* **Academic Sector Vulnerability:** While [landmarks.ac.uk](https://www.virustotal.com/gui/domain/landmarks.ac.uk) exhibits no present compromises or targeted adversary activity, UK academic infrastructure remain high-value targets for APT groups (e.g., credential harvesting campaigns, research IP theft) and opportunistic ransomware threat actors.
* **Email Exposure Vectors:** Endpoints like [mail.landmarks.ac.uk](https://www.virustotal.com/gui/domain/mail.landmarks.ac.uk) and [autodiscover.landmarks.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.landmarks.ac.uk) represent standard entry points often targeted during credential phishing campaigns or brute-force spray attacks.

---

## III. Actionable Summary

### Prioritized Remediation & Posture Hardening Steps

1. **Restrict Staging and Test Subdomains:** Restrict public access to [staging.landmarks.ac.uk](https://www.virustotal.com/gui/domain/staging.landmarks.ac.uk) and [landing-test.landmarks.ac.uk](https://www.virustotal.com/gui/domain/landing-test.landmarks.ac.uk) using IP whitelisting or VPN authentication to prevent exposure of non-production code or sensitive user workflows.
2. **Email Security Architecture Review:** Validate SPF, DKIM, and DMARC enforcement across mail subdomains, specifically [email.landmarks.ac.uk](https://www.virustotal.com/gui/domain/email.landmarks.ac.uk) and [mail.landmarks.ac.uk](https://www.virustotal.com/gui/domain/mail.landmarks.ac.uk), to prevent domain spoofing.
3. **Decommission Legacy Infrastructure:** Ensure historical IP allocations (e.g., [92.243.13.207](https://www.virustotal.com/gui/ip-address/92.243.13.207), [92.243.16.77](https://www.virustotal.com/gui/ip-address/92.243.16.77)) no longer contain stale DNS records pointing to former hosting facilities.

### Proactive Detection Signatures (YARA)

Because no malicious binary payloads were identified during this assessment, the following draft YARA rule is provided to detect unauthorized references to institutional infrastructure in memory or file artifacts during threat hunting operations:

```yara
rule Proactive_Domain_Hunting_Landmarks {
    meta:
        description = "Detects references to landmarks.ac.uk domain infrastructure in memory or binaries"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Informational"

    strings:
        $domain = "landmarks.ac.uk" ascii wide nocase
        $sub1 = "databridge.landmarks.ac.uk" ascii wide nocase
        $sub2 = "infolio.landmarks.ac.uk" ascii wide nocase
        $sub3 = "staging.landmarks.ac.uk" ascii wide nocase

    condition:
        $domain or any of ($sub*)
}
```

### Network Blocklist Candidates

> **Note:** Zero indicators were flagged as malicious by security vendor consensus. The following IPs and domains should **NOT** be blocked outright in egress firewalls to avoid service disruption, but should be added to **Internal Security Information and Event Management (SIEM) Watchlists** for continuous logging.

* **Primary Infrastructure Watchlist:**
  * [landmarks.ac.uk](https://www.virustotal.com/gui/domain/landmarks.ac.uk)
  * [35.214.38.86](https://www.virustotal.com/gui/ip-address/35.214.38.86)
  * [35.214.49.222](https://www.virustotal.com/gui/ip-address/35.214.49.222)
* **Subdomain Watchlist:**
  * [databridge.landmarks.ac.uk](https://www.virustotal.com/gui/domain/databridge.landmarks.ac.uk)
  * [infolio.landmarks.ac.uk](https://www.virustotal.com/gui/domain/infolio.landmarks.ac.uk)
  * [ilo.landmarks.ac.uk](https://www.virustotal.com/gui/domain/ilo.landmarks.ac.uk)

---

## IV. Key Threats Identified

A breakdown of potential risk levels across the analyzed assets is detailed below:

| Severity Level | Identifier / Asset | Classification | Description |
| :--- | :--- | :--- | :--- |
| **Critical** | *None* | N/A | No malicious binaries, exploit payloads, or active Command & Control (C2) domains detected. |
| **High** | *None* | N/A | No high-risk threats detected across vendor engine evaluation. |
| **Medium / Operational** | [staging.landmarks.ac.uk](https://www.virustotal.com/gui/domain/staging.landmarks.ac.uk) | Information Exposure | Exposed staging domain. May expose unpatched features or test data if unauthenticated. |
| **Medium / Operational** | [landing-test.landmarks.ac.uk](https://www.virustotal.com/gui/domain/landing-test.landmarks.ac.uk) | Information Exposure | Publicly resolvable testing endpoint requiring evaluation of public access controls. |
| **Low / Informational** | [https://www.landmarks.ac.uk/](https://www.virustotal.com/gui/url/d2e09a4ef38efc5b5b28d191235873d210f7c6841d5b96093cbc9dc2a5d93873) | Primary URL | Fully legitimate primary web application endpoint (0/92 vendor flags). |

---

## V. Undetected/Benign Observations

All assets evaluated within the GTI dataset show clean vendor reputations. Below is a detailed breakdown of the benign resources and their observed functionality:

### 1. Web Infrastructure & Communications
* **Root & Web URLs:** [https://www.landmarks.ac.uk/](https://www.virustotal.com/gui/url/d2e09a4ef38efc5b5b28d191235873d210f7c6841d5b96093cbc9dc2a5d93873) (0/92), [http://landmarks.ac.uk/](https://www.virustotal.com/gui/url/252b365fd0cfd684416e962ae8f4cde6b3dd56e5a19f5e3ed727980cd93a6582) (0/95), and subdomains [www.landmarks.ac.uk](https://www.virustotal.com/gui/domain/www.landmarks.ac.uk), [landing.landmarks.ac.uk](https://www.virustotal.com/gui/domain/landing.landmarks.ac.uk) host primary institutional web services.
* **Email & Exchange Services:** [email.landmarks.ac.uk](https://www.virustotal.com/gui/domain/email.landmarks.ac.uk), [mail.landmarks.ac.uk](https://www.virustotal.com/gui/domain/mail.landmarks.ac.uk), [autodiscover.landmarks.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.landmarks.ac.uk), and assets resource [http://assets.email.landmarks.ac.uk/](https://www.virustotal.com/gui/url/d78ab7a635672af94c05907f13979d4314eb2c8be20e0ceb23c9b35ccf9ecab5) (0/97) manage outbound email communication, client configuration, and embedded email media.

### 2. Operational & Educational Portals
* **Internal Data Portals:** [databridge.landmarks.ac.uk](https://www.virustotal.com/gui/domain/databridge.landmarks.ac.uk), [infolio.landmarks.ac.uk](https://www.virustotal.com/gui/domain/infolio.landmarks.ac.uk), and [ilo.landmarks.ac.uk](https://www.virustotal.com/gui/domain/ilo.landmarks.ac.uk) handle academic administrative services, institutional information frameworks, and internal integration databases.

### 3. IP Resolution History
Historical IP resolution logs indicate a stable transition in web hosting infrastructure over time:
* **Active/Recent Cloud Hosting:**
  * [35.214.38.86](https://www.virustotal.com/gui/ip-address/35.214.38.86) (Resolved on 2025-09-02)
  * [35.214.49.222](https://www.virustotal.com/gui/ip-address/35.214.49.222) (Resolved on 2024-04-12)
* **Legacy IP Addresses:**
  * [91.197.229.244](https://www.virustotal.com/gui/ip-address/91.197.229.244) (Resolved on 2019-12-06)
  * [92.243.16.77](https://www.virustotal.com/gui/ip-address/92.243.16.77) (Resolved on 2018-11-08)
  * [92.243.13.207](https://www.virustotal.com/gui/ip-address/92.243.13.207) (Resolved on 2017-05-19)

---

## Target (DOMAIN): [landmarks.ac.uk](https://www.virustotal.com/gui/domain/landmarks.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.landmarks.ac.uk/](https://www.virustotal.com/gui/url/d2e09a4ef38efc5b5b28d191235873d210f7c6841d5b96093cbc9dc2a5d93873) *(Verdict: 0/92 malicious)*
  - [http://landmarks.ac.uk/](https://www.virustotal.com/gui/url/252b365fd0cfd684416e962ae8f4cde6b3dd56e5a19f5e3ed727980cd93a6582) *(Verdict: 0/95 malicious)*
  - [http://assets.email.landmarks.ac.uk/](https://www.virustotal.com/gui/url/d78ab7a635672af94c05907f13979d4314eb2c8be20e0ceb23c9b35ccf9ecab5) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.38.86](https://www.virustotal.com/gui/ip-address/35.214.38.86) *(Date: 2025-09-02)*
  - [35.214.49.222](https://www.virustotal.com/gui/ip-address/35.214.49.222) *(Date: 2024-04-12)*
  - [91.197.229.244](https://www.virustotal.com/gui/ip-address/91.197.229.244) *(Date: 2019-12-06)*
  - [92.243.16.77](https://www.virustotal.com/gui/ip-address/92.243.16.77) *(Date: 2018-11-08)*
  - [92.243.13.207](https://www.virustotal.com/gui/ip-address/92.243.13.207) *(Date: 2017-05-19)*
- **Subdomains**:
  - [landing-test.landmarks.ac.uk](https://www.virustotal.com/gui/domain/landing-test.landmarks.ac.uk)
  - [landing.landmarks.ac.uk](https://www.virustotal.com/gui/domain/landing.landmarks.ac.uk)
  - [email.landmarks.ac.uk](https://www.virustotal.com/gui/domain/email.landmarks.ac.uk)
  - [ilo.landmarks.ac.uk](https://www.virustotal.com/gui/domain/ilo.landmarks.ac.uk)
  - [databridge.landmarks.ac.uk](https://www.virustotal.com/gui/domain/databridge.landmarks.ac.uk)
  - [infolio.landmarks.ac.uk](https://www.virustotal.com/gui/domain/infolio.landmarks.ac.uk)
  - [mail.landmarks.ac.uk](https://www.virustotal.com/gui/domain/mail.landmarks.ac.uk)
  - [staging.landmarks.ac.uk](https://www.virustotal.com/gui/domain/staging.landmarks.ac.uk)
  - [autodiscover.landmarks.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.landmarks.ac.uk)
  - [www.landmarks.ac.uk](https://www.virustotal.com/gui/domain/www.landmarks.ac.uk)
---