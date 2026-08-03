# GTI Analysis Report
Generated on: 2026-07-31 13:04:29


## Executive AI Risk Report (Gemini)
# Executive Risk Report

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Target Assessed:** [enterprise.ac.uk](https://www.virustotal.com/gui/domain/enterprise.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [enterprise.ac.uk](https://www.virustotal.com/gui/domain/enterprise.ac.uk) using aggregated telemetry and multi-engine diagnostic data. The current overall risk verdict for this domain is **UNDETECTED**, with a **NONE** severity rating. Out of **91 security vendors**, zero (0) engines flagged the primary domain as malicious or suspicious. Similarly, associated HTTP and HTTPS endpoints evaluated across **92 security vendors** returned zero malicious detections.

Analysis of the domain's historical telemetry reveals standard academic/enterprise web hosting infrastructure characterized by cPanel services, mail integration, virtual private server management, and webmail interfaces. Historical IP address resolutions show DNS shifts dating from 2015 to late 2019 across multiple hosting networks ([89.248.60.120](https://www.virustotal.com/gui/ip-address/89.248.60.120), [35.189.122.196](https://www.virustotal.com/gui/ip-address/35.189.122.196), and [5.134.11.199](https://www.virustotal.com/gui/ip-address/5.134.11.199)). 

While no active malicious activity, malware payloads, or malicious C2 infrastructure are currently associated with [enterprise.ac.uk](https://www.virustotal.com/gui/domain/enterprise.ac.uk), the presence of administrative subdomains (e.g., [cpanel.enterprise.ac.uk](https://www.virustotal.com/gui/domain/cpanel.enterprise.ac.uk) and [webmail.enterprise.ac.uk](https://www.virustotal.com/gui/domain/webmail.enterprise.ac.uk)) highlights a standard external attack surface requiring baseline authentication controls and perimeter monitoring.

---

## II. Threat Actors and Campaigns

Based on the dataset analyzed, **no known Threat Actors or active Threat Campaigns** are directly linked or attributed to [enterprise.ac.uk](https://www.virustotal.com/gui/domain/enterprise.ac.uk) or its subdomains.

### Attack Surface & Vulnerability Analysis
Although no active adversary attribution exists, administrative endpoints associated with the domain represent potential entry points for generic campaign operations if misconfigured:
* **Credential Harvesting Vector:** Subdomains like [webmail.enterprise.ac.uk](https://www.virustotal.com/gui/domain/webmail.enterprise.ac.uk) and [cpanel.enterprise.ac.uk](https://www.virustotal.com/gui/domain/cpanel.enterprise.ac.uk) are primary targets for phishing and brute-force campaigns aiming to acquire legitimate academic or enterprise credentials.
* **Infrastructure Misconfiguration Risks:** Management services exposed through endpoints such as [vps.enterprise.ac.uk](https://www.virustotal.com/gui/domain/vps.enterprise.ac.uk) and [webdisk.enterprise.ac.uk](https://www.virustotal.com/gui/domain/webdisk.enterprise.ac.uk) require strict network access controls to mitigate unauthorized file hosting or lateral movement.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Administrative Access Control:** Enforce Multi-Factor Authentication (MFA) and restrict source IP access (where feasible) for administrative control panels, specifically [cpanel.enterprise.ac.uk](https://www.virustotal.com/gui/domain/cpanel.enterprise.ac.uk) and [vps.enterprise.ac.uk](https://www.virustotal.com/gui/domain/vps.enterprise.ac.uk).
2. **Email & Domain Authentication:** Implement and enforce strict SPF, DKIM, and DMARC (`p=reject`) policies across [enterprise.ac.uk](https://www.virustotal.com/gui/domain/enterprise.ac.uk) and [mail.enterprise.ac.uk](https://www.virustotal.com/gui/domain/mail.enterprise.ac.uk) to prevent spoofing and unauthorized email dissemination via [autodiscover.enterprise.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.enterprise.ac.uk).
3. **Historical IP Monitoring:** Monitor outbound enterprise traffic logs for anomalous connections to historical IP addresses, particularly older hosting nodes such as [89.248.60.120](https://www.virustotal.com/gui/ip-address/89.248.60.120).

### Threat Hunting YARA Rule
Since no specific malicious binaries were identified in the telemetry, the following proactive threat hunting rule is designed to inspect web server deployments, phishing landing pages, or local configuration files for references to the target infrastructure:

```yara
rule Hunt_Academic_Enterprise_Phishing_Artifacts {
    meta:
        description = "Proactive hunting rule targeting credential harvesting templates or unauthorized references to enterprise domain endpoints"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Low"
    strings:
        $domain = "enterprise.ac.uk" ascii wide nocase
        $endpoint_cpanel = "cpanel.enterprise.ac.uk" ascii wide nocase
        $endpoint_webmail = "webmail.enterprise.ac.uk" ascii wide nocase
        $pwd_field = "type=\"password\"" ascii wide nocase
    condition:
        $domain and ($pwd_field or any of ($endpoint_*))
}
```

### Network Monitoring & Blocklist Candidates
*Note: The following indicators represent infrastructure extracted from telemetry. While currently flagged as benign, they should be logged and monitored for structural shifts.*

* **Domains / Subdomains:**
  * [enterprise.ac.uk](https://www.virustotal.com/gui/domain/enterprise.ac.uk)
  * [www.enterprise.ac.uk](https://www.virustotal.com/gui/domain/www.enterprise.ac.uk)
  * [mail.enterprise.ac.uk](https://www.virustotal.com/gui/domain/mail.enterprise.ac.uk)
  * [cpanel.enterprise.ac.uk](https://www.virustotal.com/gui/domain/cpanel.enterprise.ac.uk)
  * [webmail.enterprise.ac.uk](https://www.virustotal.com/gui/domain/webmail.enterprise.ac.uk)
  * [vps.enterprise.ac.uk](https://www.virustotal.com/gui/domain/vps.enterprise.ac.uk)
  * [webdisk.enterprise.ac.uk](https://www.virustotal.com/gui/domain/webdisk.enterprise.ac.uk)
  * [autodiscover.enterprise.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.enterprise.ac.uk)
  * [cpcontacts.enterprise.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.enterprise.ac.uk)
  * [cpcalendars.enterprise.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.enterprise.ac.uk)

* **IP Resolutions (Historical):**
  * [5.134.11.199](https://www.virustotal.com/gui/ip-address/5.134.11.199) (Last seen: 2019-12-13)
  * [35.189.122.196](https://www.virustotal.com/gui/ip-address/35.189.122.196) (Last seen: 2019-06-10)
  * [89.248.60.120](https://www.virustotal.com/gui/ip-address/89.248.60.120) (Last seen: 2015-07-17)

---

## IV. Key Threats Identified

The telemetry provided returned **no malicious file hashes** or executable threats associated with [enterprise.ac.uk](https://www.virustotal.com/gui/domain/enterprise.ac.uk). Below is the breakdown by severity level:

* **Critical Severity Threats:** None identified.
* **High Severity Threats:** None identified.
* **Medium Severity Threats:** None identified.
* **Low / Informational Threats:** None identified.

### Engine Evaluation Metrics
* **Primary Domain ([enterprise.ac.uk](https://www.virustotal.com/gui/domain/enterprise.ac.uk)):** 0 / 91 Vendors Flagged Malicious (100% Clean Rating).
* **Associated HTTP/HTTPS Endpoints:** 0 / 92 Vendors Flagged Malicious across all scanned variants.

---

## V. Undetected/Benign Observations

Detailed inspection confirms that [enterprise.ac.uk](https://www.virustotal.com/gui/domain/enterprise.ac.uk) and all associated endpoints display entirely benign characteristics across security vendor engines.

### Evaluated Endpoint Telemetry
All submitted root and web URLs returned explicit negative detections (0/92 vendor flags):
* [https://www.enterprise.ac.uk/](https://www.virustotal.com/gui/url/097be00e3bcf0c4a15c4ef00b705981d93b5dfa9bc53df0a7161141fe8ae0baf) — Verdict: Benign / Undetected (0/92)
* [http://www.enterprise.ac.uk/](https://www.virustotal.com/gui/url/d7a89a7d06bad939538998093b4ed4671526aaad629f261f74fc9af8ae4ee0a2) — Verdict: Benign / Undetected (0/92)
* [https://enterprise.ac.uk/](https://www.virustotal.com/gui/url/65f9a6219ad3a22f28d72c9f7b3d81a2a9e230a3c728ab59d4abd9d4ef96e2ba) — Verdict: Benign / Undetected (0/92)
* [http://enterprise.ac.uk/](https://www.virustotal.com/gui/url/2ab598d3aeb8499a3e2a29c9863942b0a89af81934e30dffa3276295d85a4abf) — Verdict: Benign / Undetected (0/92)

### IP Resolution Analysis
The target domain has mapped to three distinct IP addresses over time:
1. [5.134.11.199](https://www.virustotal.com/gui/ip-address/5.134.11.199): Most recent recorded resolution on December 13, 2019.
2. [35.189.122.196](https://www.virustotal.com/gui/ip-address/35.189.122.196): Recorded on June 10, 2019 (Google Cloud Platform infrastructure).
3. [89.248.60.120](https://www.virustotal.com/gui/ip-address/89.248.60.120): Legacy resolution recorded on July 17, 2015.

### Subdomain Topology Assessment
The enumerated subdomains represent standard Linux web hosting (cPanel/WHM) deployment patterns:
* **Management & Virtualization:** [cpanel.enterprise.ac.uk](https://www.virustotal.com/gui/domain/cpanel.enterprise.ac.uk) and [vps.enterprise.ac.uk](https://www.virustotal.com/gui/domain/vps.enterprise.ac.uk) facilitate system administration.
* **Mail & Communications:** [mail.enterprise.ac.uk](https://www.virustotal.com/gui/domain/mail.enterprise.ac.uk), [webmail.enterprise.ac.uk](https://www.virustotal.com/gui/domain/webmail.enterprise.ac.uk), and [autodiscover.enterprise.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.enterprise.ac.uk) support email client configuration and remote webmail access.
* **Groupware Services:** [cpcontacts.enterprise.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.enterprise.ac.uk), [cpcalendars.enterprise.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.enterprise.ac.uk), and [webdisk.enterprise.ac.uk](https://www.virustotal.com/gui/domain/webdisk.enterprise.ac.uk) manage CardDAV, CalDAV, and WebDAV sync mechanisms.
* **Primary Web Presence:** [www.enterprise.ac.uk](https://www.virustotal.com/gui/domain/www.enterprise.ac.uk) serves standard public HTTP/HTTPS traffic.

**Conclusion:** The infrastructure around [enterprise.ac.uk](https://www.virustotal.com/gui/domain/enterprise.ac.uk) poses no current security threat. Threat intelligence monitoring should remain active to detect any future unauthorized changes or compromise of exposed web management interfaces.

---

## Target (DOMAIN): [enterprise.ac.uk](https://www.virustotal.com/gui/domain/enterprise.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.enterprise.ac.uk/](https://www.virustotal.com/gui/url/097be00e3bcf0c4a15c4ef00b705981d93b5dfa9bc53df0a7161141fe8ae0baf) *(Verdict: 0/92 malicious)*
  - [http://www.enterprise.ac.uk/](https://www.virustotal.com/gui/url/d7a89a7d06bad939538998093b4ed4671526aaad629f261f74fc9af8ae4ee0a2) *(Verdict: 0/92 malicious)*
  - [https://enterprise.ac.uk/](https://www.virustotal.com/gui/url/65f9a6219ad3a22f28d72c9f7b3d81a2a9e230a3c728ab59d4abd9d4ef96e2ba) *(Verdict: 0/92 malicious)*
  - [http://enterprise.ac.uk/](https://www.virustotal.com/gui/url/2ab598d3aeb8499a3e2a29c9863942b0a89af81934e30dffa3276295d85a4abf) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [5.134.11.199](https://www.virustotal.com/gui/ip-address/5.134.11.199) *(Date: 2019-12-13)*
  - [35.189.122.196](https://www.virustotal.com/gui/ip-address/35.189.122.196) *(Date: 2019-06-10)*
  - [89.248.60.120](https://www.virustotal.com/gui/ip-address/89.248.60.120) *(Date: 2015-07-17)*
- **Subdomains**:
  - [enterprise.ac.uk](https://www.virustotal.com/gui/domain/enterprise.ac.uk)
  - [cpcontacts.enterprise.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.enterprise.ac.uk)
  - [autodiscover.enterprise.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.enterprise.ac.uk)
  - [vps.enterprise.ac.uk](https://www.virustotal.com/gui/domain/vps.enterprise.ac.uk)
  - [webmail.enterprise.ac.uk](https://www.virustotal.com/gui/domain/webmail.enterprise.ac.uk)
  - [cpcalendars.enterprise.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.enterprise.ac.uk)
  - [cpanel.enterprise.ac.uk](https://www.virustotal.com/gui/domain/cpanel.enterprise.ac.uk)
  - [webdisk.enterprise.ac.uk](https://www.virustotal.com/gui/domain/webdisk.enterprise.ac.uk)
  - [mail.enterprise.ac.uk](https://www.virustotal.com/gui/domain/mail.enterprise.ac.uk)
  - [www.enterprise.ac.uk](https://www.virustotal.com/gui/domain/www.enterprise.ac.uk)
---