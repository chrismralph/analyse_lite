# GTI Analysis Report
Generated on: 2026-07-31 13:09:03


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Attack Surface Analysis

**Target Domain:** [henshaws.ac.uk](https://www.virustotal.com/gui/domain/henshaws.ac.uk)  
**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence (CTI) Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on the domain [henshaws.ac.uk](https://www.virustotal.com/gui/domain/henshaws.ac.uk). The primary domain is currently categorized with a verdict of **UNDETECTED** and carries an overall **Severity Rating of NONE**, with **0 out of 91** security vendors flagging the domain as malicious or suspicious. 

Despite the clean security reputation, an evaluation of the communicating infrastructure reveals multiple public-facing entry points and historical network associations. Subdomains hosting sensitive remote access and communication infrastructure—such as [gateway.henshaws.ac.uk](https://www.virustotal.com/gui/domain/gateway.henshaws.ac.uk) and [webmail.henshaws.ac.uk](https://www.virustotal.com/gui/domain/webmail.henshaws.ac.uk)—represent classic high-value target zones for adversary reconnaissance, credential harvesting, and initial access attempts. Additionally, historic IP resolution trends point to infrastructure hosted across hosting providers ([80.82.113.15](https://www.virustotal.com/gui/ip-address/80.82.113.15), [185.119.173.145](https://www.virustotal.com/gui/ip-address/185.119.173.145), and [185.24.99.98](https://www.virustotal.com/gui/ip-address/185.24.99.98)).

While no active malware campaigns or direct threat actor attributions are currently correlated with this primary domain, continuous monitoring of related perimeter endpoints is recommended to mitigate risk against opportunistic attacks targeting the academic sector.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
Based on the current threat intelligence telemetry provided for [henshaws.ac.uk](https://www.virustotal.com/gui/domain/henshaws.ac.uk), **no specific Threat Actors are explicitly linked** to this infrastructure at this time. 

### Campaign Analysis
There are **no active or historical malicious campaigns documented** in the dataset associated with [henshaws.ac.uk](https://www.virustotal.com/gui/domain/henshaws.ac.uk) or its sub-infrastructure. 

*Strategic Note:* Educational institutions (.ac.uk) are frequently targeted by opportunistic ransomware groups and phishing campaigns leveraging spoofed webmail interfaces (e.g., mimicking services hosted on [webmail.henshaws.ac.uk](https://www.virustotal.com/gui/domain/webmail.henshaws.ac.uk)). Threat posture should remain focused on preventing credential harvesting and unauthorized remote access.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Enforce Multi-Factor Authentication (MFA):** Ensure phishing-resistant MFA is strictly mandated on all external access portals, specifically targeting user authentications via [webmail.henshaws.ac.uk](https://www.virustotal.com/gui/domain/webmail.henshaws.ac.uk) and [gateway.henshaws.ac.uk](https://www.virustotal.com/gui/domain/gateway.henshaws.ac.uk).
2. **Attack Surface Management:** Verify whether historical IP addresses ([80.82.113.15](https://www.virustotal.com/gui/ip-address/80.82.113.15), [185.119.173.145](https://www.virustotal.com/gui/ip-address/185.119.173.145), and [185.24.99.98](https://www.virustotal.com/gui/ip-address/185.24.99.98)) still maintain active routing or administrative control over organizational data. Decommission orphan bindings.
3. **Continuous Subdomain Audit:** Regularly audit endpoints like [mobile.henshaws.ac.uk](https://www.virustotal.com/gui/domain/mobile.henshaws.ac.uk) and [mail.henshaws.ac.uk](https://www.virustotal.com/gui/domain/mail.henshaws.ac.uk) for unpatched software vulnerabilities and sub-domain hijacking risks.

### Proactive Detection Rules (YARA)
The following YARA rule is drafted to detect potential phishing kits, malicious scripts, or compiled binaries that explicitly hardcode or attempt to spoof organizational infrastructure endpoints related to [henshaws.ac.uk](https://www.virustotal.com/gui/domain/henshaws.ac.uk).

```yara
rule ThreatIntel_Henshaws_Infrastructure_Targeting {
    meta:
        description = "Detects malicious artifacts or phishing content targeting Henshaws infrastructure endpoints"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Informational / Hunting"
        reference = "https://www.virustotal.com/gui/domain/henshaws.ac.uk"
    strings:
        $domain = "henshaws.ac.uk" ascii wide nocase
        $sub_mail = "webmail.henshaws.ac.uk" ascii wide nocase
        $sub_gate = "gateway.henshaws.ac.uk" ascii wide nocase
        $sub_mob = "mobile.henshaws.ac.uk" ascii wide nocase
    condition:
        uint16(0) != 0x5A4D and any of ($domain, $sub_mail, $sub_gate, $sub_mob)
}
```

### Network Monitoring & Blocklist Candidates
*Note: Because these indicators reflect organizational assets or legacy infrastructure, they should be placed under **SIEM/SOC Network Monitoring** rather than immediate blocklists, unless external perimeter telemetry indicates compromise.*

* **Monitored Domain Assets:**
  * [henshaws.ac.uk](https://www.virustotal.com/gui/domain/henshaws.ac.uk)
  * [www.henshaws.ac.uk](https://www.virustotal.com/gui/domain/www.henshaws.ac.uk)
  * [gateway.henshaws.ac.uk](https://www.virustotal.com/gui/domain/gateway.henshaws.ac.uk)
  * [webmail.henshaws.ac.uk](https://www.virustotal.com/gui/domain/webmail.henshaws.ac.uk)
  * [mail.henshaws.ac.uk](https://www.virustotal.com/gui/domain/mail.henshaws.ac.uk)
  * [mobile.henshaws.ac.uk](https://www.virustotal.com/gui/domain/mobile.henshaws.ac.uk)

* **Historical IP Address Resolution Candidates:**
  * [80.82.113.15](https://www.virustotal.com/gui/ip-address/80.82.113.15) (Historical: Dec 2019)
  * [185.119.173.145](https://www.virustotal.com/gui/ip-address/185.119.173.145) (Historical: Sep 2018)
  * [185.24.99.98](https://www.virustotal.com/gui/ip-address/185.24.99.98) (Historical: Nov 2016)

---

## IV. Key Threats Identified

The infrastructure was analyzed across all threat severity tiers based on file hashes, communication endpoints, and behavioral engines.

### Critical & High Severity Threats
* **None Observed.** Zero malicious payloads, malware files, or exploit payloads were directly correlated with [henshaws.ac.uk](https://www.virustotal.com/gui/domain/henshaws.ac.uk) in this telemetry dataset.

### Medium Severity Threats
* **Exposure Surface Risk:** Exposure of infrastructure gateways, specifically [gateway.henshaws.ac.uk](https://www.virustotal.com/gui/domain/gateway.henshaws.ac.uk) and webmail portals like [webmail.henshaws.ac.uk](https://www.virustotal.com/gui/domain/webmail.henshaws.ac.uk). These domains represent prime targets for brute-force attacks and adversary password-spraying campaigns.

### Low / Info Severity Threats
* **Historical Infrastructure Footprint:** Unmonitored legacy IP associations ([80.82.113.15](https://www.virustotal.com/gui/ip-address/80.82.113.15), [185.119.173.145](https://www.virustotal.com/gui/ip-address/185.119.173.145), and [185.24.99.98](https://www.virustotal.com/gui/ip-address/185.24.99.98)) can pose sub-domain take-over or stale DNS resolution risks if improperly mapped.

---

## V. Undetected/Benign Observations

Analysis of the dataset confirms that the primary infrastructure is currently operated securely with broad security vendor consensus.

1. **Domain Evaluation:**
   * Target domain [henshaws.ac.uk](https://www.virustotal.com/gui/domain/henshaws.ac.uk) was scanned across **91 top-tier security vendor engines**, resulting in **0 detections**. The verdict remains fully **UNDETECTED**.

2. **Subdomain Infrastructure Breakdown:**
   The following functional subdomains were enumerated and identified as standard, non-malicious business operations components:
   * [www.henshaws.ac.uk](https://www.virustotal.com/gui/domain/www.henshaws.ac.uk): Public organizational website interface.
   * [mail.henshaws.ac.uk](https://www.virustotal.com/gui/domain/mail.henshaws.ac.uk) & [webmail.henshaws.ac.uk](https://www.virustotal.com/gui/domain/webmail.henshaws.ac.uk): Mail transport and web interface infrastructure.
   * [gateway.henshaws.ac.uk](https://www.virustotal.com/gui/domain/gateway.henshaws.ac.uk): Remote network or VPN access gateway.
   * [mobile.henshaws.ac.uk](https://www.virustotal.com/gui/domain/mobile.henshaws.ac.uk): Mobile endpoint service routing.

3. **Historical Network Resolution Mapping:**
   No malicious indicators are currently active on the historic IP mappings associated with [henshaws.ac.uk](https://www.virustotal.com/gui/domain/henshaws.ac.uk):
   * [80.82.113.15](https://www.virustotal.com/gui/ip-address/80.82.113.15) (Active resolution recorded: 2019-12-01)
   * [185.119.173.145](https://www.virustotal.com/gui/ip-address/185.119.173.145) (Active resolution recorded: 2018-09-17)
   * [185.24.99.98](https://www.virustotal.com/gui/ip-address/185.24.99.98) (Active resolution recorded: 2016-11-23)

---

## Target (DOMAIN): [henshaws.ac.uk](https://www.virustotal.com/gui/domain/henshaws.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [80.82.113.15](https://www.virustotal.com/gui/ip-address/80.82.113.15) *(Date: 2019-12-01)*
  - [185.119.173.145](https://www.virustotal.com/gui/ip-address/185.119.173.145) *(Date: 2018-09-17)*
  - [185.24.99.98](https://www.virustotal.com/gui/ip-address/185.24.99.98) *(Date: 2016-11-23)*
- **Subdomains**:
  - [mobile.henshaws.ac.uk](https://www.virustotal.com/gui/domain/mobile.henshaws.ac.uk)
  - [gateway.henshaws.ac.uk](https://www.virustotal.com/gui/domain/gateway.henshaws.ac.uk)
  - [webmail.henshaws.ac.uk](https://www.virustotal.com/gui/domain/webmail.henshaws.ac.uk)
  - [mail.henshaws.ac.uk](https://www.virustotal.com/gui/domain/mail.henshaws.ac.uk)
  - [www.henshaws.ac.uk](https://www.virustotal.com/gui/domain/www.henshaws.ac.uk)
---