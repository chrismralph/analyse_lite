# GTI Analysis Report
Generated on: 2026-07-31 13:04:07


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Target Domain:** [embs.ac.uk](https://www.virustotal.com/gui/domain/embs.ac.uk)  
**Date of Analysis:** July 31, 2026  
**Assessment Verdict:** UNDETECTED (0/91 Security Vendors Flagged)  
**Overall Risk Severity:** NONE / INFORMATIONAL  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted for the target domain [embs.ac.uk](https://www.virustotal.com/gui/domain/embs.ac.uk). Query results across 91 global security vendors and threat intelligence feeds indicate that the primary domain and its associated public web endpoints are **clean and undetected** for malicious activity, resulting in a baseline severity assessment of **NONE**.

The domain is associated with an educational or academic entity under the `.ac.uk` top-level domain. Telemetry reveals a cluster of 11 identified subdomains serving standard administrative, DNS, and mail transfer infrastructure functions. A historical IP address resolution was recorded on March 5, 2020, pointing to [84.18.198.45](https://www.virustotal.com/gui/ip-address/84.18.198.45).

While no active malware, C2 infrastructure, or phishing campaigns are currently tied to this domain, public-facing mail gateways (e.g., [mail11.embs.ac.uk](https://www.virustotal.com/gui/domain/mail11.embs.ac.uk), [relay2.embs.ac.uk](https://www.virustotal.com/gui/domain/relay2.embs.ac.uk)) and internal host designations (e.g., [sniper.embs.ac.uk](https://www.virustotal.com/gui/domain/sniper.embs.ac.uk)) represent potential attack surface vectors that require routine attack surface management (ASM) and strict email security alignment.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
* **Associated Threat Actors:** None Identified.
* **Deep Analysis:** Current threat intelligence telemetry shows no known Advanced Persistent Threat (APT) groups, threat groups, or cybercrime syndicates leveraging [embs.ac.uk](https://www.virustotal.com/gui/domain/embs.ac.uk) or its subdomains as operational command-and-control (C2) servers, malware staging environments, or exfiltration endpoints.

### Campaign Activity
* **Active Campaigns:** None Identified.
* **Analysis:** There are no active telemetry indicators linking endpoints such as [https://www.embs.ac.uk/](https://www.virustotal.com/gui/url/da76cbe15387c40f179832155ccb213d6472f8194862b147e547a599b2bf249c) or [http://embs.ac.uk/](https://www.virustotal.com/gui/url/5015fd801eec3c723bc618760579a60858df125cf7164affe8d9bbd10b1ab24b) to active credential harvesting, business email compromise (BEC), or malware distribution campaigns. 
* **Operational Risk Assessment:** Educational domains are frequent targets for sub-domain takeover, typosquatting, and email spoofing due to domain trust ratings. Continuous monitoring of subdomains like [webmail.embs.ac.uk](https://www.virustotal.com/gui/domain/webmail.embs.ac.uk) is recommended to prevent unauthorized relay operations or login portal phishing clones.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Attack Surface Management (ASM):** Audit all 11 subdomains to confirm that legacy servers (e.g., [server.embs.ac.uk](https://www.virustotal.com/gui/domain/server.embs.ac.uk)) and specialized hosts (e.g., [sniper.embs.ac.uk](https://www.virustotal.com/gui/domain/sniper.embs.ac.uk)) are fully patched and do not expose unauthenticated services.
2. **Email Security Hardening:** Ensure proper SPF, DKIM, and DMARC enforcement across mail subdomains including [mail11.embs.ac.uk](https://www.virustotal.com/gui/domain/mail11.embs.ac.uk), [relay2.embs.ac.uk](https://www.virustotal.com/gui/domain/relay2.embs.ac.uk), [post.embs.ac.uk](https://www.virustotal.com/gui/domain/post.embs.ac.uk), [po.embs.ac.uk](https://www.virustotal.com/gui/domain/po.embs.ac.uk), and [mx10.embs.ac.uk](https://www.virustotal.com/gui/domain/mx10.embs.ac.uk) to prevent domain spoofing.
3. **DNS Hygiene:** Audit DNS records associated with [ns.embs.ac.uk](https://www.virustotal.com/gui/domain/ns.embs.ac.uk) and verify the operational relevance of historical IP mappings such as [84.18.198.45](https://www.virustotal.com/gui/ip-address/84.18.198.45).

### Draft YARA Rule
The following hunting rule detects files or scripts containing hardcoded domain infrastructure strings referencing [embs.ac.uk](https://www.virustotal.com/gui/domain/embs.ac.uk) and its key subdomains:

```yara
rule ThreatIntel_Domain_EMBS_Infrastructure {
    meta:
        description = "Detects binaries, scripts, or documents containing hardcoded references to embs.ac.uk infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "VirusTotal GTI Analysis - embs.ac.uk"
        severity = "Informational"
    strings:
        $domain = "embs.ac.uk" ascii wide nocase
        $sub1 = "sniper.embs.ac.uk" ascii wide nocase
        $sub2 = "relay2.embs.ac.uk" ascii wide nocase
        $sub3 = "webmail.embs.ac.uk" ascii wide nocase
        $sub4 = "mail11.embs.ac.uk" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D or $domain or any of ($sub*)
}
```

### Network Monitoring Candidates
The following network indicators are candidates for internal SIEM monitoring, threat hunting, and log auditing:

* **Domains:**
  * [embs.ac.uk](https://www.virustotal.com/gui/domain/embs.ac.uk)
  * [www.embs.ac.uk](https://www.virustotal.com/gui/domain/www.embs.ac.uk)
  * [sniper.embs.ac.uk](https://www.virustotal.com/gui/domain/sniper.embs.ac.uk)
  * [comune.embs.ac.uk](https://www.virustotal.com/gui/domain/comune.embs.ac.uk)
  * [relay2.embs.ac.uk](https://www.virustotal.com/gui/domain/relay2.embs.ac.uk)
  * [po.embs.ac.uk](https://www.virustotal.com/gui/domain/po.embs.ac.uk)
  * [mail11.embs.ac.uk](https://www.virustotal.com/gui/domain/mail11.embs.ac.uk)
  * [webmail.embs.ac.uk](https://www.virustotal.com/gui/domain/webmail.embs.ac.uk)
  * [post.embs.ac.uk](https://www.virustotal.com/gui/domain/post.embs.ac.uk)
  * [server.embs.ac.uk](https://www.virustotal.com/gui/domain/server.embs.ac.uk)
  * [mx10.embs.ac.uk](https://www.virustotal.com/gui/domain/mx10.embs.ac.uk)
  * [ns.embs.ac.uk](https://www.virustotal.com/gui/domain/ns.embs.ac.uk)
* **URLs:**
  * [https://www.embs.ac.uk/](https://www.virustotal.com/gui/url/da76cbe15387c40f179832155ccb213d6472f8194862b147e547a599b2bf249c)
  * [http://embs.ac.uk/](https://www.virustotal.com/gui/url/5015fd801eec3c723bc618760579a60858df125cf7164affe8d9bbd10b1ab24b)
* **IP Addresses:**
  * [84.18.198.45](https://www.virustotal.com/gui/ip-address/84.18.198.45)

---

## IV. Key Threats Identified

No malicious files, trojans, ransomware payloads, or malicious scripts were identified in the telemetry connected to [embs.ac.uk](https://www.virustotal.com/gui/domain/embs.ac.uk).

| Severity Level | Count | Context / Description |
| :--- | :--- | :--- |
| **CRITICAL** | 0 | No critical malware or exploit payloads identified. |
| **HIGH** | 0 | No active malware delivery or command-and-control indicators. |
| **MEDIUM** | 0 | No suspicious intermediate or potentially unwanted programs (PUPs). |
| **LOW** | 0 | No minor security concerns or adware identified. |

---

## V. Undetected/Benign Observations

### Benign Web Endpoints & Verdict Analysis
* **Root Domain:** [embs.ac.uk](https://www.virustotal.com/gui/domain/embs.ac.uk) returned an **UNDETECTED** assessment with a score of 0/91 across security vendors.
* **HTTPS Endpoint:** [https://www.embs.ac.uk/](https://www.virustotal.com/gui/url/da76cbe15387c40f179832155ccb213d6472f8194862b147e547a599b2bf249c) evaluated as 0/97 malicious.
* **HTTP Endpoint:** [http://embs.ac.uk/](https://www.virustotal.com/gui/url/5015fd801eec3c723bc618760579a60858df125cf7164affe8d9bbd10b1ab24b) evaluated as 0/96 malicious.

### Subdomain Categorization & Operational Role Analysis
The subdomains associated with [embs.ac.uk](https://www.virustotal.com/gui/domain/embs.ac.uk) exhibit typical functional segmentation for an academic or institutional IT infrastructure:

1. **Email & Messaging Infrastructure:**
   * [mail11.embs.ac.uk](https://www.virustotal.com/gui/domain/mail11.embs.ac.uk) – Primary or secondary mail processing server.
   * [webmail.embs.ac.uk](https://www.virustotal.com/gui/domain/webmail.embs.ac.uk) – Web-based user mail portal.
   * [relay2.embs.ac.uk](https://www.virustotal.com/gui/domain/relay2.embs.ac.uk) – Outbound/Inbound mail relay point.
   * [post.embs.ac.uk](https://www.virustotal.com/gui/domain/post.embs.ac.uk) & [po.embs.ac.uk](https://www.virustotal.com/gui/domain/po.embs.ac.uk) – Mail transport and post office routing agents.
   * [mx10.embs.ac.uk](https://www.virustotal.com/gui/domain/mx10.embs.ac.uk) – Mail exchange host record.
2. **Core System & Network Services:**
   * [ns.embs.ac.uk](https://www.virustotal.com/gui/domain/ns.embs.ac.uk) – Name server hosting DNS records.
   * [www.embs.ac.uk](https://www.virustotal.com/gui/domain/www.embs.ac.uk) – Public web interface host.
   * [server.embs.ac.uk](https://www.virustotal.com/gui/domain/server.embs.ac.uk) – General infrastructure server.
3. **Specific Host / Application Endpoints:**
   * [sniper.embs.ac.uk](https://www.virustotal.com/gui/domain/sniper.embs.ac.uk) – Internal hostname or service endpoint.
   * [comune.embs.ac.uk](https://www.virustotal.com/gui/domain/comune.embs.ac.uk) – Specific administrative or regional service portal.

### Infrastructure Resolution
* **Historical IP Mapping:** Resolution telemetry links the domain to [84.18.198.45](https://www.virustotal.com/gui/ip-address/84.18.198.45) (recorded on March 5, 2020). No malicious indicators are currently associated with this IP resolution in relation to the target domain.

---

## Target (DOMAIN): [embs.ac.uk](https://www.virustotal.com/gui/domain/embs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.embs.ac.uk/](https://www.virustotal.com/gui/url/da76cbe15387c40f179832155ccb213d6472f8194862b147e547a599b2bf249c) *(Verdict: 0/97 malicious)*
  - [http://embs.ac.uk/](https://www.virustotal.com/gui/url/5015fd801eec3c723bc618760579a60858df125cf7164affe8d9bbd10b1ab24b) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [84.18.198.45](https://www.virustotal.com/gui/ip-address/84.18.198.45) *(Date: 2020-03-05)*
- **Subdomains**:
  - [sniper.embs.ac.uk](https://www.virustotal.com/gui/domain/sniper.embs.ac.uk)
  - [comune.embs.ac.uk](https://www.virustotal.com/gui/domain/comune.embs.ac.uk)
  - [relay2.embs.ac.uk](https://www.virustotal.com/gui/domain/relay2.embs.ac.uk)
  - [po.embs.ac.uk](https://www.virustotal.com/gui/domain/po.embs.ac.uk)
  - [mail11.embs.ac.uk](https://www.virustotal.com/gui/domain/mail11.embs.ac.uk)
  - [webmail.embs.ac.uk](https://www.virustotal.com/gui/domain/webmail.embs.ac.uk)
  - [post.embs.ac.uk](https://www.virustotal.com/gui/domain/post.embs.ac.uk)
  - [server.embs.ac.uk](https://www.virustotal.com/gui/domain/server.embs.ac.uk)
  - [mx10.embs.ac.uk](https://www.virustotal.com/gui/domain/mx10.embs.ac.uk)
  - [ns.embs.ac.uk](https://www.virustotal.com/gui/domain/ns.embs.ac.uk)
  - [www.embs.ac.uk](https://www.virustotal.com/gui/domain/www.embs.ac.uk)
---