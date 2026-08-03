# GTI Analysis Report
Generated on: 2026-07-31 13:26:09


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

This Executive Risk Report evaluates threat intelligence collected for the target domain [orca.ac.uk](https://www.virustotal.com/gui/domain/orca.ac.uk). Based on aggregated VirusTotal and GTI telemetry analyzed on July 31, 2026, the overall verdict for the target infrastructure is **UNDETECTED** with a **NONE** severity rating. Out of 91 security vendor engines, 0 flagged the primary domain as malicious or suspicious.

Analysis of associated network relationships indicates that [orca.ac.uk](https://www.virustotal.com/gui/domain/orca.ac.uk) functions as an academic/institutional domain, hosting subdomains such as [webmail.orca.ac.uk](https://www.virustotal.com/gui/domain/webmail.orca.ac.uk), [documents.orca.ac.uk](https://www.virustotal.com/gui/domain/documents.orca.ac.uk), [ocean.orca.ac.uk](https://www.virustotal.com/gui/domain/ocean.orca.ac.uk), and [www.orca.ac.uk](https://www.virustotal.com/gui/domain/www.orca.ac.uk). Historically, the domain has resolved across multiple hosting environments between 2020 and 2022, including IP addresses [18.170.86.113](https://www.virustotal.com/gui/ip-address/18.170.86.113), [91.197.228.49](https://www.virustotal.com/gui/ip-address/91.197.228.49), [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107), [185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171), [185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186), and [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147). 

Currently, no active malware distribution, command-and-control (C2) activity, or phishing campaigns directly target or originate from this domain based on the available telemetry.

---

## II. Threat Actors and Campaigns

Based on the provided threat intelligence dataset, **no specific Threat Actors or Campaigns** have been observed or linked to [orca.ac.uk](https://www.virustotal.com/gui/domain/orca.ac.uk). 

While higher-education domains (.ac.uk) are generally attractive targets for spear-phishing, credential harvesting, and academic espionage campaigns, no threat group (e.g., APT groups or cybercrime syndicates) is actively mapped to the specific endpoints or subdomains in this dataset.

---

## III. Actionable Summary

### Priority Remediation & Security Controls
1. **Passive Telemetry Monitoring**: Maintain continuous DNS and SSL/TLS monitoring for subdomains such as [webmail.orca.ac.uk](https://www.virustotal.com/gui/domain/webmail.orca.ac.uk) and [documents.orca.ac.uk](https://www.virustotal.com/gui/domain/documents.orca.ac.uk) to prevent potential brand spoofing or unauthorized subdomain takeover.
2. **Security Posture Maintenance**: Implement strict SPF, DKIM, and DMARC policies for [orca.ac.uk](https://www.virustotal.com/gui/domain/orca.ac.uk) to mitigate email spoofing risks commonly associated with academic mail portals.

### Threat Hunting YARA Rule
Although no explicit malicious binaries were identified in the dataset, the following detection rule is structured for proactive threat hunting to flag suspicious scripts or binaries referencing specific subdomains or endpoints related to [orca.ac.uk](https://www.virustotal.com/gui/domain/orca.ac.uk):

```yara
rule Threat_Hunting_Orca_Domain_References {
    meta:
        description = "Detects binary or script references to Orca UK infrastructure for proactive monitoring"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain = "orca.ac.uk" ascii wide nocase
        $sub1 = "webmail.orca.ac.uk" ascii wide nocase
        $sub2 = "documents.orca.ac.uk" ascii wide nocase
        $sub3 = "ocean.orca.ac.uk" ascii wide nocase
    condition:
        any of them
}
```

### Network Monitoring & Telemetry Infrastructure

While these IP addresses and domains carry clean security scores, security teams should include them in baseline passive monitoring logs to detect anomalous traffic shifts:

#### Network Infrastructure / Resolutions
* [18.170.86.113](https://www.virustotal.com/gui/ip-address/18.170.86.113) *(Last seen: 2022-09-06)*
* [91.197.228.49](https://www.virustotal.com/gui/ip-address/91.197.228.49) *(Last seen: 2022-08-26)*
* [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107) *(Last seen: 2020-12-27)*
* [185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171) *(Last seen: 2020-12-27)*
* [185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186) *(Last seen: 2020-12-27)*
* [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147) *(Last seen: 2020-10-28)*

#### Monitored Domain Names & URLs
* [orca.ac.uk](https://www.virustotal.com/gui/domain/orca.ac.uk)
* [http://orca.ac.uk/](https://www.virustotal.com/gui/url/d4efcdc7c282cf52b9f9b0a486646b77f6542bce44e6a8cea7e3571dca9de06c)
* [https://orca.ac.uk/](https://www.virustotal.com/gui/url/e68a2d33b6d067ac11f0c8761211c7ff7d0d73503ed1aad8e63db7eda4efc5ec)

---

## IV. Key Threats Identified

### Critical Severity
* *None identified.*

### High Severity
* *None identified.*

### Medium Severity
* *None identified.*

### Low / Informational Severity
* **Target Domain Risk**: [orca.ac.uk](https://www.virustotal.com/gui/domain/orca.ac.uk) holds a clean reputation (0/91 flags). The primary operational risk is inherent to academic web services (such as [webmail.orca.ac.uk](https://www.virustotal.com/gui/domain/webmail.orca.ac.uk) and [documents.orca.ac.uk](https://www.virustotal.com/gui/domain/documents.orca.ac.uk)), which present high-value targets for external credential phishing attempts if left unmonitored.

---

## V. Undetected/Benign Observations

All evaluated endpoints, URLs, and subdomains associated with [orca.ac.uk](https://www.virustotal.com/gui/domain/orca.ac.uk) returned benign or undetected scores across all querying security vendor engines.

1. **Root Domain & Protocols**:
   * Target Domain: [orca.ac.uk](https://www.virustotal.com/gui/domain/orca.ac.uk) (0/91 engines flagged)
   * HTTP Protocol URL: [http://orca.ac.uk/](https://www.virustotal.com/gui/url/d4efcdc7c282cf52b9f9b0a486646b77f6542bce44e6a8cea7e3571dca9de06c) (0/92 engines flagged)
   * HTTPS Protocol URL: [https://orca.ac.uk/](https://www.virustotal.com/gui/url/e68a2d33b6d067ac11f0c8761211c7ff7d0d73503ed1aad8e63db7eda4efc5ec) (0/90 engines flagged)

2. **Subdomains Analyzed**:
   * [webmail.orca.ac.uk](https://www.virustotal.com/gui/domain/webmail.orca.ac.uk) — Designated mail portal infrastructure.
   * [documents.orca.ac.uk](https://www.virustotal.com/gui/domain/documents.orca.ac.uk) — Institutional document hosting server.
   * [ocean.orca.ac.uk](https://www.virustotal.com/gui/domain/ocean.orca.ac.uk) — Internal/academic resource endpoint.
   * [www.orca.ac.uk](https://www.virustotal.com/gui/domain/www.orca.ac.uk) — Primary public-facing web presence.

3. **Historical IP Resolutions**:
   * IPs [18.170.86.113](https://www.virustotal.com/gui/ip-address/18.170.86.113), [91.197.228.49](https://www.virustotal.com/gui/ip-address/91.197.228.49), [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107), [185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171), [185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186), and [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147) represent legitimate historical infrastructure assignments and hosting provider transitions with no active threat associations.

---

## Target (DOMAIN): [orca.ac.uk](https://www.virustotal.com/gui/domain/orca.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://orca.ac.uk/](https://www.virustotal.com/gui/url/d4efcdc7c282cf52b9f9b0a486646b77f6542bce44e6a8cea7e3571dca9de06c) *(Verdict: 0/92 malicious)*
  - [https://orca.ac.uk/](https://www.virustotal.com/gui/url/e68a2d33b6d067ac11f0c8761211c7ff7d0d73503ed1aad8e63db7eda4efc5ec) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [18.170.86.113](https://www.virustotal.com/gui/ip-address/18.170.86.113) *(Date: 2022-09-06)*
  - [91.197.228.49](https://www.virustotal.com/gui/ip-address/91.197.228.49) *(Date: 2022-08-26)*
  - [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107) *(Date: 2020-12-27)*
  - [185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171) *(Date: 2020-12-27)*
  - [185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186) *(Date: 2020-12-27)*
  - [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147) *(Date: 2020-10-28)*
- **Subdomains**:
  - [webmail.orca.ac.uk](https://www.virustotal.com/gui/domain/webmail.orca.ac.uk)
  - [documents.orca.ac.uk](https://www.virustotal.com/gui/domain/documents.orca.ac.uk)
  - [ocean.orca.ac.uk](https://www.virustotal.com/gui/domain/ocean.orca.ac.uk)
  - [www.orca.ac.uk](https://www.virustotal.com/gui/domain/www.orca.ac.uk)
---