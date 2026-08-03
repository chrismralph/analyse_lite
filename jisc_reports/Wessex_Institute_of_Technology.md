# GTI Analysis Report
Generated on: 2026-07-31 13:49:01


## Executive AI Risk Report (Gemini)
# Threat Intelligence Executive Risk Report

**Target Domain:** [wessex.ac.uk](https://www.virustotal.com/gui/domain/wessex.ac.uk)  
**Report Date:** 2026-07-31  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the academic domain [wessex.ac.uk](https://www.virustotal.com/gui/domain/wessex.ac.uk). The overall security posture of the primary domain is assessed as **LOW RISK** with an overall detection verdict of **0/91** security vendors flagging the apex domain as malicious. 

However, granular telemetry analysis reveals that specific historical conference-related sub-paths and marketing URLs (e.g., [https://wessex.ac.uk/conferences/2023/energy-and-sustainability-2023?utm_source=wit&utm_medium=email&utm_campaign=esus23rem2&utm_content=1756644](https://www.virustotal.com/gui/url/7345bae4b7b16841848515fddb2f111663925694f5f49e830440a357a7a1ae3d)) have triggered isolated vendor detections (1 engine flagging per resource). These low-level detections likely represent heuristic false positives associated with automated email campaign parameters (`utm_*` tags) or legacy web content rather than active, high-impact malware distribution.

The exposure footprint across subdomains demonstrates significant operational surface area, including webmail interfaces ([webmail.wessex.ac.uk](https://www.virustotal.com/gui/domain/webmail.wessex.ac.uk)), file exchange services ([filedrop.wessex.ac.uk](https://www.virustotal.com/gui/domain/filedrop.wessex.ac.uk)), and mail transport agents ([mailserver1.wessex.ac.uk](https://www.virustotal.com/gui/domain/mailserver1.wessex.ac.uk), [mailserver2.wessex.ac.uk](https://www.virustotal.com/gui/domain/mailserver2.wessex.ac.uk)). While no active compromise is evident, these public-facing services represent critical vectors that require strict authentication and continuous monitoring.

---

## II. Threat Actors and Campaigns

### Explicit Analysis
Based on current VirusTotal/GTI aggregated telemetry, **no explicit Advanced Persistent Threat (APT) groups, known threat actors, or active cyber campaigns** are directly linked to [wessex.ac.uk](https://www.virustotal.com/gui/domain/wessex.ac.uk) or its subdomains.

### Contextual Academic Threat Landscape
While no specific adversary attribution is present in this dataset, higher education and research infrastructure routinely face targeting from threat actors specializing in:
1. **Credential Harvesting & Phishing Campaigns**: Leveraging exposed email services such as [webmail.wessex.ac.uk](https://www.virustotal.com/gui/domain/webmail.wessex.ac.uk) and groupware endpoints like [kolab-server.wessex.ac.uk](https://www.virustotal.com/gui/domain/kolab-server.wessex.ac.uk).
2. **Data Exfiltration via Secure File Transfers**: Threat actors often target services similar to [filedrop.wessex.ac.uk](https://www.virustotal.com/gui/domain/filedrop.wessex.ac.uk) to bypass traditional perimeter data loss prevention (DLP) filters.
3. **Domain Abuse / SEO Poisoning**: Exploiting legacy academic conference pages to host unauthorized redirection links or SEO-spam content.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Investigate Flagged URL Parameters**: Perform a server-side review of legacy conference directories to verify no unauthorized web shells, redirect scripts, or compromised dynamic content exist on the flagged endpoints.
2. **Harden Public Services**: Implement multi-factor authentication (MFA) and strict access controls across sensitive subdomains, specifically [webmail.wessex.ac.uk](https://www.virustotal.com/gui/domain/webmail.wessex.ac.uk), [kolab-server.wessex.ac.uk](https://www.virustotal.com/gui/domain/kolab-server.wessex.ac.uk), and [filedrop.wessex.ac.uk](https://www.virustotal.com/gui/domain/filedrop.wessex.ac.uk).
3. **Verify Email Authentication Protocols**: Enforce SPF, DKIM, and DMARC (`p=reject`) policies across [smtp01.wessex.ac.uk](https://www.virustotal.com/gui/domain/smtp01.wessex.ac.uk), [mailserver1.wessex.ac.uk](https://www.virustotal.com/gui/domain/mailserver1.wessex.ac.uk), and [mailserver2.wessex.ac.uk](https://www.virustotal.com/gui/domain/mailserver2.wessex.ac.uk) to prevent spoofing of academic communications.
4. **Monitor Resolved Infrastructure**: Audit legacy IP resolutions, including [109.75.161.57](https://www.virustotal.com/gui/ip-address/109.75.161.57), [213.175.208.175](https://www.virustotal.com/gui/ip-address/213.175.208.175), and [109.75.166.29](https://www.virustotal.com/gui/ip-address/109.75.166.29), ensuring inactive hosting infrastructure is properly decommissioned.

### Draft YARA Detection Rule
The following YARA rule can be deployed to endpoint or web application firewall (WAF) logging engines to detect access requests or payload references targeting suspicious URL parameters related to the flagged conference paths.

```yara
rule Hunt_Wessex_Flagged_Conference_Paths {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects web traffic and payloads referencing low-reputation or flagged Wessex conference URL paths"
        date = "2026-07-31"
        severity = "Low"
        reference = "GTI-Analysis-Wessex"

    strings:
        $domain = "wessex.ac.uk" ascii wide nocase
        $path1 = "/conferences/2023/energy-and-sustainability-2023" ascii wide nocase
        $path2 = "/conferences/2022/comprail-2022" ascii wide nocase
        $path3 = "/conferences/2022/sustainable-city-2022" ascii wide nocase
        $path4 = "/conferences/2020/eco-architecture-2020" ascii wide nocase
        $tracking = "utm_campaign=esus23rem2" ascii wide nocase

    condition:
        $domain and (1 of ($path*) or $tracking)
}
```

### Network Blocklist / Monitoring Candidates

#### Low-Reputation URLs (For Audit/Monitoring):
* [https://wessex.ac.uk/conferences/2023/energy-and-sustainability-2023?utm_source=wit&utm_medium=email&utm_campaign=esus23rem2&utm_content=1756644](https://www.virustotal.com/gui/url/7345bae4b7b16841848515fddb2f111663925694f5f49e830440a357a7a1ae3d) *(1/89 malicious)*
* [https://wessex.ac.uk/conferences/2022/comprail-2022](https://www.virustotal.com/gui/url/5f642c9707b425ee948270653c8ffe4a82838709cae2e148d9c28bbb8958f7e0) *(1/93 malicious)*
* [https://wessex.ac.uk/conferences/2022/sustainable-city-2022](https://www.virustotal.com/gui/url/dc5b098e97c4d74c5c5d6a4c921ea1ca0d1f0049fb1aaa52ba61f60551ae085e) *(1/92 malicious)*
* [https://wessex.ac.uk/conferences/2020/eco-architecture-2020](https://www.virustotal.com/gui/url/a78e05b9ddf0834c2ba1ba00555053d3563d77614a438f4bfe4bfdd4e3c5c68a) *(1/83 malicious)*

#### Resolved Infrastructure IP Candidates (For Network Auditing):
* [109.75.161.57](https://www.virustotal.com/gui/ip-address/109.75.161.57) *(Last observed: 2024-06-28)*
* [213.175.208.175](https://www.virustotal.com/gui/ip-address/213.175.208.175) *(Last observed: 2020-10-21)*
* [109.75.166.29](https://www.virustotal.com/gui/ip-address/109.75.166.29) *(Last observed: 2019-10-25)*

---

## IV. Key Threats Identified

A breakdown of identified threats based on severity classification:

### Critical Severity Threats
*No Critical severity file hashes, infrastructure elements, or exploits were identified in the telemetry.*

### High Severity Threats
*No High severity threats were identified.*

### Medium Severity Threats
*No Medium severity threats were identified.*

### Low / Informational Severity Threats
Four specific sub-resource URLs under [wessex.ac.uk](https://www.virustotal.com/gui/domain/wessex.ac.uk) were flagged by isolated security engines. Analysis indicates these are likely low-confidence flags or false positives stemming from outbound tracking parameters or automated engine categorizations.

1. **[https://wessex.ac.uk/conferences/2023/energy-and-sustainability-2023?utm_source=wit&utm_medium=email&utm_campaign=esus23rem2&utm_content=1756644](https://www.virustotal.com/gui/url/7345bae4b7b16841848515fddb2f111663925694f5f49e830440a357a7a1ae3d)**
   * **Verdict:** 1/89 Security Vendors
   * **Analysis:** Academic conference promotion page incorporating Google Analytics / UTM tracking string parameters. Low likelihood of active malicious code; potentially flagged by spam-filtering heuristics associated with email campaigns.

2. **[https://wessex.ac.uk/conferences/2022/comprail-2022](https://www.virustotal.com/gui/url/5f642c9707b425ee948270653c8ffe4a82838709cae2e148d9c28bbb8958f7e0)**
   * **Verdict:** 1/93 Security Vendors
   * **Analysis:** Historic 2022 conference information page. Flagged by a single engine, likely attributable to stale heuristic engine rules or web reputation scores.

3. **[https://wessex.ac.uk/conferences/2022/sustainable-city-2022](https://www.virustotal.com/gui/url/dc5b098e97c4d74c5c5d6a4c921ea1ca0d1f0049fb1aaa52ba61f60551ae085e)**
   * **Verdict:** 1/92 Security Vendors
   * **Analysis:** Historic 2022 sustainability conference page. Minimal security risk.

4. **[https://wessex.ac.uk/conferences/2020/eco-architecture-2020](https://www.virustotal.com/gui/url/a78e05b9ddf0834c2ba1ba00555053d3563d77614a438f4bfe4bfdd4e3c5c68a)**
   * **Verdict:** 1/83 Security Vendors
   * **Analysis:** Legacy 2020 conference portal page. Minimal security risk.

---

## V. Undetected/Benign Observations

### Clean Domain & Core URLs
The primary target domain [wessex.ac.uk](https://www.virustotal.com/gui/domain/wessex.ac.uk) holds a clean assessment verdict (**0/91 security vendors**). Core base URLs showed zero security engine detections:
* [https://wessex.ac.uk/](https://www.virustotal.com/gui/url/374b6a9aa55c9fdb5115f630d2e4cbcd192d3c556836e3f1891da9cc4e8e75db) *(0/92 malicious)*
* [http://wessex.ac.uk/](https://www.virustotal.com/gui/url/5ea56fcadf3fd8ff148d952b2e35a7feca37940898b87cf23e321457d43610d4) *(0/92 malicious)*
* [http://wessex.ac.uk/10-conferences/heat-transfer-2010.htm](https://www.virustotal.com/gui/url/a8e4dd74a860f26c75c7b88357d599bfee3e0fed330a2714dd2aee232c835bbf) *(0/97 malicious)*

### Subdomain Infrastructure Analysis
A total of 11 subdomains were identified, mapping out standard administrative, academic, and mail infrastructure:

* **Email & Communication Hubs:**
  * [mailserver1.wessex.ac.uk](https://www.virustotal.com/gui/domain/mailserver1.wessex.ac.uk) & [mailserver2.wessex.ac.uk](https://www.virustotal.com/gui/domain/mailserver2.wessex.ac.uk) – Primary incoming mail gateways.
  * [smtp01.wessex.ac.uk](https://www.virustotal.com/gui/domain/smtp01.wessex.ac.uk) – Outbound mail relay server.
  * [webmail.wessex.ac.uk](https://www.virustotal.com/gui/domain/webmail.wessex.ac.uk) – Web-based client interface for institution mail.
  * [kolab-server.wessex.ac.uk](https://www.virustotal.com/gui/domain/kolab-server.wessex.ac.uk) – Enterprise groupware/collaboration suite.

* **File Sharing & Resources:**
  * [filedrop.wessex.ac.uk](https://www.virustotal.com/gui/domain/filedrop.wessex.ac.uk) – Secure file transfer portal for academic data sharing.
  * [library.wessex.ac.uk](https://www.virustotal.com/gui/domain/library.wessex.ac.uk) – Digital library and research catalog access point.

* **Core & Web Infrastructure:**
  * [www.wessex.ac.uk](https://www.virustotal.com/gui/domain/www.wessex.ac.uk) & [wessex.ac.uk](https://www.virustotal.com/gui/domain/wessex.ac.uk) – Primary web presence.
  * [server.wessex.ac.uk](https://www.virustotal.com/gui/domain/server.wessex.ac.uk) & [wit-server.wessex.ac.uk](https://www.virustotal.com/gui/domain/wit-server.wessex.ac.uk) – Internal system servers.

### Historical IP Resolutions
The infrastructure resolutions indicate a stable hosting environment across European IP blocks over time:
* [109.75.161.57](https://www.virustotal.com/gui/ip-address/109.75.161.57) – Current active IP resolution (June 2024).
* [213.175.208.175](https://www.virustotal.com/gui/ip-address/213.175.208.175) – Historical IP resolution (October 2020).
* [109.75.166.29](https://www.virustotal.com/gui/ip-address/109.75.166.29) – Historical IP resolution (October 2019).

---

## Target (DOMAIN): [wessex.ac.uk](https://www.virustotal.com/gui/domain/wessex.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://wessex.ac.uk/conferences/2023/energy-and-sustainability-2023?utm_source=wit&utm_medium=email&utm_campaign=esus23rem2&utm_content=1756644](https://www.virustotal.com/gui/url/7345bae4b7b16841848515fddb2f111663925694f5f49e830440a357a7a1ae3d) *(Verdict: 1/89 malicious)*
  - [https://wessex.ac.uk/conferences/2022/comprail-2022](https://www.virustotal.com/gui/url/5f642c9707b425ee948270653c8ffe4a82838709cae2e148d9c28bbb8958f7e0) *(Verdict: 1/93 malicious)*
  - [https://wessex.ac.uk/conferences/2022/sustainable-city-2022](https://www.virustotal.com/gui/url/dc5b098e97c4d74c5c5d6a4c921ea1ca0d1f0049fb1aaa52ba61f60551ae085e) *(Verdict: 1/92 malicious)*
  - [https://wessex.ac.uk/conferences/2020/eco-architecture-2020](https://www.virustotal.com/gui/url/a78e05b9ddf0834c2ba1ba00555053d3563d77614a438f4bfe4bfdd4e3c5c68a) *(Verdict: 1/83 malicious)*
  - [https://wessex.ac.uk/](https://www.virustotal.com/gui/url/374b6a9aa55c9fdb5115f630d2e4cbcd192d3c556836e3f1891da9cc4e8e75db) *(Verdict: 0/92 malicious)*
  - [http://wessex.ac.uk/](https://www.virustotal.com/gui/url/5ea56fcadf3fd8ff148d952b2e35a7feca37940898b87cf23e321457d43610d4) *(Verdict: 0/92 malicious)*
  - [http://wessex.ac.uk/10-conferences/heat-transfer-2010.htm](https://www.virustotal.com/gui/url/a8e4dd74a860f26c75c7b88357d599bfee3e0fed330a2714dd2aee232c835bbf) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [109.75.161.57](https://www.virustotal.com/gui/ip-address/109.75.161.57) *(Date: 2024-06-28)*
  - [213.175.208.175](https://www.virustotal.com/gui/ip-address/213.175.208.175) *(Date: 2020-10-21)*
  - [109.75.166.29](https://www.virustotal.com/gui/ip-address/109.75.166.29) *(Date: 2019-10-25)*
- **Subdomains**:
  - [kolab-server.wessex.ac.uk](https://www.virustotal.com/gui/domain/kolab-server.wessex.ac.uk)
  - [library.wessex.ac.uk](https://www.virustotal.com/gui/domain/library.wessex.ac.uk)
  - [wit-server.wessex.ac.uk](https://www.virustotal.com/gui/domain/wit-server.wessex.ac.uk)
  - [webmail.wessex.ac.uk](https://www.virustotal.com/gui/domain/webmail.wessex.ac.uk)
  - [mailserver2.wessex.ac.uk](https://www.virustotal.com/gui/domain/mailserver2.wessex.ac.uk)
  - [mailserver1.wessex.ac.uk](https://www.virustotal.com/gui/domain/mailserver1.wessex.ac.uk)
  - [filedrop.wessex.ac.uk](https://www.virustotal.com/gui/domain/filedrop.wessex.ac.uk)
  - [smtp01.wessex.ac.uk](https://www.virustotal.com/gui/domain/smtp01.wessex.ac.uk)
  - [wessex.ac.uk](https://www.virustotal.com/gui/domain/wessex.ac.uk)
  - [server.wessex.ac.uk](https://www.virustotal.com/gui/domain/server.wessex.ac.uk)
  - [www.wessex.ac.uk](https://www.virustotal.com/gui/domain/www.wessex.ac.uk)
---