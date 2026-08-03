# GTI Analysis Report
Generated on: 2026-07-31 13:32:55


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment for `scran.ac.uk`

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive Threat Intelligence analysis focused on the domain target **[scran.ac.uk](https://www.virustotal.com/gui/domain/scran.ac.uk)** and its associated digital asset ecosystem. **[scran.ac.uk](https://www.virustotal.com/gui/domain/scran.ac.uk)** represents an educational and cultural heritage digital repository operated in Scotland (historically affiliated with RCAHMS / Historic Environment Scotland).

Based on aggregated threat intelligence from VirusTotal and Google Threat Intelligence (GTI) as of July 31, 2026:
- **Overall Verdict**: **UNDETECTED** (0 out of 91 security vendors flagged the domain as malicious).
- **Assessed Risk Severity**: **NONE**
- **Infrastructure Context**: Resolution records show historic and current IP associations with **[51.104.28.75](https://www.virustotal.com/gui/ip-address/51.104.28.75)** (resolution recorded 2025-08-02) and **[194.81.222.241](https://www.virustotal.com/gui/ip-address/194.81.222.241)** (resolution recorded 2019-11-15).
- **Communication Assessment**: Associated communicative files, endpoints, search URLs, image assets, and PDF educational resources maintain a 0% vendor malicious detection rate.

In conclusion, the target domain shows no evidence of active compromise, hosting malicious payloads, or acting as command-and-control (C2) infrastructure.

---

## II. Threat Actors and Campaigns

**Analysis Outcome**: **No Threat Actors or Campaigns Identified.**

A deep analysis of the threat intelligence feed for **[scran.ac.uk](https://www.virustotal.com/gui/domain/scran.ac.uk)** yielded no explicit attribution to known Advanced Persistent Threat (APT) groups, threat actors, or structured cybercrime campaigns. 

- **Attribution & APT Activity**: Zero indicators of compromise (IoCs) link the infrastructure to state-sponsored actors or financially motivated cybercrime syndicates.
- **Campaign Monitoring**: No ongoing phishing, credential harvesting, or watering-hole campaigns have been observed utilizing **[scran.ac.uk](https://www.virustotal.com/gui/domain/scran.ac.uk)** or its associated subdomains.

---

## III. Actionable Summary

Although no immediate threats or active malicious indicators were detected, standard security hygiene and attack surface monitoring are recommended to maintain domain integrity.

### Prioritized Remediation & Defense Steps

1. **Subdomain Security Governance**: Audit legacy and non-production subdomains—specifically development/staging infrastructure such as **[staging.scran.ac.uk](https://www.virustotal.com/gui/domain/staging.scran.ac.uk)** and internal web applications like **[sw1.scran.ac.uk](https://www.virustotal.com/gui/domain/sw1.scran.ac.uk)**—to prevent dangling DNS records or unauthorized access points.
2. **TLS/SSL Certificate Management**: Regularly review multi-domain certificates and legacy SSL configurations tied to endpoints like **[sslmulti.scran.ac.uk](https://www.virustotal.com/gui/domain/sslmulti.scran.ac.uk)**, **[sslrcahms.scran.ac.uk](https://www.virustotal.com/gui/domain/sslrcahms.scran.ac.uk)**, and **[sslscran.scran.ac.uk](https://www.virustotal.com/gui/domain/sslscran.scran.ac.uk)**.
3. **Continuous Monitoring**: Continuously track network communications against public IP resolutions **[51.104.28.75](https://www.virustotal.com/gui/ip-address/51.104.28.75)** and **[194.81.222.241](https://www.virustotal.com/gui/ip-address/194.81.222.241)** for unexpected changes in service hosting.

### Draft YARA Rule

Since no malicious binary was identified, the following draft YARA rule is provided for proactive detection of potential PDF payload anomalies or suspicious embedded stream structures within legitimate educational documents sourced from educational domains:

```yara
rule Proactive_Educational_PDF_Anomaly_Detection {
    meta:
        description = "Proactive threat hunting rule for PDF documents with anomalous execution streams"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        target_domain = "scran.ac.uk"
    strings:
        $pdf_header = "%PDF-"
        $js_action = "/JS" ascii wide
        $javascript = "/JavaScript" ascii wide
        $open_action = "/OpenAction" ascii wide
        $launch_action = "/Launch" ascii wide
    condition:
        $pdf_header at 0 and
        (
            ($js_action and $javascript) or
            ($open_action and $launch_action)
        )
}
```

### Network Blocklist Candidates

Based on the 0/91 benign vendor verdict across all associated assets, **there are currently 0 candidate blocklists required**. 

For monitoring and baseline access auditing, the following infrastructure components are categorized for tracking rather than active blocking:

* **Monitored Domains**:
  * **[scran.ac.uk](https://www.virustotal.com/gui/domain/scran.ac.uk)**
* **Monitored IP Addresses**:
  * **[51.104.28.75](https://www.virustotal.com/gui/ip-address/51.104.28.75)**
  * **[194.81.222.241](https://www.virustotal.com/gui/ip-address/194.81.222.241)**

---

## IV. Key Threats Identified

A systematic breakdown of identified threat vectors categorized by severity level:

### Critical Severity Threats
* *None Identified.*

### High Severity Threats
* *None Identified.*

### Medium Severity Threats
* *None Identified.*

### Low Severity Threats
* *None Identified.*

*Summary*: No malicious files, scripts, or malicious network communications were discovered within the target telemetry dataset.

---

## V. Undetected/Benign Observations

The telemetry contains a series of undetected files, legitimate educational resource endpoints, and infrastructure components that contribute to normal business operations.

### 1. Communicating Files
- **File Object**: **[018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514)**
  - **Verdict**: Undetected / Benign.
  - **Context**: File interacting with target web infrastructure; exhibits no malicious behavior or suspicious payload activity.

### 2. Contacted URLs and Resources
All contacted URLs were evaluated by security engines (0 malicious flags out of 92–97 vendors):
- Main Portals: **[https://scran.ac.uk/](https://www.virustotal.com/gui/url/1532c21c7e96d939604d433c5c74474b6b3bcc3139a5688497acdae30bc2ada4)**, **[http://scran.ac.uk/](https://www.virustotal.com/gui/url/fa1daf9094a3030e6227c0b29c8c381821348bceed2df062360b24f42189a014)**, **[https://www.scran.ac.uk/](https://www.virustotal.com/gui/url/f523b2ac622c48275f941798e97f59a30a7c7ebcd18d336eaa3181c444c37d13)**, and **[http://www.scran.ac.uk/](https://www.virustotal.com/gui/url/38606098254bfca2cc46799e101f076a825989265c18a84cd9ccb587d268c35f)**.
- Specialized Web Portals: **[https://nms.scran.ac.uk/](https://www.virustotal.com/gui/url/ed4e284206401258095c9d983c1c0d3fcda0649ac7feea6c8cdec8bb520169e0)**, **[http://nms.scran.ac.uk/](https://www.virustotal.com/gui/url/4d91da323c85cc32a21a767f8fdd7da53663d32305447eb23d9a58eedb4c92ab)**, **[https://sites.scran.ac.uk/](https://www.virustotal.com/gui/url/7ae9180b864eaf092654b1a62db569316cde4335f5a68c5b12d12096d33ac838)**, and **[http://sites.scran.ac.uk/](https://www.virustotal.com/gui/url/d5b7f9f87ea9382345d4862d7f9fce8162fdc580d16414541ddfd7b19075d79f)**.
- Query Endpoints & Educational Assets:
  - **[https://scran.ac.uk/database/results.php?QUICKSEARCH=1&search_term=Loch%20Doon%20castle](https://www.virustotal.com/gui/url/4c0c1404865405683bec6a7b6cef4b4dbd3b254f647609d7129b47ec6179d1b7)**
  - **[http://scran.ac.uk/packs/exhibitions/learning_materials/webs/55/eirisgeighluadhadh1899_1_mor.jpg](https://www.virustotal.com/gui/url/093569054b2978f452812b36ca987eae958a4b3f294043c13be5aecd0ba4d84c)**
  - **[https://scran.ac.uk/packs/exhibitions/learning_materials/resources/the-vikings-in-scotland.pdf](https://www.virustotal.com/gui/url/3c2cc6a1383cfc5dfd7bd74e04552d719a643a58524ccc22426199b122fac77c)**
  - **[https://scran.ac.uk/scotland/pdf/SP2_10Economy.pdf](https://www.virustotal.com/gui/url/89c38e5c1095d3bb814ebf2d81b140266327766a3c4bbd8b79c5dfd20455d095)**

### 3. Enumerated Subdomains
The following subdomains represent legitimate infrastructure elements supporting search engines, web servers, internal staging, and SSL services:
- Apex Domain: **[scran.ac.uk](https://www.virustotal.com/gui/domain/scran.ac.uk)**
- Application & Service Nodes: **[thirtytwo.scran.ac.uk](https://www.virustotal.com/gui/domain/thirtytwo.scran.ac.uk)**, **[irn.scran.ac.uk](https://www.virustotal.com/gui/domain/irn.scran.ac.uk)**, **[stovie.scran.ac.uk](https://www.virustotal.com/gui/domain/stovie.scran.ac.uk)**, **[salesws.scran.ac.uk](https://www.virustotal.com/gui/domain/salesws.scran.ac.uk)**, **[pixus.scran.ac.uk](https://www.virustotal.com/gui/domain/pixus.scran.ac.uk)**, **[bfas.scran.ac.uk](https://www.virustotal.com/gui/domain/bfas.scran.ac.uk)**, **[searchweb.scran.ac.uk](https://www.virustotal.com/gui/domain/searchweb.scran.ac.uk)**, **[bru.scran.ac.uk](https://www.virustotal.com/gui/domain/bru.scran.ac.uk)**.
- Web Servers: **[sw1.scran.ac.uk](https://www.virustotal.com/gui/domain/sw1.scran.ac.uk)**, **[sw2.scran.ac.uk](https://www.virustotal.com/gui/domain/sw2.scran.ac.uk)**.
- Staging Environment: **[staging.scran.ac.uk](https://www.virustotal.com/gui/domain/staging.scran.ac.uk)**.
- SSL Management Nodes: **[sslmulti.scran.ac.uk](https://www.virustotal.com/gui/domain/sslmulti.scran.ac.uk)**, **[sslrcahms.scran.ac.uk](https://www.virustotal.com/gui/domain/sslrcahms.scran.ac.uk)**, **[sslscran.scran.ac.uk](https://www.virustotal.com/gui/domain/sslscran.scran.ac.uk)**.

---

## Target (DOMAIN): [scran.ac.uk](https://www.virustotal.com/gui/domain/scran.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://scran.ac.uk/](https://www.virustotal.com/gui/url/1532c21c7e96d939604d433c5c74474b6b3bcc3139a5688497acdae30bc2ada4) *(Verdict: 0/92 malicious)*
  - [http://scran.ac.uk/](https://www.virustotal.com/gui/url/fa1daf9094a3030e6227c0b29c8c381821348bceed2df062360b24f42189a014) *(Verdict: 0/92 malicious)*
  - [https://nms.scran.ac.uk/](https://www.virustotal.com/gui/url/ed4e284206401258095c9d983c1c0d3fcda0649ac7feea6c8cdec8bb520169e0) *(Verdict: 0/92 malicious)*
  - [https://sites.scran.ac.uk/](https://www.virustotal.com/gui/url/7ae9180b864eaf092654b1a62db569316cde4335f5a68c5b12d12096d33ac838) *(Verdict: 0/92 malicious)*
  - [https://scran.ac.uk/database/results.php?QUICKSEARCH=1&search_term=Loch%20Doon%20castle](https://www.virustotal.com/gui/url/4c0c1404865405683bec6a7b6cef4b4dbd3b254f647609d7129b47ec6179d1b7) *(Verdict: 0/92 malicious)*
  - [http://nms.scran.ac.uk/](https://www.virustotal.com/gui/url/4d91da323c85cc32a21a767f8fdd7da53663d32305447eb23d9a58eedb4c92ab) *(Verdict: 0/92 malicious)*
  - [https://www.scran.ac.uk/](https://www.virustotal.com/gui/url/f523b2ac622c48275f941798e97f59a30a7c7ebcd18d336eaa3181c444c37d13) *(Verdict: 0/94 malicious)*
  - [http://sites.scran.ac.uk/](https://www.virustotal.com/gui/url/d5b7f9f87ea9382345d4862d7f9fce8162fdc580d16414541ddfd7b19075d79f) *(Verdict: 0/92 malicious)*
  - [http://www.scran.ac.uk/](https://www.virustotal.com/gui/url/38606098254bfca2cc46799e101f076a825989265c18a84cd9ccb587d268c35f) *(Verdict: 0/97 malicious)*
  - [http://scran.ac.uk/packs/exhibitions/learning_materials/webs/55/eirisgeighluadhadh1899_1_mor.jpg](https://www.virustotal.com/gui/url/093569054b2978f452812b36ca987eae958a4b3f294043c13be5aecd0ba4d84c) *(Verdict: 0/97 malicious)*
  - [https://scran.ac.uk/packs/exhibitions/learning_materials/resources/the-vikings-in-scotland.pdf](https://www.virustotal.com/gui/url/3c2cc6a1383cfc5dfd7bd74e04552d719a643a58524ccc22426199b122fac77c) *(Verdict: 0/96 malicious)*
  - [https://scran.ac.uk/scotland/pdf/SP2_10Economy.pdf](https://www.virustotal.com/gui/url/89c38e5c1095d3bb814ebf2d81b140266327766a3c4bbd8b79c5dfd20455d095) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514) *(Verdict: Undetected)*
- **IP / Domain Resolutions**:
  - [51.104.28.75](https://www.virustotal.com/gui/ip-address/51.104.28.75) *(Date: 2025-08-02)*
  - [194.81.222.241](https://www.virustotal.com/gui/ip-address/194.81.222.241) *(Date: 2019-11-15)*
- **Subdomains**:
  - [scran.ac.uk](https://www.virustotal.com/gui/domain/scran.ac.uk)
  - [thirtytwo.scran.ac.uk](https://www.virustotal.com/gui/domain/thirtytwo.scran.ac.uk)
  - [irn.scran.ac.uk](https://www.virustotal.com/gui/domain/irn.scran.ac.uk)
  - [stovie.scran.ac.uk](https://www.virustotal.com/gui/domain/stovie.scran.ac.uk)
  - [staging.scran.ac.uk](https://www.virustotal.com/gui/domain/staging.scran.ac.uk)
  - [salesws.scran.ac.uk](https://www.virustotal.com/gui/domain/salesws.scran.ac.uk)
  - [pixus.scran.ac.uk](https://www.virustotal.com/gui/domain/pixus.scran.ac.uk)
  - [sw2.scran.ac.uk](https://www.virustotal.com/gui/domain/sw2.scran.ac.uk)
  - [bfas.scran.ac.uk](https://www.virustotal.com/gui/domain/bfas.scran.ac.uk)
  - [searchweb.scran.ac.uk](https://www.virustotal.com/gui/domain/searchweb.scran.ac.uk)
  - [bru.scran.ac.uk](https://www.virustotal.com/gui/domain/bru.scran.ac.uk)
  - [sslmulti.scran.ac.uk](https://www.virustotal.com/gui/domain/sslmulti.scran.ac.uk)
  - [sslrcahms.scran.ac.uk](https://www.virustotal.com/gui/domain/sslrcahms.scran.ac.uk)
  - [sslscran.scran.ac.uk](https://www.virustotal.com/gui/domain/sslscran.scran.ac.uk)
  - [sw1.scran.ac.uk](https://www.virustotal.com/gui/domain/sw1.scran.ac.uk)
---