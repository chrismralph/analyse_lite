# GTI Analysis Report
Generated on: 2026-07-31 13:15:12


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for `laat.ac.uk`

**Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Target Assessed:** [laat.ac.uk](https://www.virustotal.com/gui/domain/laat.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted for the domain [laat.ac.uk](https://www.virustotal.com/gui/domain/laat.ac.uk), an educational institutional infrastructure asset operating under the `.ac.uk` top-level domain. Evaluation across aggregated global threat intelligence feeds (VirusTotal/GTI) returned a overall assessment verdict of **UNDETECTED** with a **NONE** severity score. A total of **0 out of 91** security vendor engines flagged the root domain as malicious or suspicious.

Analysis of associated subdomains, web endpoints, and historical IP resolutions reveals an active infrastructure hosting typical academic services—including Virtual Learning Environments (VLE), Student Record Systems (SRS), PDF hosting services, and internal mail routing. Key operational observations include:

1. **Zero Malicious Flags:** None of the 9 analyzed URLs, 15 subdomains, or 4 historically resolved IP addresses are currently flagged as malicious by vendor security consensus.
2. **Exposed Test & Development Infrastructure:** Multiple staging and development subdomains (e.g., [test-webv2.laat.ac.uk](https://www.virustotal.com/gui/domain/test-webv2.laat.ac.uk), [test-mailer.laat.ac.uk](https://www.virustotal.com/gui/domain/test-mailer.laat.ac.uk), [testv2-datawatch.laat.ac.uk](https://www.virustotal.com/gui/domain/testv2-datawatch.laat.ac.uk)) are publicly visible via DNS telemetry. While not currently malicious, exposed staging environments pose operational risks if misconfigured or left unmonitored.
3. **Diverse Geographic & Infrastructure Footprint:** Infrastructure hosting has transitioned across multiple IP addresses over time, spanning AWS infrastructure ([3.8.170.135](https://www.virustotal.com/gui/ip-address/3.8.170.135)), European hosting ([144.76.156.2](https://www.virustotal.com/gui/ip-address/144.76.156.2)), and international IP allocations ([124.243.144.183](https://www.virustotal.com/gui/ip-address/124.243.144.183), [190.92.205.15](https://www.virustotal.com/gui/ip-address/190.92.205.15)).

While immediate risk is low, proactive attack surface management (ASM) is recommended to prevent unauthorized leverage of academic infrastructure.

---

## II. Threat Actors and Campaigns

Based strictly on the provided VirusTotal/GTI intelligence data, **no active Threat Actors or specific malicious Campaigns** were identified or linked to [laat.ac.uk](https://www.virustotal.com/gui/domain/laat.ac.uk) or its associated infrastructure.

### Threat Landscape Context
Academic domains (`.ac.uk`) are historically prioritized targets for threat actors seeking:
* **Credential Harvesting:** Leveraging institutional Single Sign-On (SSO) or Virtual Learning Environment portals (such as [vle.laat.ac.uk](https://www.virustotal.com/gui/domain/vle.laat.ac.uk) or [classdoor.laat.ac.uk](https://www.virustotal.com/gui/domain/classdoor.laat.ac.uk)) for entry into corporate/academic networks.
* **Domain Reputation Exploitation:** Abusing legitimate academic mail servers (e.g., [mailer.laat.ac.uk](https://www.virustotal.com/gui/domain/mailer.laat.ac.uk)) or PDF generators (e.g., [pdf.laat.ac.uk](https://www.virustotal.com/gui/domain/pdf.laat.ac.uk)) to bypass SPF/DKIM checks during spear-phishing campaigns.

However, telemetry confirms **zero active adversary overlap** or compromise indicators associated with these assets at the time of reporting.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Audit & Restrict Development Subdomains (High Priority):**
   * Inspect and restrict external access to staging/testing subdomains including [test-webv2.laat.ac.uk](https://www.virustotal.com/gui/domain/test-webv2.laat.ac.uk), [test-mailer.laat.ac.uk](https://www.virustotal.com/gui/domain/test-mailer.laat.ac.uk), [testv2-mailer.laat.ac.uk](https://www.virustotal.com/gui/domain/testv2-mailer.laat.ac.uk), [testv2-pdf.laat.ac.uk](https://www.virustotal.com/gui/domain/testv2-pdf.laat.ac.uk), and [testv2-datawatch.laat.ac.uk](https://www.virustotal.com/gui/domain/testv2-datawatch.laat.ac.uk). Ensure these are placed behind IP whitelisting or corporate VPN access controls.
2. **Secure Email & Messaging Infrastructure (Medium Priority):**
   * Enforce strict SPF, DKIM, and DMARC `p=reject` policies on [mailer.laat.ac.uk](https://www.virustotal.com/gui/domain/mailer.laat.ac.uk) and [rmq.laat.ac.uk](https://www.virustotal.com/gui/domain/rmq.laat.ac.uk) (RabbitMQ/messaging queue infrastructure) to prevent potential mail spoofing or unauthorized queue access.
3. **Continuous Asset Monitoring (Low Priority):**
   * Monitor IP migration across active endpoints, ensuring legacy IP addresses such as [124.243.144.183](https://www.virustotal.com/gui/ip-address/124.243.144.183) or [190.92.205.15](https://www.virustotal.com/gui/ip-address/190.92.205.15) are de-registered from DNS records if no longer managed by the institution.

### Proactive Threat Hunting YARA Rule

Since no specific malware binaries were identified in the telemetry, the following YARA rule is designed as a baseline threat hunting control to detect potential unauthorized execution or malicious script embedding within hosted academic PDF documents (such as [https://laat.ac.uk/assets/file/self-funded/ncfe-Level-1-english.pdf](https://www.virustotal.com/gui/url/9e63bdfa7b368f09215b9f67fb61f547967f4f0bd73ab20341b6e51da36235b7)):

```yara
rule Hunt_Academic_PDF_Malscript_Generic {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Proactive threat hunting rule to detect malicious objects, JavaScript triggers, or embedded executables inside PDF assets hosted on academic infrastructure."
        target_domain = "laat.ac.uk"
        date = "2026-07-31"
        severity = "Medium"

    strings:
        $pdf_header = "%PDF-"
        
        // Suspicious PDF Actions
        $action_js = "/JavaScript" ascii wide nocase
        $action_launch = "/Launch" ascii wide nocase
        $action_embedded = "/EmbeddedFile" ascii wide nocase
        $action_open = "/OpenAction" ascii wide nocase

    condition:
        $pdf_header at 0 and
        2 of ($action_*)
}
```

### Network Blocklist / Monitoring Candidates

No domains or IP addresses in this dataset are currently flagged as malicious; blocking them outright could cause operational disruption to legitimate academic services. However, these network indicators should be added to **SIEM Threat Telemetry Watchlists** for anomalous traffic analysis:

* **Resolved IP Addresses (Watchlist Candidates):**
  * [3.8.170.135](https://www.virustotal.com/gui/ip-address/3.8.170.135) (AWS Europe / UK Region)
  * [124.243.144.183](https://www.virustotal.com/gui/ip-address/124.243.144.183)
  * [190.92.205.15](https://www.virustotal.com/gui/ip-address/190.92.205.15)
  * [144.76.156.2](https://www.virustotal.com/gui/ip-address/144.76.156.2) (Hetzner Online / Europe)

* **Domain Monitoring Candidates:**
  * [laat.ac.uk](https://www.virustotal.com/gui/domain/laat.ac.uk)
  * [rmq.laat.ac.uk](https://www.virustotal.com/gui/domain/rmq.laat.ac.uk)

---

## IV. Key Threats Identified

### Malicious File Analysis
* **Critical / High Severity Threats:** None identified (0/91 engine consensus).
* **Medium / Low Severity Threats:** None identified.

### Attack Surface Vulnerability Assessment
While zero malware payloads were observed, the primary structural vulnerability relates to domain exposure:
1. **Exposed Test Infrastructure:** Test environments such as [test-webv2.laat.ac.uk](https://www.virustotal.com/gui/domain/test-webv2.laat.ac.uk) and [testv2-mailer.laat.ac.uk](https://www.virustotal.com/gui/domain/testv2-mailer.laat.ac.uk) are frequently subject to unpatched software vulnerabilities, default credential usage, or verbose debugging output, making them primary entry vectors for opportunistic threat actors.
2. **Message Broker Exposure:** The presence of [rmq.laat.ac.uk](https://www.virustotal.com/gui/domain/rmq.laat.ac.uk) indicates an exposed RabbitMQ broker interface or service endpoint. Unsecured message brokers can lead to unauthorized data interception or message injection.

---

## V. Undetected/Benign Observations

All assessed URLs, subdomains, and IP resolutions associated with [laat.ac.uk](https://www.virustotal.com/gui/domain/laat.ac.uk) demonstrated benign activity metrics in global vendor telemetry.

### Evaluated Endpoint URLs (Clean / Undetected)
* [https://vle.laat.ac.uk/](https://www.virustotal.com/gui/url/d823f7d8fd628da8fd8b84d466eeabfd2c54656797b8a573904791fe00903c99) *(0/92 engines flagged)* — Virtual Learning Environment login portal.
* [https://laat.ac.uk/assets/file/self-funded/ncfe-Level-1-english.pdf](https://www.virustotal.com/gui/url/9e63bdfa7b368f09215b9f67fb61f547967f4f0bd73ab20341b6e51da36235b7) *(0/92 engines flagged)* — Standard academic curriculum PDF document.
* [http://laat.ac.uk/](https://www.virustotal.com/gui/url/bcafa29cdef06f3015913c8bbff334be5a11bc4fdd8f7086f060eee5e5ed6e1c) *(0/92 engines flagged)* — HTTP web root redirect.
* [http://www.laat.ac.uk/](https://www.virustotal.com/gui/url/3b63d5813cd54f73dd343e537eaf31b944116a2bb530dcaa346481964892bc25) *(0/95 engines flagged)* — Primary web entry portal (HTTP).
* [https://www.laat.ac.uk/](https://www.virustotal.com/gui/url/07a5bb1d832dc4953f10c2ad6579dbd0433acb6e7c2e5649f8f1ae9c23d38bc5) *(0/94 engines flagged)* — Primary secure web portal (HTTPS).
* [https://srs.laat.ac.uk/](https://www.virustotal.com/gui/url/7104f4190bcee7ad863559e637059e877075e71fbe01f9d26c82043c464f4f4c) *(0/98 engines flagged)* — Student Record System portal.
* [https://classdoor.laat.ac.uk/](https://www.virustotal.com/gui/url/eb040cda4ba9ad2f17ad6ac8395d5d86381cfdbd87da6cdbf94c3b0006769e97) *(0/98 engines flagged)* — Class door learning access portal.
* [https://laat.ac.uk/about-us](https://www.virustotal.com/gui/url/614f7185391c2c20bc222c8daecc9d3815857163bb7d87dd31f50ae689ce774c) *(0/97 engines flagged)* — Information page.
* [https://laat.ac.uk/](https://www.virustotal.com/gui/url/f54c70bd1abfcae32be9b92561b396509b9c80a196b032d5f0e3ce4533fb2499) *(0/96 engines flagged)* — Domain root (HTTPS).

### Discovered Subdomain Infrastructure
The target utilizes a structured subdomain ecosystem dedicated to operational learning functions, course management, administrative databases, and mail operations:
* **Core & Administrative Portals:** [laat.ac.uk](https://www.virustotal.com/gui/domain/laat.ac.uk), [admp.laat.ac.uk](https://www.virustotal.com/gui/domain/admp.laat.ac.uk), [stock.laat.ac.uk](https://www.virustotal.com/gui/domain/stock.laat.ac.uk), [cv.laat.ac.uk](https://www.virustotal.com/gui/domain/cv.laat.ac.uk), [mba-topup.laat.ac.uk](https://www.virustotal.com/gui/domain/mba-topup.laat.ac.uk).
* **Learning Services:** [vle.laat.ac.uk](https://www.virustotal.com/gui/domain/vle.laat.ac.uk), [classdoor.laat.ac.uk](https://www.virustotal.com/gui/domain/classdoor.laat.ac.uk).
* **Document & Mail Services:** [pdf.laat.ac.uk](https://www.virustotal.com/gui/domain/pdf.laat.ac.uk), [mailer.laat.ac.uk](https://www.virustotal.com/gui/domain/mailer.laat.ac.uk), [rmq.laat.ac.uk](https://www.virustotal.com/gui/domain/rmq.laat.ac.uk).
* **Staging & Test Instances:** [test-webv2.laat.ac.uk](https://www.virustotal.com/gui/domain/test-webv2.laat.ac.uk), [test-mailer.laat.ac.uk](https://www.virustotal.com/gui/domain/test-mailer.laat.ac.uk), [testv2-mailer.laat.ac.uk](https://www.virustotal.com/gui/domain/testv2-mailer.laat.ac.uk), [testv2-pdf.laat.ac.uk](https://www.virustotal.com/gui/domain/testv2-pdf.laat.ac.uk), [testv2-datawatch.laat.ac.uk](https://www.virustotal.com/gui/domain/testv2-datawatch.laat.ac.uk).

### Historical IP Resolutions
Domain resolutions track the infrastructure hosting migration history over recent years:
* [3.8.170.135](https://www.virustotal.com/gui/ip-address/3.8.170.135) *(Active as of 2026-04-03)*
* [124.243.144.183](https://www.virustotal.com/gui/ip-address/124.243.144.183) *(Recorded 2025-07-01)*
* [190.92.205.15](https://www.virustotal.com/gui/ip-address/190.92.205.15) *(Recorded 2025-03-26)*
* [144.76.156.2](https://www.virustotal.com/gui/ip-address/144.76.156.2) *(Recorded 2024-04-15)*

**Conclusion:** [laat.ac.uk](https://www.virustotal.com/gui/domain/laat.ac.uk) presents a clean threat profile with no active malicious indicators. Security teams should focus on hardening public test subdomains and maintaining standard continuous threat monitoring.

---

## Target (DOMAIN): [laat.ac.uk](https://www.virustotal.com/gui/domain/laat.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://vle.laat.ac.uk/](https://www.virustotal.com/gui/url/d823f7d8fd628da8fd8b84d466eeabfd2c54656797b8a573904791fe00903c99) *(Verdict: 0/92 malicious)*
  - [https://laat.ac.uk/assets/file/self-funded/ncfe-Level-1-english.pdf](https://www.virustotal.com/gui/url/9e63bdfa7b368f09215b9f67fb61f547967f4f0bd73ab20341b6e51da36235b7) *(Verdict: 0/92 malicious)*
  - [http://laat.ac.uk/](https://www.virustotal.com/gui/url/bcafa29cdef06f3015913c8bbff334be5a11bc4fdd8f7086f060eee5e5ed6e1c) *(Verdict: 0/92 malicious)*
  - [http://www.laat.ac.uk/](https://www.virustotal.com/gui/url/3b63d5813cd54f73dd343e537eaf31b944116a2bb530dcaa346481964892bc25) *(Verdict: 0/95 malicious)*
  - [https://www.laat.ac.uk/](https://www.virustotal.com/gui/url/07a5bb1d832dc4953f10c2ad6579dbd0433acb6e7c2e5649f8f1ae9c23d38bc5) *(Verdict: 0/94 malicious)*
  - [https://srs.laat.ac.uk/](https://www.virustotal.com/gui/url/7104f4190bcee7ad863559e637059e877075e71fbe01f9d26c82043c464f4f4c) *(Verdict: 0/98 malicious)*
  - [https://classdoor.laat.ac.uk/](https://www.virustotal.com/gui/url/eb040cda4ba9ad2f17ad6ac8395d5d86381cfdbd87da6cdbf94c3b0006769e97) *(Verdict: 0/98 malicious)*
  - [https://laat.ac.uk/about-us](https://www.virustotal.com/gui/url/614f7185391c2c20bc222c8daecc9d3815857163bb7d87dd31f50ae689ce774c) *(Verdict: 0/97 malicious)*
  - [https://laat.ac.uk/](https://www.virustotal.com/gui/url/f54c70bd1abfcae32be9b92561b396509b9c80a196b032d5f0e3ce4533fb2499) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [3.8.170.135](https://www.virustotal.com/gui/ip-address/3.8.170.135) *(Date: 2026-04-03)*
  - [124.243.144.183](https://www.virustotal.com/gui/ip-address/124.243.144.183) *(Date: 2025-07-01)*
  - [190.92.205.15](https://www.virustotal.com/gui/ip-address/190.92.205.15) *(Date: 2025-03-26)*
  - [144.76.156.2](https://www.virustotal.com/gui/ip-address/144.76.156.2) *(Date: 2024-04-15)*
- **Subdomains**:
  - [laat.ac.uk](https://www.virustotal.com/gui/domain/laat.ac.uk)
  - [rmq.laat.ac.uk](https://www.virustotal.com/gui/domain/rmq.laat.ac.uk)
  - [test-webv2.laat.ac.uk](https://www.virustotal.com/gui/domain/test-webv2.laat.ac.uk)
  - [cv.laat.ac.uk](https://www.virustotal.com/gui/domain/cv.laat.ac.uk)
  - [test-mailer.laat.ac.uk](https://www.virustotal.com/gui/domain/test-mailer.laat.ac.uk)
  - [mba-topup.laat.ac.uk](https://www.virustotal.com/gui/domain/mba-topup.laat.ac.uk)
  - [classdoor.laat.ac.uk](https://www.virustotal.com/gui/domain/classdoor.laat.ac.uk)
  - [stock.laat.ac.uk](https://www.virustotal.com/gui/domain/stock.laat.ac.uk)
  - [admp.laat.ac.uk](https://www.virustotal.com/gui/domain/admp.laat.ac.uk)
  - [testv2-mailer.laat.ac.uk](https://www.virustotal.com/gui/domain/testv2-mailer.laat.ac.uk)
  - [testv2-pdf.laat.ac.uk](https://www.virustotal.com/gui/domain/testv2-pdf.laat.ac.uk)
  - [testv2-datawatch.laat.ac.uk](https://www.virustotal.com/gui/domain/testv2-datawatch.laat.ac.uk)
  - [vle.laat.ac.uk](https://www.virustotal.com/gui/domain/vle.laat.ac.uk)
  - [pdf.laat.ac.uk](https://www.virustotal.com/gui/domain/pdf.laat.ac.uk)
  - [mailer.laat.ac.uk](https://www.virustotal.com/gui/domain/mailer.laat.ac.uk)
---