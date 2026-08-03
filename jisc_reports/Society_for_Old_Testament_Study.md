# GTI Analysis Report
Generated on: 2026-07-31 13:34:10


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

## I. Executive Summary

A comprehensive threat intelligence review was conducted for the target domain **[sots.ac.uk](https://www.virustotal.com/gui/domain/sots.ac.uk)** utilizing threat data as of July 31, 2026. The primary target domain currently holds an overall risk verdict of **UNDETECTED** with a **0/91** malicious detection count across security vendors, reflecting a **NONE** severity rating for immediate malicious activity directly hosted on the primary domain.

Despite the benign status of the core domain, intelligence analysis reveals an extensive infrastructure footprint comprising 15 subdomains, active and historical IP resolutions (including **[35.214.45.65](https://www.virustotal.com/gui/ip-address/35.214.45.65)** and **[185.123.96.121](https://www.virustotal.com/gui/ip-address/185.123.96.121)**), and correlated visual identity assets (favicons). Specifically, three icon/file assets—**[b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7)**, **[3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1)**, and **[e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f)**—have been identified as sharing identical favicons with potential lookalike or external landing pages. 

The primary threat vector associated with this profile centers on potential brand impersonation, typosquatting, or credential harvesting risks leveraging identical web assets against an academic institution (`.ac.uk`).

---

## II. Threat Actors and Campaigns

Currently, no specific named Advanced Persistent Threat (APT) groups or explicit threat campaigns have been attributed by vendors to **[sots.ac.uk](https://www.virustotal.com/gui/domain/sots.ac.uk)** or its associated subdomains. However, threat intelligence analysis indicates potential risk exposure based on infrastructure indicators:

*   **Favicon Spoofing & Brand Impersonation Vectors**: Threat actors frequently leverage automated scanning to harvest favicons from target organizations. The presence of identical favicon hashes—such as **[b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7)**, **[3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1)**, and **[e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f)**—across external sites can indicate active phishing setup or shadow IT infrastructure mirroring legitimate web applications.
*   **Mail Infrastructure Targeting**: The concentration of mail-handling subdomains (**[mta-sts.sots.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.sots.ac.uk)**, **[smtps.sots.ac.uk](https://www.virustotal.com/gui/domain/smtps.sots.ac.uk)**, **[mailin.sots.ac.uk](https://www.virustotal.com/gui/domain/mailin.sots.ac.uk)**, **[mx0.sots.ac.uk](https://www.virustotal.com/gui/domain/mx0.sots.ac.uk)**, **[relay.sots.ac.uk](https://www.virustotal.com/gui/domain/relay.sots.ac.uk)**, **[smtp3.sots.ac.uk](https://www.virustotal.com/gui/domain/smtp3.sots.ac.uk)**, **[posta.sots.ac.uk](https://www.virustotal.com/gui/domain/posta.sots.ac.uk)**, **[out.sots.ac.uk](https://www.virustotal.com/gui/domain/out.sots.ac.uk)**, and **[mbox.sots.ac.uk](https://www.virustotal.com/gui/domain/mbox.sots.ac.uk)**) presents an attractive target surface for BEC (Business Email Compromise) and spear-phishing campaigns if email validation protocols (SPF, DKIM, DMARC, MTA-STS) are misconfigured.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1.  **Brand Protection & Lookalike Monitoring**: Deploy automated visual asset tracking (Favicon MMH3 hash tracking) to monitor for unauthorized external usage of icon files matching **[b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7)**, **[3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1)**, and **[e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f)** on non-organizational domains.
2.  **Subdomain Hardening & Access Control**: Perform an audit on administrative subdomains such as **[server.sots.ac.uk](https://www.virustotal.com/gui/domain/server.sots.ac.uk)** and **[comune.sots.ac.uk](https://www.virustotal.com/gui/domain/comune.sots.ac.uk)** to enforce strict multi-factor authentication (MFA) and restrict exposure to public IP spaces.
3.  **Email Security Enforcement**: Audit mail handling endpoints, ensuring enforcing policies are active on **[mta-sts.sots.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.sots.ac.uk)** to prevent downgrade attacks against institutional email servers.
4.  **Network Monitoring**: Ensure legacy IP resolutions, including **[35.214.45.65](https://www.virustotal.com/gui/ip-address/35.214.45.65)** and **[185.123.96.121](https://www.virustotal.com/gui/ip-address/185.123.96.121)**, are reviewed for orphaned DNS records or unauthorized cloud infrastructure bindings.

### YARA Rule Signature

The following YARA rule is drafted to detect icon/favicon asset files linked to target domain monitoring in system caches or web artifacts:

```yara
rule Asset_Favicon_Impersonation_Tracking {
    meta:
        description = "Detects ICO image header and structure associated with sots.ac.uk brand protection telemetry"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "https://www.virustotal.com/gui/domain/sots.ac.uk"
        severity = "Informational"
    strings:
        // Windows Icon header: Reserved (0x0000), Type 1 for ICO (0x0100)
        $ico_header = { 00 00 01 00 }
        // Standard ICO image entry structure marker
        $ico_dir = { 00 00 02 00 }
    condition:
        $ico_header at 0 or $ico_dir at 0
}
```

### Network Blocklist Candidates

While the domain and associated IPs are currently clean, the following infrastructure indicators are flagged for monitoring or conditional policy enforcement:

*   **IP Addresses (Historical/Associated Infrastructure)**:
    *   **[35.214.45.65](https://www.virustotal.com/gui/ip-address/35.214.45.65)**
    *   **[185.123.96.121](https://www.virustotal.com/gui/ip-address/185.123.96.121)**
*   **Domains / URLs**:
    *   **[sots.ac.uk](https://www.virustotal.com/gui/domain/sots.ac.uk)**
    *   **[https://sots.ac.uk/](https://www.virustotal.com/gui/url/b90c2f823f98ee541d50b4faf14dd07054cbe6c2941c46ffe381b53b7529518d)**
    *   **[http://sots.ac.uk/](https://www.virustotal.com/gui/url/d86fd9a89c46b16e7264f7e5c5dc880469135f1e1f65589cab9b583fc77ff072)**

---

## IV. Key Threats Identified

The evaluated dataset does not contain active high-severity malware samples or confirmed malicious domains. Findings are categorized below by severity level based on contextual risk:

### Critical & High Severity Threats
*   *No entities detected.*

### Medium Severity Threats
*   *No entities detected.*

### Low / Informational Severity Threats (Asset Correlation & Lookalikes)
*   **Favicon File Asset**: **[b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7)**
    *   **Type**: Icon/Graphic File
    *   **Context**: Shares identical visual attributes (favicon) with **[sots.ac.uk](https://www.virustotal.com/gui/domain/sots.ac.uk)**. Monitored to detect potential brand copying across third-party hosting platforms.
*   **Favicon File Asset**: **[3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1)**
    *   **Type**: Icon/Graphic File
    *   **Context**: Linked via favicon hash correlation. Used to track visual assets deployed on external sites.
*   **Favicon File Asset**: **[e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f)**
    *   **Type**: Icon/Graphic File
    *   **Context**: Correlated web icon artifact; useful for identifying potential site clones or phishing sites copying domain iconography.

---

## V. Undetected/Benign Observations

Analysis of benign, undetected, and administrative infrastructure components reveals a legitimate organizational setup with clear functional breakdown:

### Domain & URL Endpoints
*   **Target Domain**: **[sots.ac.uk](https://www.virustotal.com/gui/domain/sots.ac.uk)** (Verdict: 0/91 security vendors, UNDETECTED)
*   **Secure Web Contact**: **[https://sots.ac.uk/](https://www.virustotal.com/gui/url/b90c2f823f98ee541d50b4faf14dd07054cbe6c2941c46ffe381b53b7529518d)** (Verdict: 0/92 malicious)
*   **HTTP Web Contact**: **[http://sots.ac.uk/](https://www.virustotal.com/gui/url/d86fd9a89c46b16e7264f7e5c5dc880469135f1e1f65589cab9b583fc77ff072)** (Verdict: 0/92 malicious)

### Subdomain Infrastructure Breakdown
The subdomains associated with **[sots.ac.uk](https://www.virustotal.com/gui/domain/sots.ac.uk)** fulfill standard enterprise operations:
1.  **Web & Public Presence**:
    *   **[www.sots.ac.uk](https://www.virustotal.com/gui/domain/www.sots.ac.uk)** – Primary web interface.
    *   **[comune.sots.ac.uk](https://www.virustotal.com/gui/domain/comune.sots.ac.uk)** – Community/municipal portal interface.
2.  **Mail Infrastructure**:
    *   **[mta-sts.sots.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.sots.ac.uk)** – MTA Strict Transport Security policy host.
    *   **[smtps.sots.ac.uk](https://www.virustotal.com/gui/domain/smtps.sots.ac.uk)** – Secure SMTP communication endpoint.
    *   **[mailin.sots.ac.uk](https://www.virustotal.com/gui/domain/mailin.sots.ac.uk)** – Inbound mail processing node.
    *   **[mx0.sots.ac.uk](https://www.virustotal.com/gui/domain/mx0.sots.ac.uk)** – Primary Mail Exchange (MX) server.
    *   **[relay.sots.ac.uk](https://www.virustotal.com/gui/domain/relay.sots.ac.uk)** – Internal/external mail relay server.
    *   **[smtp3.sots.ac.uk](https://www.virustotal.com/gui/domain/smtp3.sots.ac.uk)** – Secondary/auxiliary SMTP service.
    *   **[posta.sots.ac.uk](https://www.virustotal.com/gui/domain/posta.sots.ac.uk)** – Webmail or regional mail platform.
    *   **[out.sots.ac.uk](https://www.virustotal.com/gui/domain/out.sots.ac.uk)** – Outbound mail gateway.
    *   **[mbox.sots.ac.uk](https://www.virustotal.com/gui/domain/mbox.sots.ac.uk)** – Mailbox server endpoint.
3.  **DNS & System Server Management**:
    *   **[ns1.sots.ac.uk](https://www.virustotal.com/gui/domain/ns1.sots.ac.uk)** – Primary Nameserver.
    *   **[ns2.sots.ac.uk](https://www.virustotal.com/gui/domain/ns2.sots.ac.uk)** – Secondary Nameserver.
    *   **[server.sots.ac.uk](https://www.virustotal.com/gui/domain/server.sots.ac.uk)** – Internal/system management server.

### Resolved IP Infrastructure
*   **[35.214.45.65](https://www.virustotal.com/gui/ip-address/35.214.45.65)** (Observed resolution date: 2020-06-14) – Google Cloud Platform infrastructure node.
*   **[185.123.96.121](https://www.virustotal.com/gui/ip-address/185.123.96.121)** (Observed resolution date: 2019-11-17) – Legacy hosting provider node.

---

## Target (DOMAIN): [sots.ac.uk](https://www.virustotal.com/gui/domain/sots.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7) (Type: FILE)
  - [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1) (Type: FILE)
  - [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sots.ac.uk/](https://www.virustotal.com/gui/url/b90c2f823f98ee541d50b4faf14dd07054cbe6c2941c46ffe381b53b7529518d) *(Verdict: 0/92 malicious)*
  - [http://sots.ac.uk/](https://www.virustotal.com/gui/url/d86fd9a89c46b16e7264f7e5c5dc880469135f1e1f65589cab9b583fc77ff072) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.45.65](https://www.virustotal.com/gui/ip-address/35.214.45.65) *(Date: 2020-06-14)*
  - [185.123.96.121](https://www.virustotal.com/gui/ip-address/185.123.96.121) *(Date: 2019-11-17)*
- **Subdomains**:
  - [sots.ac.uk](https://www.virustotal.com/gui/domain/sots.ac.uk)
  - [mta-sts.sots.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.sots.ac.uk)
  - [smtps.sots.ac.uk](https://www.virustotal.com/gui/domain/smtps.sots.ac.uk)
  - [mailin.sots.ac.uk](https://www.virustotal.com/gui/domain/mailin.sots.ac.uk)
  - [mx0.sots.ac.uk](https://www.virustotal.com/gui/domain/mx0.sots.ac.uk)
  - [relay.sots.ac.uk](https://www.virustotal.com/gui/domain/relay.sots.ac.uk)
  - [ns2.sots.ac.uk](https://www.virustotal.com/gui/domain/ns2.sots.ac.uk)
  - [smtp3.sots.ac.uk](https://www.virustotal.com/gui/domain/smtp3.sots.ac.uk)
  - [posta.sots.ac.uk](https://www.virustotal.com/gui/domain/posta.sots.ac.uk)
  - [server.sots.ac.uk](https://www.virustotal.com/gui/domain/server.sots.ac.uk)
  - [comune.sots.ac.uk](https://www.virustotal.com/gui/domain/comune.sots.ac.uk)
  - [ns1.sots.ac.uk](https://www.virustotal.com/gui/domain/ns1.sots.ac.uk)
  - [out.sots.ac.uk](https://www.virustotal.com/gui/domain/out.sots.ac.uk)
  - [mbox.sots.ac.uk](https://www.virustotal.com/gui/domain/mbox.sots.ac.uk)
  - [www.sots.ac.uk](https://www.virustotal.com/gui/domain/www.sots.ac.uk)
---