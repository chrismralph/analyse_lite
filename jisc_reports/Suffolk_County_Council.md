# GTI Analysis Report
Generated on: 2026-07-31 13:37:28


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

A comprehensive threat intelligence review was conducted for the target domain **[suffolkone.ac.uk](https://www.virustotal.com/gui/domain/suffolkone.ac.uk)** based on aggregated VirusTotal/GTI telemetry collected on 2026-07-31. Overall, the organizational domain maintains a **benign/clean risk rating** (0/91 security vendors flagging the primary domain as malicious), indicating no active global blacklist placements or widespread malicious campaigns targeting or hosted directly on the apex domain.

However, granular inspection reveals localized anomalies and an exposed attack surface. Specifically, the unencrypted HTTP endpoint **[http://dashboard.suffolkone.ac.uk/](https://www.virustotal.com/gui/url/746c8fcf5caa5e76f31e0b5d85fd904c52e5f215b34f7f41ebf5453e5ea1ff43)** registered a **1/91 vendor detection rate**, indicating potential suspicious content, low reputation, or credential harvesting risks associated with non-TLS dashboard instances. The underlying infrastructure relies heavily on modern Content Delivery Networks (CDNs) such as Cloudflare (**[188.114.97.3](https://www.virustotal.com/gui/ip-address/188.114.97.3)**, **[172.67.162.151](https://www.virustotal.com/gui/ip-address/172.67.162.151)**, **[104.21.15.120](https://www.virustotal.com/gui/ip-address/104.21.15.120)**) and Amazon Web Services (**[34.241.9.212](https://www.virustotal.com/gui/ip-address/34.241.9.212)**).

Key security concerns revolve around external attack surface exposure across critical infrastructure subdomains—including **[vpn.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/vpn.suffolkone.ac.uk)**, **[git.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/git.suffolkone.ac.uk)**, **[ftp.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/ftp.suffolkone.ac.uk)**, and **[dev.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/dev.suffolkone.ac.uk)**—which represent high-value targets for initial access brokers and threat actors seeking unauthorized persistence or intellectual property theft within an educational enterprise network.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, **no specific Advanced Persistent Threat (APT) groups or state-sponsored threat actors are explicitly attributed** to **[suffolkone.ac.uk](https://www.virustotal.com/gui/domain/suffolkone.ac.uk)** within the provided dataset. 

### Threat Vector and Campaign Mapping
While no named threat campaigns are actively tied to the primary domain, the exposed technical posture exhibits common operational patterns targeted by opportunistic campaign activity:

1. **Credential Harvesting & Phishing Campaigns**: Educational domains are frequently targeted by credential phishing campaigns due to high user turnover and broad email access. The unencrypted endpoint **[http://dashboard.suffolkone.ac.uk/](https://www.virustotal.com/gui/url/746c8fcf5caa5e76f31e0b5d85fd904c52e5f215b34f7f41ebf5453e5ea1ff43)** presents a risk vector where cleartext authentication or malicious redirections could be leveraged to capture user credentials.
2. **Initial Access & Edge Exploitation**: Threat actors actively survey subdomains like **[vpn.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/vpn.suffolkone.ac.uk)** and **[git.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/git.suffolkone.ac.uk)** for unpatched vulnerabilities, misconfigured access control lists (ACLs), or leaked API keys within development repositories hosted on **[dev.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/dev.suffolkone.ac.uk)**.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Enforce HTTPS Enforcement & Redirects**: Immediately enforce HTTP-to-HTTPS redirection across all web assets, specifically addressing **[http://dashboard.suffolkone.ac.uk/](https://www.virustotal.com/gui/url/746c8fcf5caa5e76f31e0b5d85fd904c52e5f215b34f7f41ebf5453e5ea1ff43)** to secure sensitive administrative or dashboard traffic with modern TLS encryption.
2. **Audit External Attack Surface**: Secure or restrict public exposure for sensitive subdomains such as **[git.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/git.suffolkone.ac.uk)**, **[dev.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/dev.suffolkone.ac.uk)**, and **[ftp.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/ftp.suffolkone.ac.uk)** using IP whitelisting, VPN requirements, or Multi-Factor Authentication (MFA).
3. **Hardening VPN and Exchange Points**: Implement strict multi-factor authentication (MFA) on **[vpn.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/vpn.suffolkone.ac.uk)** and monitor access logs for **[autodiscover.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.suffolkone.ac.uk)** against password spraying attempts.

### Draft YARA Rule Syntax

The following rule can be deployed in network traffic inspection devices or proxy logs to detect plain HTTP access requests to flagged subdomains:

```yara
rule Detect_Unencrypted_SuffolkOne_Dashboard_Access {
    meta:
        description = "Detects plain HTTP requests to high-risk or flagged Suffolk One dashboard endpoints"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Low-Medium"
        reference = "GTI Analysis - suffolkone.ac.uk"
    strings:
        $http_prefix = "http://" ascii lower
        $domain = "dashboard.suffolkone.ac.uk" ascii lower
        $uri_full = "http://dashboard.suffolkone.ac.uk/" ascii lower
    condition:
        $uri_full or ($http_prefix and $domain)
}
```

### Network Monitoring & Blocklist Candidates

* **Flagged / Suspicious Endpoint (Inspection Recommended)**:
  * **[http://dashboard.suffolkone.ac.uk/](https://www.virustotal.com/gui/url/746c8fcf5caa5e76f31e0b5d85fd904c52e5f215b34f7f41ebf5453e5ea1ff43)** (1/91 malicious detection)
* **Associated IP Infrastructure (For Traffic Auditing / Geofencing)**:
  * **[34.241.9.212](https://www.virustotal.com/gui/ip-address/34.241.9.212)** (AWS Ireland)
  * **[188.114.97.3](https://www.virustotal.com/gui/ip-address/188.114.97.3)** (Cloudflare)
  * **[172.67.162.151](https://www.virustotal.com/gui/ip-address/172.67.162.151)** (Cloudflare)
  * **[104.21.15.120](https://www.virustotal.com/gui/ip-address/104.21.15.120)** (Cloudflare)
  * **[62.252.194.13](https://www.virustotal.com/gui/ip-address/62.252.194.13)** (Legacy ISP infrastructure)
  * **[85.12.76.22](https://www.virustotal.com/gui/ip-address/85.12.76.22)** (Historical DNS resolution)

---

## IV. Key Threats Identified

### High / Critical Severity
* *None identified in current telemetry dataset.*

### Low / Suspicious Severity

#### 1. **[http://dashboard.suffolkone.ac.uk/](https://www.virustotal.com/gui/url/746c8fcf5caa5e76f31e0b5d85fd904c52e5f215b34f7f41ebf5453e5ea1ff43)**
* **Verdict**: 1/91 Security Vendors Flagged Malicious / Suspicious.
* **Risk Score**: Low to Moderate.
* **Analysis**: This plain HTTP endpoint lacks TLS transport encryption. Single-engine flags on web dashboards usually indicate automated scanner alerts regarding missing security headers, cleartext form submissions, or anomalous redirects. Transmitting user credentials or session tokens over unencrypted HTTP exposes traffic to local network eavesdropping and Man-in-the-Middle (MitM) positioning.

#### 2. Exposed Sensitive Infrastructure Subdomains
* **Subdomains**:
  * **[dev.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/dev.suffolkone.ac.uk)**
  * **[git.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/git.suffolkone.ac.uk)**
  * **[ftp.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/ftp.suffolkone.ac.uk)**
  * **[vpn.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/vpn.suffolkone.ac.uk)**
* **Risk Score**: Low / Suspicious Exposure.
* **Analysis**: While not marked malicious, development, version control, file transfer, and remote access servers publicly mapped in DNS represent target-rich environments for adversary reconnaissance. Unprotected Git instances or public development environments frequently leak hardcoded API credentials, source code, or proprietary configurations.

---

## V. Undetected/Benign Observations

### Apex Domain and Legitimate Web Services
The primary organizational domain **[suffolkone.ac.uk](https://www.virustotal.com/gui/domain/suffolkone.ac.uk)** maintains a clean operational status across 91 threat engines. The core production URL **[https://www.suffolkone.ac.uk/](https://www.virustotal.com/gui/url/7cf7cc217481b41ead3e8a32022499a869eb5245640b78cbf5f82c3c5fbe6c3c)** (0/92 malicious) and secondary services are fully validated and benign.

### Validated Secure URLs
* **[https://dashboard.suffolkone.ac.uk/](https://www.virustotal.com/gui/url/d7233d77a5363ea5bf30cc3350d1c262715ce8e2c0196da96edea9777d548e83)** (0/98 malicious) — Secure HTTPS counterpart to the HTTP dashboard endpoint.
* **[https://apply.suffolkone.ac.uk/](https://www.virustotal.com/gui/url/6a6e094ef404f445e5fa881334ffc1f16ebb49483bc29a1e85b53f407f62f8ba)** (0/98 malicious) — Student portal application engine.
* **[http://suffolkone.ac.uk/](https://www.virustotal.com/gui/url/46437e0bc4d1a048f6371664892588e097b9cca19910aea36ccbc8d229356d63)** (0/94 malicious) — Base domain HTTP listener.
* **[http://conor.bryant@suffolkone.ac.uk/](https://www.virustotal.com/gui/url/47bccd997aeb0cde63d58d71cecdaa188a85e0909b35b687a735a0c457adf024)** (0/83 malicious) — User context email schema test/referral link.

### Functional Subdomain Architecture
The following subdomains represent normal operational infrastructure for an academic institution and show no evidence of compromise:
* **Learning & Student Services**: **[lrc.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/lrc.suffolkone.ac.uk)** (Library Resource Centre), **[sp-track.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/sp-track.suffolkone.ac.uk)**, **[platform-one.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/platform-one.suffolkone.ac.uk)**, **[apply.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/apply.suffolkone.ac.uk)**, **[beauty.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/beauty.suffolkone.ac.uk)**.
* **Enterprise Communications & Management**: **[autodiscover.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.suffolkone.ac.uk)** (Exchange AutoDiscover), **[bookings.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/bookings.suffolkone.ac.uk)**, **[sip.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/sip.suffolkone.ac.uk)** (VoIP/SIP communication), **[marketplace.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/marketplace.suffolkone.ac.uk)**.

### Infrastructure Resolutions
Historical and current IP resolutions reflect standard enterprise hosting configurations:
* **Cloudflare Anycast CDN**: **[188.114.97.3](https://www.virustotal.com/gui/ip-address/188.114.97.3)**, **[172.67.162.151](https://www.virustotal.com/gui/ip-address/172.67.162.151)**, **[104.21.15.120](https://www.virustotal.com/gui/ip-address/104.21.15.120)** (Provides DDoS protection and web proxying).
* **AWS Cloud Hosting**: **[34.241.9.212](https://www.virustotal.com/gui/ip-address/34.241.9.212)** (EU-West-1 Ireland regional node).
* **Legacy ISP Networks**: **[62.252.194.13](https://www.virustotal.com/gui/ip-address/62.252.194.13)** and **[85.12.76.22](https://www.virustotal.com/gui/ip-address/85.12.76.22)** (Historical routing records).

---

## Target (DOMAIN): [suffolkone.ac.uk](https://www.virustotal.com/gui/domain/suffolkone.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://dashboard.suffolkone.ac.uk/](https://www.virustotal.com/gui/url/746c8fcf5caa5e76f31e0b5d85fd904c52e5f215b34f7f41ebf5453e5ea1ff43) *(Verdict: 1/91 malicious)*
  - [https://www.suffolkone.ac.uk/](https://www.virustotal.com/gui/url/7cf7cc217481b41ead3e8a32022499a869eb5245640b78cbf5f82c3c5fbe6c3c) *(Verdict: 0/92 malicious)*
  - [https://dashboard.suffolkone.ac.uk/](https://www.virustotal.com/gui/url/d7233d77a5363ea5bf30cc3350d1c262715ce8e2c0196da96edea9777d548e83) *(Verdict: 0/98 malicious)*
  - [https://apply.suffolkone.ac.uk/](https://www.virustotal.com/gui/url/6a6e094ef404f445e5fa881334ffc1f16ebb49483bc29a1e85b53f407f62f8ba) *(Verdict: 0/98 malicious)*
  - [http://conor.bryant@suffolkone.ac.uk/](https://www.virustotal.com/gui/url/47bccd997aeb0cde63d58d71cecdaa188a85e0909b35b687a735a0c457adf024) *(Verdict: 0/83 malicious)*
  - [http://suffolkone.ac.uk/](https://www.virustotal.com/gui/url/46437e0bc4d1a048f6371664892588e097b9cca19910aea36ccbc8d229356d63) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [34.241.9.212](https://www.virustotal.com/gui/ip-address/34.241.9.212) *(Date: 2022-03-13)*
  - [188.114.97.3](https://www.virustotal.com/gui/ip-address/188.114.97.3) *(Date: 2022-02-04)*
  - [172.67.162.151](https://www.virustotal.com/gui/ip-address/172.67.162.151) *(Date: 2021-03-11)*
  - [104.21.15.120](https://www.virustotal.com/gui/ip-address/104.21.15.120) *(Date: 2021-03-11)*
  - [62.252.194.13](https://www.virustotal.com/gui/ip-address/62.252.194.13) *(Date: 2019-08-22)*
  - [85.12.76.22](https://www.virustotal.com/gui/ip-address/85.12.76.22) *(Date: 2014-12-04)*
- **Subdomains**:
  - [sp-track.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/sp-track.suffolkone.ac.uk)
  - [vpn.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/vpn.suffolkone.ac.uk)
  - [lrc.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/lrc.suffolkone.ac.uk)
  - [autodiscover.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.suffolkone.ac.uk)
  - [bookings.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/bookings.suffolkone.ac.uk)
  - [git.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/git.suffolkone.ac.uk)
  - [ftp.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/ftp.suffolkone.ac.uk)
  - [sip.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/sip.suffolkone.ac.uk)
  - [marketplace.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/marketplace.suffolkone.ac.uk)
  - [dev.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/dev.suffolkone.ac.uk)
  - [platform-one.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/platform-one.suffolkone.ac.uk)
  - [suffolkone.ac.uk](https://www.virustotal.com/gui/domain/suffolkone.ac.uk)
  - [apply.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/apply.suffolkone.ac.uk)
  - [beauty.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/beauty.suffolkone.ac.uk)
  - [dashboard.suffolkone.ac.uk](https://www.virustotal.com/gui/domain/dashboard.suffolkone.ac.uk)
---