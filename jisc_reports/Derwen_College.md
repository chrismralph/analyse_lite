# GTI Analysis Report
Generated on: 2026-07-31 13:02:00


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Date of Report:** July 31, 2026  
**Target Infrastructure:** [derwen.ac.uk](https://www.virustotal.com/gui/domain/derwen.ac.uk) | [derwencollege.ac.uk](https://www.virustotal.com/gui/domain/derwencollege.ac.uk)  

---

## I. Executive Summary

This Threat Intelligence Executive Risk Report evaluates telemetry and relationship data collected regarding the domains [derwen.ac.uk](https://www.virustotal.com/gui/domain/derwen.ac.uk) and [derwencollege.ac.uk](https://www.virustotal.com/gui/domain/derwencollege.ac.uk). Both root domains represent educational infrastructure affiliated with Derwen College in the United Kingdom.

Analysis of aggregate VirusTotal and Google Threat Intelligence (GTI) data indicates a **NONE / CLEAN** threat verdict across both primary targets:
* **[derwen.ac.uk](https://www.virustotal.com/gui/domain/derwen.ac.uk)**: Flagged by **0 out of 91** security vendors. Assessment verdict is **UNDETECTED**.
* **[derwencollege.ac.uk](https://www.virustotal.com/gui/domain/derwencollege.ac.uk)**: Flagged by **0 out of 91** security vendors. Assessment verdict is **UNDETECTED**.

All associated HTTP/HTTPS communications—including [https://www.derwen.ac.uk/](https://www.virustotal.com/gui/url/cd910e45bf421836f6129bc517a7b39d1ba4e32a5713f162d5ca6ed9147b0d73), [https://derwen.ac.uk/](https://www.virustotal.com/gui/url/4a05d822b99feada98b76a389bdf58b5de40a341b752bfe97d364bd2b7151f98), [http://www.derwen.ac.uk/](https://www.virustotal.com/gui/url/198d9a814cdeb61bc472603f2d224833a2186ae08624871b14323e0294bc38ae), [http://derwen.ac.uk/](https://www.virustotal.com/gui/url/bd19729604f3ff4349f69669d2ed736554f1f656868dc238a160240d9cd950e3), and [http://derwen.ac.uk/hello](https://www.virustotal.com/gui/url/f4d1d56545ffcb7f0c4bfccac759711af6e7d84b756d50af53435fc4862facfe)—exhibit zero security vendor flags across multi-engine scans.

While no active malware, command-and-control (C2) activity, or ongoing compromise was identified in this evaluation, the presence of public-facing remote access endpoints (e.g., Remote Desktop and Extranet subdomains) warrants proactive defense controls to prevent external brute-forcing, credential stuffing, or domain spoofing.

---

## II. Threat Actors and Campaigns

Based on current multi-engine intelligence scans and global threat repository cross-referencing:

* **Attributed Threat Actors:** **None Identified**. There is no intelligence linking [derwen.ac.uk](https://www.virustotal.com/gui/domain/derwen.ac.uk) or [derwencollege.ac.uk](https://www.virustotal.com/gui/domain/derwencollege.ac.uk) to active Advanced Persistent Threat (APT) groups or cybercrime threat actors.
* **Active Campaigns:** **None Identified**. No ongoing phishing campaigns, watering-hole attacks, or malware distribution mechanisms were observed utilizing these domains or associated IP infrastructure.

*Risk Note on Academic Sector Targeting:* Although no explicit threat campaigns target these specific endpoints in the current telemetry, the academic sector remains a frequent target for initial access brokers (IABs) and ransomware affiliates seeking vulnerable remote access interfaces (such as [remote.derwen.ac.uk](https://www.virustotal.com/gui/domain/remote.derwen.ac.uk) or [extranet.derwen.ac.uk](https://www.virustotal.com/gui/domain/extranet.derwen.ac.uk)).

---

## III. Actionable Summary

### 1. Prioritized Remediation & Hardening Steps

1. **Remote Access Interface Protection**: Enforce strict Multi-Factor Authentication (MFA) and IP whitelisting for infrastructure supporting [remote.derwen.ac.uk](https://www.virustotal.com/gui/domain/remote.derwen.ac.uk), [extranet.derwen.ac.uk](https://www.virustotal.com/gui/domain/extranet.derwen.ac.uk), and [rd.derwen.ac.uk](https://www.virustotal.com/gui/domain/rd.derwen.ac.uk).
2. **Web Application Firewall (WAF) & Content Security**: Ensure web filtering appliances referenced in subdomains (such as [smoothwallpurples5.derwen.ac.uk](https://www.virustotal.com/gui/domain/smoothwallpurples5.derwen.ac.uk)) are fully patched and isolated from standard public access.
3. **Email Security Posture**: Validate strict SPF, DKIM, and DMARC enforcement policies on mail exchangers linked to [mail.derwen.ac.uk](https://www.virustotal.com/gui/domain/mail.derwen.ac.uk) to prevent domain spoofing.

---

### 2. Threat Hunting YARA Rules

To defend against unauthorized branding theft, domain impersonation, or malicious HTML credential-harvesting kits mimicking these assets, the following proactive YARA rules are recommended for deployment in network and email inspection pipelines:

```yara
rule Impersonation_Derwen_Academic_Brand {
    meta:
        description = "Detects suspicious HTML/JS artifacts attempting to spoof Derwen College infrastructure"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $domain1 = "derwen.ac.uk" ascii wide nocase
        $domain2 = "derwencollege.ac.uk" ascii wide nocase
        $login1 = "login" ascii wide nocase
        $login2 = "password" ascii wide nocase
        $login3 = "auth" ascii wide nocase
    condition:
        any of ($domain*) and 2 of ($login*)
}
```

```yara
rule Hunt_Derwen_Remote_Access_Spoofing {
    meta:
        description = "Identifies potential phishing templates referencing remote access subdomains"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $sub1 = "remote.derwen.ac.uk" ascii wide nocase
        $sub2 = "extranet.derwen.ac.uk" ascii wide nocase
        $sub3 = "rd.derwen.ac.uk" ascii wide nocase
    condition:
        any of them
}
```

---

### 3. Network Monitoring & Infrastructure Candidates

Although no IP address or domain is currently flagged as malicious (**0/91 engine detections**), historical IP resolution assets should be placed under routine egress and ingress logging to detect anomalous traffic shifts:

#### Monitored Domains:
* [derwen.ac.uk](https://www.virustotal.com/gui/domain/derwen.ac.uk)
* [derwencollege.ac.uk](https://www.virustotal.com/gui/domain/derwencollege.ac.uk)

#### Monitored IP Historical Infrastructure:
* [139.162.214.227](https://www.virustotal.com/gui/ip-address/139.162.214.227) *(Linode Resolution - 2024-06-18)*
* [185.42.222.211](https://www.virustotal.com/gui/ip-address/185.42.222.211) *(Historical - 2022-06-06)*
* [185.182.88.75](https://www.virustotal.com/gui/ip-address/185.182.88.75) *(Historical - 2020-11-23)*
* [172.67.144.129](https://www.virustotal.com/gui/ip-address/172.67.144.129) *(Cloudflare CDN - 2020-08-04)*
* [104.24.113.98](https://www.virustotal.com/gui/ip-address/104.24.113.98) *(Cloudflare CDN - 2019-12-06)*
* [104.24.112.98](https://www.virustotal.com/gui/ip-address/104.24.112.98) *(Cloudflare CDN - 2019-12-06)*
* [192.124.249.13](https://www.virustotal.com/gui/ip-address/192.124.249.13) *(Sucuri WAF - 2018-06-29)*
* [162.13.203.176](https://www.virustotal.com/gui/ip-address/162.13.203.176) *(Shared Historical Resolution for both primary domains)*
* [87.237.60.65](https://www.virustotal.com/gui/ip-address/87.237.60.65) *(Legacy Resolution - 2015-08-07)*

---

## IV. Key Threats Identified

Threat analysis categorizes all findings based on threat severity derived from security vendor consensus and operational exposure analysis:

### 1. Critical Severity Threats
* **None Identified**. Zero malicious payloads, ransomware, or active exploit attempts observed.

### 2. High Severity Threats
* **None Identified**. No active Command-and-Control (C2) communication detected across target domains.

### 3. Medium Severity Threats
* **Operational Exposure / Attack Surface Risk**: Publicly accessible subdomains managing organizational communications and remote access:
  * [remote.derwen.ac.uk](https://www.virustotal.com/gui/domain/remote.derwen.ac.uk)
  * [extranet.derwen.ac.uk](https://www.virustotal.com/gui/domain/extranet.derwen.ac.uk)
  * [rd.derwen.ac.uk](https://www.virustotal.com/gui/domain/rd.derwen.ac.uk)
  * [mail.derwen.ac.uk](https://www.virustotal.com/gui/domain/mail.derwen.ac.uk)

### 4. Low / Informational Severity Threats
* **Legacy Domain Routing**: The secondary domain [derwencollege.ac.uk](https://www.virustotal.com/gui/domain/derwencollege.ac.uk) historically resolved to IP [162.13.203.176](https://www.virustotal.com/gui/ip-address/162.13.203.176), shared with [derwen.ac.uk](https://www.virustotal.com/gui/domain/derwen.ac.uk). Ensure alias domains continuously maintain security alignment with primary site controls.

---

## V. Undetected/Benign Observations

A thorough investigation of undetected artifacts reveals standard, legitimate educational IT operations.

### 1. Domain & Subdomain Structure Assessment

* **Primary Academic Domain:** [derwen.ac.uk](https://www.virustotal.com/gui/domain/derwen.ac.uk)
  * Serves as the primary public domain. All evaluated URLs, including [https://www.derwen.ac.uk/](https://www.virustotal.com/gui/url/cd910e45bf421836f6129bc517a7b39d1ba4e32a5713f162d5ca6ed9147b0d73), [https://derwen.ac.uk/](https://www.virustotal.com/gui/url/4a05d822b99feada98b76a389bdf58b5de40a341b752bfe97d364bd2b7151f98), [http://www.derwen.ac.uk/](https://www.virustotal.com/gui/url/198d9a814cdeb61bc472603f2d224833a2186ae08624871b14323e0294bc38ae), [http://derwen.ac.uk/](https://www.virustotal.com/gui/url/bd19729604f3ff4349f69669d2ed736554f1f656868dc238a160240d9cd950e3), and [http://derwen.ac.uk/hello](https://www.virustotal.com/gui/url/f4d1d56545ffcb7f0c4bfccac759711af6e7d84b756d50af53435fc4862facfe), confirm benign operations with zero vendor detections (0/92 to 0/95 ratings).
  * **Discovered Subdomains:**
    * [www.derwen.ac.uk](https://www.virustotal.com/gui/domain/www.derwen.ac.uk): Main web server endpoint.
    * [charity.derwen.ac.uk](https://www.virustotal.com/gui/domain/charity.derwen.ac.uk): Dedicated charitable initiative sub-domain.
    * [smoothwallpurples5.derwen.ac.uk](https://www.virustotal.com/gui/domain/smoothwallpurples5.derwen.ac.uk): Web filtering/security appliance integration endpoint (Smoothwall).
    * [beetv.derwen.ac.uk](https://www.virustotal.com/gui/domain/beetv.derwen.ac.uk): Internal or public media broadcast platform.
    * [mail.derwen.ac.uk](https://www.virustotal.com/gui/domain/mail.derwen.ac.uk): Organizational mail server endpoint.
    * [rd.derwen.ac.uk](https://www.virustotal.com/gui/domain/rd.derwen.ac.uk), [extranet.derwen.ac.uk](https://www.virustotal.com/gui/domain/extranet.derwen.ac.uk), [remote.derwen.ac.uk](https://www.virustotal.com/gui/domain/remote.derwen.ac.uk): Remote Access and Desktop Gateway portals.

* **Secondary Domain:** [derwencollege.ac.uk](https://www.virustotal.com/gui/domain/derwencollege.ac.uk)
  * Secondary branding/alias domain with zero security flags (0/91 engines).
  * **Discovered Subdomains:**
    * [link.derwencollege.ac.uk](https://www.virustotal.com/gui/domain/link.derwencollege.ac.uk): Redirection or portal link service.

### 2. Infrastructure Evolution & Historical DNS Shifts

Historical DNS records reveal standard web infrastructure migration over time:
1. **Cloudflare Integration (2019–2020):** DNS resolutions to Cloudflare infrastructure via [104.24.112.98](https://www.virustotal.com/gui/ip-address/104.24.112.98), [104.24.113.98](https://www.virustotal.com/gui/ip-address/104.24.113.98), and [172.67.144.129](https://www.virustotal.com/gui/ip-address/172.67.144.129) indicate historical use of Cloudflare CDN/DDoS protection services.
2. **Sucuri Security WAF (2018):** Historical resolution to [192.124.249.13](https://www.virustotal.com/gui/ip-address/192.124.249.13) highlights web application firewall usage.
3. **Linode Cloud Services (2024):** Modern hosting resolutions point to [139.162.214.227](https://www.virustotal.com/gui/ip-address/139.162.214.227), reflecting cloud hosting deployments.

### Conclusion
The target domains demonstrate a healthy operational posture with no evidence of compromise or malicious correlation. Continued vigilance around remote access endpoints and routine auditing of subdomains remains the primary security requirement.

---

## Target (DOMAIN): [derwen.ac.uk](https://www.virustotal.com/gui/domain/derwen.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.derwen.ac.uk/](https://www.virustotal.com/gui/url/cd910e45bf421836f6129bc517a7b39d1ba4e32a5713f162d5ca6ed9147b0d73) *(Verdict: 0/92 malicious)*
  - [https://derwen.ac.uk/](https://www.virustotal.com/gui/url/4a05d822b99feada98b76a389bdf58b5de40a341b752bfe97d364bd2b7151f98) *(Verdict: 0/93 malicious)*
  - [http://www.derwen.ac.uk/](https://www.virustotal.com/gui/url/198d9a814cdeb61bc472603f2d224833a2186ae08624871b14323e0294bc38ae) *(Verdict: 0/92 malicious)*
  - [http://derwen.ac.uk/](https://www.virustotal.com/gui/url/bd19729604f3ff4349f69669d2ed736554f1f656868dc238a160240d9cd950e3) *(Verdict: 0/93 malicious)*
  - [http://derwen.ac.uk/hello](https://www.virustotal.com/gui/url/f4d1d56545ffcb7f0c4bfccac759711af6e7d84b756d50af53435fc4862facfe) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [139.162.214.227](https://www.virustotal.com/gui/ip-address/139.162.214.227) *(Date: 2024-06-18)*
  - [185.42.222.211](https://www.virustotal.com/gui/ip-address/185.42.222.211) *(Date: 2022-06-06)*
  - [185.182.88.75](https://www.virustotal.com/gui/ip-address/185.182.88.75) *(Date: 2020-11-23)*
  - [172.67.144.129](https://www.virustotal.com/gui/ip-address/172.67.144.129) *(Date: 2020-08-04)*
  - [104.24.113.98](https://www.virustotal.com/gui/ip-address/104.24.113.98) *(Date: 2019-12-06)*
  - [104.24.112.98](https://www.virustotal.com/gui/ip-address/104.24.112.98) *(Date: 2019-12-06)*
  - [192.124.249.13](https://www.virustotal.com/gui/ip-address/192.124.249.13) *(Date: 2018-06-29)*
  - [162.13.203.176](https://www.virustotal.com/gui/ip-address/162.13.203.176) *(Date: 2016-12-16)*
  - [87.237.60.65](https://www.virustotal.com/gui/ip-address/87.237.60.65) *(Date: 2015-08-07)*
- **Subdomains**:
  - [derwen.ac.uk](https://www.virustotal.com/gui/domain/derwen.ac.uk)
  - [charity.derwen.ac.uk](https://www.virustotal.com/gui/domain/charity.derwen.ac.uk)
  - [smoothwallpurples5.derwen.ac.uk](https://www.virustotal.com/gui/domain/smoothwallpurples5.derwen.ac.uk)
  - [beetv.derwen.ac.uk](https://www.virustotal.com/gui/domain/beetv.derwen.ac.uk)
  - [mail.derwen.ac.uk](https://www.virustotal.com/gui/domain/mail.derwen.ac.uk)
  - [rd.derwen.ac.uk](https://www.virustotal.com/gui/domain/rd.derwen.ac.uk)
  - [extranet.derwen.ac.uk](https://www.virustotal.com/gui/domain/extranet.derwen.ac.uk)
  - [remote.derwen.ac.uk](https://www.virustotal.com/gui/domain/remote.derwen.ac.uk)
  - [www.derwen.ac.uk](https://www.virustotal.com/gui/domain/www.derwen.ac.uk)
---
## Target (DOMAIN): [derwencollege.ac.uk](https://www.virustotal.com/gui/domain/derwencollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [162.13.203.176](https://www.virustotal.com/gui/ip-address/162.13.203.176) *(Date: 2018-02-11)*
- **Subdomains**:
  - [link.derwencollege.ac.uk](https://www.virustotal.com/gui/domain/link.derwencollege.ac.uk)
---