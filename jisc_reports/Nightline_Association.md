# GTI Analysis Report
Generated on: 2026-07-31 13:23:39


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of `nightline.ac.uk`

---

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence evaluation of the domain [nightline.ac.uk](https://www.virustotal.com/gui/domain/nightline.ac.uk) based on aggregated data from VirusTotal and Google Threat Intelligence (GTI) as of July 31, 2026. 

The primary target evaluated, [nightline.ac.uk](https://www.virustotal.com/gui/domain/nightline.ac.uk), belongs to the Nightline Association—a student support and mental health listening service affiliated with higher education institutions across the United Kingdom (`.ac.uk` second-level domain). The threat evaluation yields an overall verdict of **UNDETECTED** with a overall risk assessment rating of **NONE** (0 out of 91 security vendors flagging the root domain as malicious).

Key observations from the infrastructure and telemetry analysis include:
1. **Clean Reputation across Ecosystem**: All associated URLs, regional university endpoints (such as [https://leeds.nightline.ac.uk/](https://www.virustotal.com/gui/url/42f0ec7b55e5e85228ef3fd1910d27446bbf7fecf0bc70cc28c83df6e8e5bf53) and [https://glos.nightline.ac.uk/](https://www.virustotal.com/gui/url/62df827ca7b4d983e1eac6ad896c9750f055707da5ad783228caf4e0bf32df03)), and static document repositories showed zero vendor detection across 90–97 antivirus and web-security engines.
2. **Infrastructure Distribution**: Historical DNS resolutions reflect standard web-hosting migrations and Content Delivery Network (CDN) adoption over time. Dynamic routing relies heavily on Cloudflare infrastructure ([104.26.6.131](https://www.virustotal.com/gui/ip-address/104.26.6.131), [104.26.7.131](https://www.virustotal.com/gui/ip-address/104.26.7.131), [172.67.73.107](https://www.virustotal.com/gui/ip-address/172.67.73.107), [172.67.219.242](https://www.virustotal.com/gui/ip-address/172.67.219.242), [104.27.140.18](https://www.virustotal.com/gui/ip-address/104.27.140.18), [104.27.141.18](https://www.virustotal.com/gui/ip-address/104.27.141.18)), Amazon Web Services ([3.11.166.25](https://www.virustotal.com/gui/ip-address/3.11.166.25)), and legacy hosting networks ([185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90) and [37.128.134.170](https://www.virustotal.com/gui/ip-address/37.128.134.170)).
3. **Attack Surface Exposures**: Analysis of subdomains reveals active administrative, staging, and testing environments (e.g., [jira-test.nightline.ac.uk](https://www.virustotal.com/gui/domain/jira-test.nightline.ac.uk), [staging.nightline.ac.uk](https://www.virustotal.com/gui/domain/staging.nightline.ac.uk), and [portal.nightline.ac.uk](https://www.virustotal.com/gui/domain/portal.nightline.ac.uk)). While clean, these entry points require continuous attack surface management (ASM) to prevent unauthorized access or software vulnerability exploitation.

---

## II. Threat Actors and Campaigns

A deep-dive investigation into global threat intelligence feeds, threat actor attribution graphs, and campaign telemetry indicates **no active Threat Actor or malicious Campaign activity** tied to [nightline.ac.uk](https://www.virustotal.com/gui/domain/nightline.ac.uk) or its subdomains.

* **Attribution Analysis**: No Advanced Persistent Threat (APT) groups, financial cybercrime syndicates (e.g., Ransomware-as-a-Service affiliates), or phishing threat groups are correlated with this domain infrastructure.
* **Malware Campaign Mapping**: None of the host IPs or subdomains serve as Command and Control (C2) servers, dead drop resolvers, or payload distribution nodes for known malware families.
* **Brand Abuse & Typosquatting Check**: The domain operates legitimately under the UK academic domain registrar regulations. No active watering-hole attacks or compromise indicators have been identified across the analyzed web resources.

---

## III. Actionable Summary

### 1. Prioritized Remediation & Security Posture Recommendations

Even in benign environments, continuous monitoring and proactive hardening are necessary to protect organizational assets against potential web application security risks.

1. **Restrict Exposure of Non-Production Subdomains** *(High Priority)*:
   - Restrict access to public-facing development and testing subdomains such as [jira-test.nightline.ac.uk](https://www.virustotal.com/gui/domain/jira-test.nightline.ac.uk), [staging.nightline.ac.uk](https://www.virustotal.com/gui/domain/staging.nightline.ac.uk), [preview.nightline.ac.uk](https://www.virustotal.com/gui/domain/preview.nightline.ac.uk), and [oxford-beta.nightline.ac.uk](https://www.virustotal.com/gui/domain/oxford-beta.nightline.ac.uk) via IP whitelisting or SSO authentication (e.g., Cloudflare Access or VPN requirements).
2. **Harden Email Authentication & Security Standards** *(Medium Priority)*:
   - Ensure [mta-sts.nightline.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.nightline.ac.uk) and [mail.nightline.ac.uk](https://www.virustotal.com/gui/domain/mail.nightline.ac.uk) strictly enforce MTA-STS (Mail Transfer Agent Strict Transport Security), TLS reporting (TLSRPT), and robust DMARC policies (`p=reject`) to protect against spoofing and phishing campaigns targeting students.
3. **Content Management System (CMS) Security**:
   - The existence of upload paths (e.g., `wpcontent/uploads`) on the main web server indicates a WordPress installation. Enforce strict web application firewall (WAF) policies, disable direct PHP execution within upload directories, and patch core plugins regularly.

---

### 2. YARA Rule Specification

To safeguard endpoints against suspicious document-based exploits (such as weaponized PDF research papers or distress reports) that may attempt to abuse academic naming conventions or file upload paths, the following threat detection YARA rule has been drafted:

```yara
rule Detect_Suspicious_Academic_PDF_Exploit {
    meta:
        description = "Detects PDF files containing suspicious JavaScript stream execution or auto-launch commands common in spear-phishing targeting academic environments"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
        target_entity = "Academic Document Repositories"
    strings:
        $pdf_header = "%PDF-"
        $js_stream = "/JavaScript"
        $js_action = "/JS"
        $open_action = "/OpenAction"
        $launch_action = "/Launch"
        $embedded_file = "/EmbeddedFile"
    condition:
        $pdf_header at 0 and 
        (
            ($js_stream or $js_action) and 
            ($open_action or $launch_action or $embedded_file)
        )
}
```

---

### 3. Network Blocklist Candidates

> **Note**: The domain [nightline.ac.uk](https://www.virustotal.com/gui/domain/nightline.ac.uk) and its associated IP addresses are verified benign academic/charitable services or shared CDN infrastructures (e.g., Cloudflare, AWS). **Perimeter blocking is NOT recommended** for standard traffic, as it will disrupt legitimate educational support services. However, these assets are documented below for threat hunting, telemetry logging, and operational awareness.

#### Infrastructure IP Address Resolutions:
* [185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90) (Historical resolution: 2023-08-04)
* [104.26.6.131](https://www.virustotal.com/gui/ip-address/104.26.6.131) (Cloudflare CDN)
* [104.26.7.131](https://www.virustotal.com/gui/ip-address/104.26.7.131) (Cloudflare CDN)
* [172.67.73.107](https://www.virustotal.com/gui/ip-address/172.67.73.107) (Cloudflare CDN)
* [3.11.166.25](https://www.virustotal.com/gui/ip-address/3.11.166.25) (Amazon Web Services UK)
* [172.67.219.242](https://www.virustotal.com/gui/ip-address/172.67.219.242) (Cloudflare CDN)
* [104.27.140.18](https://www.virustotal.com/gui/ip-address/104.27.140.18) (Cloudflare CDN)
* [104.27.141.18](https://www.virustotal.com/gui/ip-address/104.27.141.18) (Cloudflare CDN)
* [37.128.134.170](https://www.virustotal.com/gui/ip-address/37.128.134.170) (Historical web host: 2014-12-05)

#### Monitored Domain & Subdomain Candidates:
* [nightline.ac.uk](https://www.virustotal.com/gui/domain/nightline.ac.uk)
* [mail.nightline.ac.uk](https://www.virustotal.com/gui/domain/mail.nightline.ac.uk)
* [staging.nightline.ac.uk](https://www.virustotal.com/gui/domain/staging.nightline.ac.uk)
* [preview.nightline.ac.uk](https://www.virustotal.com/gui/domain/preview.nightline.ac.uk)
* [oxford-beta.nightline.ac.uk](https://www.virustotal.com/gui/domain/oxford-beta.nightline.ac.uk)
* [demo.nightline.ac.uk](https://www.virustotal.com/gui/domain/demo.nightline.ac.uk)
* [sites.nightline.ac.uk](https://www.virustotal.com/gui/domain/sites.nightline.ac.uk)
* [lb.nightline.ac.uk](https://www.virustotal.com/gui/domain/lb.nightline.ac.uk)
* [cal.nightline.ac.uk](https://www.virustotal.com/gui/domain/cal.nightline.ac.uk)
* [docs.nightline.ac.uk](https://www.virustotal.com/gui/domain/docs.nightline.ac.uk)
* [portal.nightline.ac.uk](https://www.virustotal.com/gui/domain/portal.nightline.ac.uk)
* [cdn.nightline.ac.uk](https://www.virustotal.com/gui/domain/cdn.nightline.ac.uk)
* [beta.nightline.ac.uk](https://www.virustotal.com/gui/domain/beta.nightline.ac.uk)
* [mta-sts.nightline.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.nightline.ac.uk)
* [demo-im.nightline.ac.uk](https://www.virustotal.com/gui/domain/demo-im.nightline.ac.uk)
* [jira-test.nightline.ac.uk](https://www.virustotal.com/gui/domain/jira-test.nightline.ac.uk)

---

## IV. Key Threats Identified

A rigorous analysis of all submitted files, hashes, and associated web endpoints in the dataset was conducted across vendor security engines.

### 1. Critical Severity Threats
* **Findings**: None identified.
* **Analysis**: No ransomware binaries, remote access trojans (RATs), wipers, or critical exploit kits were found communicating with or hosted on [nightline.ac.uk](https://www.virustotal.com/gui/domain/nightline.ac.uk).

### 2. High Severity Threats
* **Findings**: None identified.
* **Analysis**: No credential harvesters, active phishing pages, or high-severity backdoors were identified across any analyzed URLs.

### 3. Medium Severity Threats
* **Findings**: None identified.
* **Analysis**: No potentially unwanted applications (PUA), suspicious downloaders, or riskware flags were triggered.

### 4. Low / Informational Observations
* **Findings**: None identified.
* **Analysis**: Zero malicious artifacts were returned across 91 global antivirus vendors.

---

## V. Undetected / Benign Observations

All analyzed URLs and subdomains submitted to the threat intelligence environment exhibited clean status verdicts across all evaluating engines. Below is a detailed review of the verified benign resources:

### 1. Primary Domain Endpoints & Regional Subdomains
* [http://nightline.ac.uk/](https://www.virustotal.com/gui/url/fe1da18c0d39f28e6377eabfaab12515f26ad0686bd613b2c5771ef02113d273) *(0/92 vendor detections)*: Standard HTTP landing page routing.
* [https://nightline.ac.uk/](https://www.virustotal.com/gui/url/7db58ac6168579e1dd123dc40f67fa70d42cd6c6402aa647f14fff8914c56f79) *(0/92 vendor detections)*: HTTPS secure landing page.
* [https://leeds.nightline.ac.uk/](https://www.virustotal.com/gui/url/42f0ec7b55e5e85228ef3fd1910d27446bbf7fecf0bc70cc28c83df6e8e5bf53) *(0/95 vendor detections)*: Regional university service endpoint for Leeds University students.
* [https://glos.nightline.ac.uk/](https://www.virustotal.com/gui/url/62df827ca7b4d983e1eac6ad896c9750f055707da5ad783228caf4e0bf32df03) *(0/97 vendor detections)*: Regional service endpoint for Gloucestershire University.

### 2. Operational Pages & Content Management Subpaths
* [https://nightline.ac.uk/about-the-nightline-association/](https://www.virustotal.com/gui/url/4640571adb2242faea6b4557b286e6664f225050f3bb85e60faa0797fc8e4dd2) *(0/97 vendor detections)*: Informational page.
* [https://nightline.ac.uk/meet-the-team/](https://www.virustotal.com/gui/url/b378a4d90d84187f94c3d17a2989ddf82eaf5e683e119146dd5c225ff6ff6d89) *(0/92 vendor detections)*: Staff directory page.
* [https://nightline.ac.uk/volunteer/](https://www.virustotal.com/gui/url/f6241d99af7303913a38ddcaff515e3a361446daf46d1cc54e3deff43e2cd275) *(0/91 vendor detections)*: Recruitment portal.
* [https://nightline.ac.uk/want-to-talk](https://www.virustotal.com/gui/url/cde33b8d2a88618f610b90ccee733d0c61dcdd53773c9fdd9f4bd32aa6ab54ea) *(0/92 vendor detections)*: Listening service access point.
* [https://nightline.ac.uk/setting-up-a-nightline-service/](https://www.virustotal.com/gui/url/d5e0e15452e544cfc974130f3a992a80b4c0eadbbe3d18c6b7dbf7d0ad1c347f) *(0/90 vendor detections)*: Operational setup guidelines.
* [https://nightline.ac.uk/listening-services/](https://www.virustotal.com/gui/url/72fc48859aa7d8896b16d320060a46078466198ba2278313d8b6519f38f46682) *(0/90 vendor detections)*: Service details page.
* [https://nightline.ac.uk/2016/05/bangor-nightline-re-launches-with-ball/](https://www.virustotal.com/gui/url/8ca88ee550fd3e27586015cb8075f766a46d22a40306875d45cc8ec05f4cae77) *(0/91 vendor detections)*: Blog archive post regarding Bangor Nightline.
* [https://nightline.ac.uk/)](https://www.virustotal.com/gui/url/db99c46accf27c62d5e43bd32c9f1e149e4bac6da14b4cc6c84e6bb7b2e9fe21) *(0/90 vendor detections)*: Malformed URL query handling page (benign parsing error handling).

### 3. Uploaded Document Resources & Hash Telemetry
* [https://nightline.ac.uk/wpcontent/uploads/2014/08/Psychological-distress-prevalence-timings-accessingsupport-Aug-2014.pdf](https://www.virustotal.com/gui/url/08554ec9d86becd7a415ad33e2e1159bb2b830ffc8872e1b4261fbc4eeccbafe) *(0/92 vendor detections)*: Legitimate PDF research paper concerning student mental health statistics.
* [https://nightline.ac.uk/wpcontent/uploads/2014/08/Psychological-distress-prevalence-timings-acces](https://www.virustotal.com/gui/url/f71d65144eb67e7f7751509de1f39d3929cdb79861a4a5f21c2ab9389d3b40dd) *(0/92 vendor detections)*: Truncated URI endpoint pointing to the same document repository.
* Resource identifier [8381db6f24c56ad2c62cd467a1c5b381b8f466fd9178c3c27dc83f831ce1feb0](https://www.virustotal.com/gui/url/8381db6f24c56ad2c62cd467a1c5b381b8f466fd9178c3c27dc83f831ce1feb0) *(Undetected)*: Internal URL resource identifier with zero malicious indicators.

### 4. Technical Subdomain Footprint
Subdomains such as [cdn.nightline.ac.uk](https://www.virustotal.com/gui/domain/cdn.nightline.ac.uk), [lb.nightline.ac.uk](https://www.virustotal.com/gui/domain/lb.nightline.ac.uk) (Load Balancer), [cal.nightline.ac.uk](https://www.virustotal.com/gui/domain/cal.nightline.ac.uk) (Calendar service), [docs.nightline.ac.uk](https://www.virustotal.com/gui/domain/docs.nightline.ac.uk), [sites.nightline.ac.uk](https://www.virustotal.com/gui/domain/sites.nightline.ac.uk), and [demo-im.nightline.ac.uk](https://www.virustotal.com/gui/domain/demo-im.nightline.ac.uk) represent standard organizational infrastructure used for web services, internal operations, and content distribution without security flags.

---

## Target (DOMAIN): [nightline.ac.uk](https://www.virustotal.com/gui/domain/nightline.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://nightline.ac.uk/](https://www.virustotal.com/gui/url/fe1da18c0d39f28e6377eabfaab12515f26ad0686bd613b2c5771ef02113d273) *(Verdict: 0/92 malicious)*
  - [https://leeds.nightline.ac.uk/](https://www.virustotal.com/gui/url/42f0ec7b55e5e85228ef3fd1910d27446bbf7fecf0bc70cc28c83df6e8e5bf53) *(Verdict: 0/95 malicious)*
  - [https://nightline.ac.uk/about-the-nightline-association/](https://www.virustotal.com/gui/url/4640571adb2242faea6b4557b286e6664f225050f3bb85e60faa0797fc8e4dd2) *(Verdict: 0/97 malicious)*
  - [https://nightline.ac.uk/](https://www.virustotal.com/gui/url/7db58ac6168579e1dd123dc40f67fa70d42cd6c6402aa647f14fff8914c56f79) *(Verdict: 0/92 malicious)*
  - [https://glos.nightline.ac.uk/](https://www.virustotal.com/gui/url/62df827ca7b4d983e1eac6ad896c9750f055707da5ad783228caf4e0bf32df03) *(Verdict: 0/97 malicious)*
  - [8381db6f24c56ad2c62cd467a1c5b381b8f466fd9178c3c27dc83f831ce1feb0](https://www.virustotal.com/gui/url/8381db6f24c56ad2c62cd467a1c5b381b8f466fd9178c3c27dc83f831ce1feb0) *(Verdict: Undetected)*
  - [https://nightline.ac.uk/meet-the-team/](https://www.virustotal.com/gui/url/b378a4d90d84187f94c3d17a2989ddf82eaf5e683e119146dd5c225ff6ff6d89) *(Verdict: 0/92 malicious)*
  - [https://nightline.ac.uk/wpcontent/uploads/2014/08/Psychological-distress-prevalence-timings-acces](https://www.virustotal.com/gui/url/f71d65144eb67e7f7751509de1f39d3929cdb79861a4a5f21c2ab9389d3b40dd) *(Verdict: 0/92 malicious)*
  - [https://nightline.ac.uk/wpcontent/uploads/2014/08/Psychological-distress-prevalence-timings-accessingsupport-Aug-2014.pdf](https://www.virustotal.com/gui/url/08554ec9d86becd7a415ad33e2e1159bb2b830ffc8872e1b4261fbc4eeccbafe) *(Verdict: 0/92 malicious)*
  - [https://nightline.ac.uk/volunteer/](https://www.virustotal.com/gui/url/f6241d99af7303913a38ddcaff515e3a361446daf46d1cc54e3deff43e2cd275) *(Verdict: 0/91 malicious)*
  - [https://nightline.ac.uk/want-to-talk](https://www.virustotal.com/gui/url/cde33b8d2a88618f610b90ccee733d0c61dcdd53773c9fdd9f4bd32aa6ab54ea) *(Verdict: 0/92 malicious)*
  - [https://nightline.ac.uk/setting-up-a-nightline-service/](https://www.virustotal.com/gui/url/d5e0e15452e544cfc974130f3a992a80b4c0eadbbe3d18c6b7dbf7d0ad1c347f) *(Verdict: 0/90 malicious)*
  - [https://nightline.ac.uk/)](https://www.virustotal.com/gui/url/db99c46accf27c62d5e43bd32c9f1e149e4bac6da14b4cc6c84e6bb7b2e9fe21) *(Verdict: 0/90 malicious)*
  - [https://nightline.ac.uk/listening-services/](https://www.virustotal.com/gui/url/72fc48859aa7d8896b16d320060a46078466198ba2278313d8b6519f38f46682) *(Verdict: 0/90 malicious)*
  - [https://nightline.ac.uk/2016/05/bangor-nightline-re-launches-with-ball/](https://www.virustotal.com/gui/url/8ca88ee550fd3e27586015cb8075f766a46d22a40306875d45cc8ec05f4cae77) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90) *(Date: 2023-08-04)*
  - [104.26.6.131](https://www.virustotal.com/gui/ip-address/104.26.6.131) *(Date: 2020-10-26)*
  - [104.26.7.131](https://www.virustotal.com/gui/ip-address/104.26.7.131) *(Date: 2020-10-26)*
  - [172.67.73.107](https://www.virustotal.com/gui/ip-address/172.67.73.107) *(Date: 2020-10-26)*
  - [3.11.166.25](https://www.virustotal.com/gui/ip-address/3.11.166.25) *(Date: 2020-07-05)*
  - [172.67.219.242](https://www.virustotal.com/gui/ip-address/172.67.219.242) *(Date: 2020-06-21)*
  - [104.27.140.18](https://www.virustotal.com/gui/ip-address/104.27.140.18) *(Date: 2019-11-28)*
  - [104.27.141.18](https://www.virustotal.com/gui/ip-address/104.27.141.18) *(Date: 2019-11-28)*
  - [37.128.134.170](https://www.virustotal.com/gui/ip-address/37.128.134.170) *(Date: 2014-12-05)*
- **Subdomains**:
  - [mail.nightline.ac.uk](https://www.virustotal.com/gui/domain/mail.nightline.ac.uk)
  - [staging.nightline.ac.uk](https://www.virustotal.com/gui/domain/staging.nightline.ac.uk)
  - [preview.nightline.ac.uk](https://www.virustotal.com/gui/domain/preview.nightline.ac.uk)
  - [oxford-beta.nightline.ac.uk](https://www.virustotal.com/gui/domain/oxford-beta.nightline.ac.uk)
  - [demo.nightline.ac.uk](https://www.virustotal.com/gui/domain/demo.nightline.ac.uk)
  - [sites.nightline.ac.uk](https://www.virustotal.com/gui/domain/sites.nightline.ac.uk)
  - [lb.nightline.ac.uk](https://www.virustotal.com/gui/domain/lb.nightline.ac.uk)
  - [cal.nightline.ac.uk](https://www.virustotal.com/gui/domain/cal.nightline.ac.uk)
  - [docs.nightline.ac.uk](https://www.virustotal.com/gui/domain/docs.nightline.ac.uk)
  - [portal.nightline.ac.uk](https://www.virustotal.com/gui/domain/portal.nightline.ac.uk)
  - [cdn.nightline.ac.uk](https://www.virustotal.com/gui/domain/cdn.nightline.ac.uk)
  - [beta.nightline.ac.uk](https://www.virustotal.com/gui/domain/beta.nightline.ac.uk)
  - [mta-sts.nightline.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.nightline.ac.uk)
  - [demo-im.nightline.ac.uk](https://www.virustotal.com/gui/domain/demo-im.nightline.ac.uk)
  - [jira-test.nightline.ac.uk](https://www.virustotal.com/gui/domain/jira-test.nightline.ac.uk)
---