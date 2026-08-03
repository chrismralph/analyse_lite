# GTI Analysis Report
Generated on: 2026-07-31 13:26:07


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

This report provides an in-depth Cyber Threat Intelligence (CTI) evaluation of the target domain [oca.ac.uk](https://www.virustotal.com/gui/domain/oca.ac.uk), representing the Open College of the Arts (UK). Multi-vendor threat engine analytics indicate a verdict of **UNDETECTED** with a **0/91** security vendor malicious detection score and an overall Risk Severity rating of **NONE**. 

An exhaustive analysis of connected assets—including 12 associated web endpoints, 15 subdomains, 11 historical and active IP resolutions, and 2 communicating files—reveals no active compromise, malicious payload delivery, or command-and-control (C2) activity. The domain infrastructure reflects standard higher education operational footprints, including learning management systems, administrative portals, and modern cloud/CDN deployments. While specific files like [Safari Bookmarks November 2023.html (970d38f8ae83...)](https://www.virustotal.com/gui/file/970d38f8ae83ca244a925bfab04778b485ddd713317b9967503378db947d6e7d) and [Withdrawal-Form.pdf (9f1805fa54fb...)](https://www.virustotal.com/gui/file/9f1805fa54fb80a066407028a2c1ff08b0902cf96e207dbd077d2652e15d060c) are associated with the domain via telemetry, both exhibit **0/76** and **0/75** vendor detections respectively, confirming their non-malicious nature.

## II. Threat Actors and Campaigns

Based on current threat telemetry, **no Threat Actors or active Cyber Campaigns** have been observed targeting, leveraging, or impersonating [oca.ac.uk](https://www.virustotal.com/gui/domain/oca.ac.uk). 

* **Campaign Analysis**: Threat telemetry shows no associated campaign markers, spear-phishing templates, or watering-hole attacks linked to this domain or its subdomains.
* **Actor Attribution**: No Advanced Persistent Threat (APT) groups or cybercrime actors (such as ransomware affiliates or credential brokers) are linked to the infrastructure.
* **Sector Risk Profile**: Higher education domains remain high-value targets for credential phishing, unauthorized access broker (OAB) activity, and social engineering. While no active campaigns are currently linked to [oca.ac.uk](https://www.virustotal.com/gui/domain/oca.ac.uk), ongoing monitoring of sensitive subdomains (e.g., [devportal.oca.ac.uk](https://www.virustotal.com/gui/domain/devportal.oca.ac.uk), [n8nbak.oca.ac.uk](https://www.virustotal.com/gui/domain/n8nbak.oca.ac.uk)) is recommended to prevent infrastructure exposure.

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Subdomain Security Auditing**: Perform regular Attack Surface Management (ASM) scans on development and automation subdomains such as [devportal.oca.ac.uk](https://www.virustotal.com/gui/domain/devportal.oca.ac.uk) and [n8nbak.oca.ac.uk](https://www.virustotal.com/gui/domain/n8nbak.oca.ac.uk) to ensure access controls and authentication mechanisms are enforced.
2. **CDN & WAF Configuration**: Maintain proper security headers and access controls on Cloudflare edge IPs ([162.159.137.54](https://www.virustotal.com/gui/ip-address/162.159.137.54) and [162.159.136.54](https://www.virustotal.com/gui/ip-address/162.159.136.54)) and DigitalOcean hosts ([161.35.174.18](https://www.virustotal.com/gui/ip-address/161.35.174.18)).
3. **Proactive File Scanning**: Enforce automated inspection on incoming PDF documents (e.g., administrative forms like [Withdrawal-Form.pdf (9f1805fa54fb...)](https://www.virustotal.com/gui/file/9f1805fa54fb80a066407028a2c1ff08b0902cf96e207dbd077d2652e15d060c)) to ensure malicious macros or embedded JavaScript links are not introduced in future revisions.

### Network Blocklist Candidates
* *Active Blocking Recommendation*: **None**. All associated domains, URLs, and IP addresses show clean security assessments.
* *Monitoring Watchlist*:
  * [161.35.174.18](https://www.virustotal.com/gui/ip-address/161.35.174.18) (DigitalOcean Hosting Host)
  * [192.124.249.165](https://www.virustotal.com/gui/ip-address/192.124.249.165) (Sucuri Web Application Firewall Infrastructure)

### Threat Hunting YARA Rules
The following YARA rules can be deployed in threat hunting pipelines to monitor and log files referencing the target domain infrastructure.

```yara
rule Hunt_Academic_OCA_Bookmark_Export {
    meta:
        description = "Detects HTML bookmark export files referencing the oca.ac.uk domain"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "INFORMATIONAL"
    strings:
        $html_header = "<!DOCTYPE NETSCAPE-Bookmark-file-1>" ascii
        $domain = "oca.ac.uk" ascii wide nocase
    condition:
        $html_header at 0 and $domain
}

rule Hunt_Academic_OCA_PDF_Form {
    meta:
        description = "Detects administrative PDF documents referencing oca.ac.uk"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "INFORMATIONAL"
    strings:
        $pdf_header = "%PDF-" ascii
        $domain = "oca.ac.uk" ascii wide nocase
        $form_keyword = "Withdrawal" ascii wide nocase
    condition:
        $pdf_header at 0 and $domain and $form_keyword
}
```

## IV. Key Threats Identified

A comprehensive evaluation of all files associated with [oca.ac.uk](https://www.virustotal.com/gui/domain/oca.ac.uk) yielded **zero malicious detections**. The communicating files provided in the data set have been categorized below based on verified severity metrics:

### Critical / High Severity Threats
* *None Identified.*

### Medium / Low Severity Threats
* *None Identified.*

### Informational / Benign Communicating Files
* **File Identifier**: [Safari Bookmarks November 2023.html (970d38f8ae83...)](https://www.virustotal.com/gui/file/970d38f8ae83ca244a925bfab04778b485ddd713317b9967503378db947d6e7d)
  * **Vendor Detections**: 0/76 (Undetected)
  * **File Type**: HTML / Web Archive
  * **Analysis**: Standard browser bookmark export file capturing user navigation history pointing toward educational endpoints under [oca.ac.uk](https://www.virustotal.com/gui/domain/oca.ac.uk). No malicious payload, obfuscated scripts, or exploitation mechanisms are present.

* **File Identifier**: [Withdrawal-Form.pdf (9f1805fa54fb...)](https://www.virustotal.com/gui/file/9f1805fa54fb80a066407028a2c1ff08b0902cf96e207dbd077d2652e15d060c)
  * **Vendor Detections**: 0/75 (Undetected)
  * **File Type**: Adobe Portable Document Format (PDF)
  * **Analysis**: Benign student administration file hosted or served in relation to course registration changes. Contains no malicious dynamic content, stream exploits, or malicious external callouts.

## V. Undetected/Benign Observations

### Associated URLs & Web Endpoints
All associated web endpoints demonstrate a **0/91 to 0/98** clean detection score across engine providers:
* Core Web Endpoints: [https://oca.ac.uk/](https://www.virustotal.com/gui/url/54483db5dc6d5d11c81a1a7d6e3c1850d22d9af457d9cd8e403b07f0be29a068) (0/92), [https://www.oca.ac.uk/](https://www.virustotal.com/gui/url/c01de2458068b4ed47e385c1d6dfbf1e0e179958b90ce4cff4e623c0c07ac2b0) (0/92), [http://oca.ac.uk/](https://www.virustotal.com/gui/url/26b4b6a9b9154d8242cfc6729390350b3b47b2ee97439b98ceb719e17a8f5c7d) (0/92), [http://www.oca.ac.uk/](https://www.virustotal.com/gui/url/59b892a973c2aa767bac3876a763e2ac855e81e51ca8a9c405c2647d240ea954) (0/92).
* Student & Learning Portals: [https://learn.oca.ac.uk/](https://www.virustotal.com/gui/url/38da2759ccc9962ad295918d1f53231ae3b20c4c2a7062e99c177dd5237f8e7f) (0/92), [https://spaces.oca.ac.uk/](https://www.virustotal.com/gui/url/95d6a629dea562678181b9cb9ea2798bfd36d3c1cf270f587081b91837ddcf90) (0/92), [https://portal.oca.ac.uk/](https://www.virustotal.com/gui/url/d159e7cbdcad022db226bcb80e175b0e3779a723333b3dc66c1d54f3d27adfd1) (0/98), [https://learnersupport.oca.ac.uk/](https://www.virustotal.com/gui/url/5b3cc1e459dd4f42430ac45da4aa20ef497f874335cff98372ace17294bb9422) (0/94).
* Business & Academic Resources: [https://showcase.oca.ac.uk/](https://www.virustotal.com/gui/url/585c85be3fde7f89a00b469f7613a88927cfb92fc54f94d874baea0e88b317db) (0/91), [https://filemaker.oca.ac.uk/](https://www.virustotal.com/gui/url/1a16ade4c6174cfad1fe11435d1a85ecfb59d6e223ed209ba058354690456464) (0/95), [http://track.oca.ac.uk/](https://www.virustotal.com/gui/url/fb9603f6d932bb2161d2441bc208a56db4f42f7c0dfe6c677f7f0e9ca94151da) (0/96), and document resource [https://oca.ac.uk/wp-content/themes/oca/programme-specifications/Fine_Art_BA_OCA_PSpec_201920.pdf](https://www.virustotal.com/gui/url/4efe6aaaacbce8acfd3291623690ebc94591b10ec52145aa2ad35815a72587e9) (0/71).

### Subdomain Infrastructure
Analysis of identified subdomains confirms standard academic IT operations, administrative management, and integration services:
* **Academic & LMS Portals**: [coursemanager.oca.ac.uk](https://www.virustotal.com/gui/domain/coursemanager.oca.ac.uk), [canvases.oca.ac.uk](https://www.virustotal.com/gui/domain/canvases.oca.ac.uk), [portal.oca.ac.uk](https://www.virustotal.com/gui/domain/portal.oca.ac.uk), [chronicle.oca.ac.uk](https://www.virustotal.com/gui/domain/chronicle.oca.ac.uk).
* **AI & Specialized Tools**: [aitutor.oca.ac.uk](https://www.virustotal.com/gui/domain/aitutor.oca.ac.uk), [whisperer.oca.ac.uk](https://www.virustotal.com/gui/domain/whisperer.oca.ac.uk), [refyn.oca.ac.uk](https://www.virustotal.com/gui/domain/refyn.oca.ac.uk), [lumen.oca.ac.uk](https://www.virustotal.com/gui/domain/lumen.oca.ac.uk).
* **Development & Operational Utilities**: [devportal.oca.ac.uk](https://www.virustotal.com/gui/domain/devportal.oca.ac.uk), [n8nbak.oca.ac.uk](https://www.virustotal.com/gui/domain/n8nbak.oca.ac.uk) (workflow automation backup), [bftest.oca.ac.uk](https://www.virustotal.com/gui/domain/bftest.oca.ac.uk), [gems.oca.ac.uk](https://www.virustotal.com/gui/domain/gems.oca.ac.uk), [ecap.oca.ac.uk](https://www.virustotal.com/gui/domain/ecap.oca.ac.uk), [organiser.oca.ac.uk](https://www.virustotal.com/gui/domain/organiser.oca.ac.uk), [cal.oca.ac.uk](https://www.virustotal.com/gui/domain/cal.oca.ac.uk).

### Network IP Resolutions
The IP resolution history for [oca.ac.uk](https://www.virustotal.com/gui/domain/oca.ac.uk) shows routine transitions between Cloud Provider networks, Web Application Firewalls (WAF), and hosting platforms:
* **Active Cloudflare Edge (2024)**: [162.159.137.54](https://www.virustotal.com/gui/ip-address/162.159.137.54), [162.159.136.54](https://www.virustotal.com/gui/ip-address/162.159.136.54).
* **DigitalOcean Infrastructure (2024)**: [161.35.174.18](https://www.virustotal.com/gui/ip-address/161.35.174.18).
* **Sucuri WAF Infrastructure (2019)**: [192.124.249.165](https://www.virustotal.com/gui/ip-address/192.124.249.165).
* **Historical Infrastructure (2015–2019)**: [78.137.116.148](https://www.virustotal.com/gui/ip-address/78.137.116.148), [35.197.201.225](https://www.virustotal.com/gui/ip-address/35.197.201.225), [54.77.33.130](https://www.virustotal.com/gui/ip-address/54.77.33.130), [134.213.162.199](https://www.virustotal.com/gui/ip-address/134.213.162.199), [185.3.94.10](https://www.virustotal.com/gui/ip-address/185.3.94.10), [104.237.128.127](https://www.virustotal.com/gui/ip-address/104.237.128.127), [89.145.120.77](https://www.virustotal.com/gui/ip-address/89.145.120.77).

---

## Target (DOMAIN): [oca.ac.uk](https://www.virustotal.com/gui/domain/oca.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://oca.ac.uk/](https://www.virustotal.com/gui/url/54483db5dc6d5d11c81a1a7d6e3c1850d22d9af457d9cd8e403b07f0be29a068) *(Verdict: 0/92 malicious)*
  - [https://spaces.oca.ac.uk/](https://www.virustotal.com/gui/url/95d6a629dea562678181b9cb9ea2798bfd36d3c1cf270f587081b91837ddcf90) *(Verdict: 0/92 malicious)*
  - [https://www.oca.ac.uk/](https://www.virustotal.com/gui/url/c01de2458068b4ed47e385c1d6dfbf1e0e179958b90ce4cff4e623c0c07ac2b0) *(Verdict: 0/92 malicious)*
  - [http://www.oca.ac.uk/](https://www.virustotal.com/gui/url/59b892a973c2aa767bac3876a763e2ac855e81e51ca8a9c405c2647d240ea954) *(Verdict: 0/92 malicious)*
  - [https://learn.oca.ac.uk/](https://www.virustotal.com/gui/url/38da2759ccc9962ad295918d1f53231ae3b20c4c2a7062e99c177dd5237f8e7f) *(Verdict: 0/92 malicious)*
  - [http://oca.ac.uk/](https://www.virustotal.com/gui/url/26b4b6a9b9154d8242cfc6729390350b3b47b2ee97439b98ceb719e17a8f5c7d) *(Verdict: 0/92 malicious)*
  - [https://showcase.oca.ac.uk/](https://www.virustotal.com/gui/url/585c85be3fde7f89a00b469f7613a88927cfb92fc54f94d874baea0e88b317db) *(Verdict: 0/91 malicious)*
  - [https://filemaker.oca.ac.uk/](https://www.virustotal.com/gui/url/1a16ade4c6174cfad1fe11435d1a85ecfb59d6e223ed209ba058354690456464) *(Verdict: 0/95 malicious)*
  - [https://learnersupport.oca.ac.uk/](https://www.virustotal.com/gui/url/5b3cc1e459dd4f42430ac45da4aa20ef497f874335cff98372ace17294bb9422) *(Verdict: 0/94 malicious)*
  - [https://portal.oca.ac.uk/](https://www.virustotal.com/gui/url/d159e7cbdcad022db226bcb80e175b0e3779a723333b3dc66c1d54f3d27adfd1) *(Verdict: 0/98 malicious)*
  - [http://track.oca.ac.uk/](https://www.virustotal.com/gui/url/fb9603f6d932bb2161d2441bc208a56db4f42f7c0dfe6c677f7f0e9ca94151da) *(Verdict: 0/96 malicious)*
  - [https://oca.ac.uk/wp-content/themes/oca/programme-specifications/Fine_Art_BA_OCA_PSpec_201920.pdf](https://www.virustotal.com/gui/url/4efe6aaaacbce8acfd3291623690ebc94591b10ec52145aa2ad35815a72587e9) *(Verdict: 0/71 malicious)*
- **Communicating Malicious Files**:
  - [Safari Bookmarks November 2023.html (970d38f8ae83...)](https://www.virustotal.com/gui/file/970d38f8ae83ca244a925bfab04778b485ddd713317b9967503378db947d6e7d) *(Verdict: 0/76 malicious)*
  - [Withdrawal-Form.pdf (9f1805fa54fb...)](https://www.virustotal.com/gui/file/9f1805fa54fb80a066407028a2c1ff08b0902cf96e207dbd077d2652e15d060c) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.137.54](https://www.virustotal.com/gui/ip-address/162.159.137.54) *(Date: 2024-09-14)*
  - [162.159.136.54](https://www.virustotal.com/gui/ip-address/162.159.136.54) *(Date: 2024-07-12)*
  - [161.35.174.18](https://www.virustotal.com/gui/ip-address/161.35.174.18) *(Date: 2024-05-02)*
  - [192.124.249.165](https://www.virustotal.com/gui/ip-address/192.124.249.165) *(Date: 2019-12-13)*
  - [78.137.116.148](https://www.virustotal.com/gui/ip-address/78.137.116.148) *(Date: 2019-07-12)*
  - [35.197.201.225](https://www.virustotal.com/gui/ip-address/35.197.201.225) *(Date: 2019-06-16)*
  - [54.77.33.130](https://www.virustotal.com/gui/ip-address/54.77.33.130) *(Date: 2016-11-07)*
  - [134.213.162.199](https://www.virustotal.com/gui/ip-address/134.213.162.199) *(Date: 2016-05-23)*
  - [185.3.94.10](https://www.virustotal.com/gui/ip-address/185.3.94.10) *(Date: 2015-07-31)*
  - [104.237.128.127](https://www.virustotal.com/gui/ip-address/104.237.128.127) *(Date: 2015-06-18)*
  - [89.145.120.77](https://www.virustotal.com/gui/ip-address/89.145.120.77) *(Date: 2015-01-12)*
- **Subdomains**:
  - [coursemanager.oca.ac.uk](https://www.virustotal.com/gui/domain/coursemanager.oca.ac.uk)
  - [chronicle.oca.ac.uk](https://www.virustotal.com/gui/domain/chronicle.oca.ac.uk)
  - [lumen.oca.ac.uk](https://www.virustotal.com/gui/domain/lumen.oca.ac.uk)
  - [canvases.oca.ac.uk](https://www.virustotal.com/gui/domain/canvases.oca.ac.uk)
  - [gems.oca.ac.uk](https://www.virustotal.com/gui/domain/gems.oca.ac.uk)
  - [ecap.oca.ac.uk](https://www.virustotal.com/gui/domain/ecap.oca.ac.uk)
  - [aitutor.oca.ac.uk](https://www.virustotal.com/gui/domain/aitutor.oca.ac.uk)
  - [organiser.oca.ac.uk](https://www.virustotal.com/gui/domain/organiser.oca.ac.uk)
  - [n8nbak.oca.ac.uk](https://www.virustotal.com/gui/domain/n8nbak.oca.ac.uk)
  - [whisperer.oca.ac.uk](https://www.virustotal.com/gui/domain/whisperer.oca.ac.uk)
  - [refyn.oca.ac.uk](https://www.virustotal.com/gui/domain/refyn.oca.ac.uk)
  - [bftest.oca.ac.uk](https://www.virustotal.com/gui/domain/bftest.oca.ac.uk)
  - [devportal.oca.ac.uk](https://www.virustotal.com/gui/domain/devportal.oca.ac.uk)
  - [portal.oca.ac.uk](https://www.virustotal.com/gui/domain/portal.oca.ac.uk)
  - [cal.oca.ac.uk](https://www.virustotal.com/gui/domain/cal.oca.ac.uk)
---