# GTI Analysis Report
Generated on: 2026-07-31 13:24:47


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for Higher Education Purchasing Consortia

## I. Executive Summary

This Executive Risk Report presents a comprehensive analysis of telemetry collected via VirusTotal / Google Threat Intelligence (GTI) regarding two higher education infrastructure targets: **North Western Universities Purchasing Consortium** ([nwupc.ac.uk](https://www.virustotal.com/gui/domain/nwupc.ac.uk)) and **UK Universities Purchasing Consortium** ([ukupc.ac.uk](https://www.virustotal.com/gui/domain/ukupc.ac.uk)).

Overall, the automated threat assessment for both domains yields an **UNDETECTED** verdict with a severity level of **NONE**. Out of 91 security vendor engines evaluated, 0 flagged either domain as malicious. The infrastructure primarily consists of legitimate procurement resources, academic framework document distributions (e.g., IR35 presentations, TOMS measures, NDNA frameworks), and Cloudflare-backed Content Delivery Network (CDN) hosting.

However, continuous threat intelligence monitoring identified an operational artifact associated with [nwupc.ac.uk](https://www.virustotal.com/gui/domain/nwupc.ac.uk): a PDF document titled [PO_82_2301442_0_US.pdf (d5c94d24b3a2...)](https://www.virustotal.com/gui/file/d5c94d24b3a2071f72dafb716094d4746a03f07a954076b661ca448ce5a8cf47). Although currently unflagged across 74 antivirus engines, the naming schema follows a known social-engineering lure pattern ("Purchase Order" / "PO_") frequently weaponized in BEC (Business Email Compromise) and spear-phishing campaigns targeting procurement networks. 

While primary risk indicators remain minimal, higher education procurement portals present a high-value target profile for credential harvesting, financial fraud, and supply-chain pivoting.

---

## II. Threat Actors and Campaigns

### Threat Actor Profiling
No specific Advanced Persistent Threat (APT) groups or cybercrime syndicates are currently linked directly to [nwupc.ac.uk](https://www.virustotal.com/gui/domain/nwupc.ac.uk) or [ukupc.ac.uk](https://www.virustotal.com/gui/domain/ukupc.ac.uk) within the provided GTI dataset. 

### Targeting Context & Threat Landscape Analysis
Although explicit attribution is absent, the operational domain profile (procurement consortium for higher education institutions) inherently attracts specific threat actor typologies:

1. **Financial Crime & BEC Operators**: Organizations managing multi-million-pound university procurement frameworks (e.g., IT hardware, library resources) are prime targets for invoice fraud, RFP spoofing, and executive impersonation.
2. **Commodity Phishing Threat Groups**: Threat actors utilizing generic payment/purchase order lures (similar to the naming structure of [PO_82_2301442_0_US.pdf (d5c94d24b3a2...)](https://www.virustotal.com/gui/file/d5c94d24b3a2071f72dafb716094d4746a03f07a954076b661ca448ce5a8cf47)) to harvest Single Sign-On (SSO) credentials used across UK academic institutions.
3. **Supply Chain Risk**: Compromise of a central purchasing consortium domain could allow threat actors to host malicious payloads disguised as official framework documentation or execute watering-hole attacks against member university procurement officers.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Proactive File Inspection**: Perform deep static and dynamic analysis (sandboxing) on [PO_82_2301442_0_US.pdf (d5c94d24b3a2...)](https://www.virustotal.com/gui/file/d5c94d24b3a2071f72dafb716094d4746a03f07a954076b661ca448ce5a8cf47) to verify whether embedded URIs or JavaScript objects exist inside the PDF.
2. **Domain & Brand Protection**: Enforce strict Email Authentication controls (SPF, DKIM, and DMARC with `p=reject` policies) for [nwupc.ac.uk](https://www.virustotal.com/gui/domain/nwupc.ac.uk) and [ukupc.ac.uk](https://www.virustotal.com/gui/domain/ukupc.ac.uk) to prevent domain spoofing in purchase order phishing campaigns.
3. **Web Application & Content Security**: Ensure web content management systems hosting files (e.g., Drupal/WordPress directory paths like `/sites/default/files/`) implement proper file upload sanitization and restrict execution permissions.
4. **Deploy Detection Engineering Controls**: Implement endpoint monitoring and YARA hunting rules to catch lure-style documents communicating with academic domains.

---

### Draft YARA Rules Syntax

The following YARA rule is engineered to detect suspicious Purchase Order (PO) PDF documents that mimic vendor lures and initiate network contact or contain active content structure:

```yara
rule Hunt_Suspicious_Procurement_PO_PDF {
    meta:
        description = "Detects suspicious PDF purchase order files potentially utilized in procurement phishing or weaponized document campaigns"
        author = "Threat Intelligence Team"
        date = "2026-07-31"
        reference = "GTI-NWUPC-UKUPC-ANALYSIS"
        severity = "MEDIUM"

    strings:
        $pdf_header = { 25 50 44 46 2D } // %PDF-
        $po_lure_1 = "PO_" ascii wide nocase
        $po_lure_2 = "Purchase Order" ascii wide nocase
        
        // PDF elements indicating active content or URI redirection
        $uri = "/URI" ascii
        $js = "/JavaScript" ascii
        $action = "/Action" ascii
        $openaction = "/OpenAction" ascii

    condition:
        $pdf_header at 0 and
        any of ($po_lure_*) and
        2 of ($uri, $js, $action, $openaction)
}
```

---

### Network Blocklist Candidates

Below is the consolidated infrastructure list extracted from domain resolution telemetry. Cloudflare shared proxy IPs should be scrutinized prior to hard blocking to avoid service disruption to benign multi-tenant services.

#### Network Infrastructure (IP Addresses)
* [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1) (Cloudflare CDN)
* [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1) (Cloudflare CDN)
* [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1) (Cloudflare CDN)
* [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1) (Cloudflare CDN)
* [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1) (Cloudflare CDN)
* [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1) (Cloudflare CDN)
* [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1) (Cloudflare CDN)
* [188.114.96.0](https://www.virustotal.com/gui/ip-address/188.114.96.0) (Cloudflare Anycast)
* [188.114.97.0](https://www.virustotal.com/gui/ip-address/188.114.97.0) (Cloudflare Anycast)
* [104.21.12.142](https://www.virustotal.com/gui/ip-address/104.21.12.142) (Cloudflare CDN)
* [172.67.194.232](https://www.virustotal.com/gui/ip-address/172.67.194.232) (Cloudflare CDN)
* [104.31.70.124](https://www.virustotal.com/gui/ip-address/104.31.70.124) (Historical Cloudflare)
* [104.31.71.124](https://www.virustotal.com/gui/ip-address/104.31.71.124) (Historical Cloudflare)
* [217.182.216.154](https://www.virustotal.com/gui/ip-address/217.182.216.154) (OVH Hosting)
* [94.23.155.103](https://www.virustotal.com/gui/ip-address/94.23.155.103) (OVH Hosting)
* [178.62.127.59](https://www.virustotal.com/gui/ip-address/178.62.127.59) (DigitalOcean - associated with [ukupc.ac.uk](https://www.virustotal.com/gui/domain/ukupc.ac.uk))

#### Associated Domains & Subdomains
* [nwupc.ac.uk](https://www.virustotal.com/gui/domain/nwupc.ac.uk)
* [www.nwupc.ac.uk](https://www.virustotal.com/gui/domain/www.nwupc.ac.uk)
* [ukupc.ac.uk](https://www.virustotal.com/gui/domain/ukupc.ac.uk)
* [www.ukupc.ac.uk](https://www.virustotal.com/gui/domain/www.ukupc.ac.uk)

---

## IV. Key Threats Identified

### File Threat Categorization

#### Critical Severity
*No critical severity malware, ransomware, or active C2 payloads identified in current dataset.*

#### High Severity
*No high severity threats identified.*

#### Medium Severity / Potential Risk Indicators
* **Communicating Document File**: [PO_82_2301442_0_US.pdf (d5c94d24b3a2...)](https://www.virustotal.com/gui/file/d5c94d24b3a2071f72dafb716094d4746a03f07a954076b661ca448ce5a8cf47)
  * **Detection Ratio**: 0/74 (Undetected across security vendors)
  * **Context**: Document observed maintaining communicating network contact with [nwupc.ac.uk](https://www.virustotal.com/gui/domain/nwupc.ac.uk).
  * **Risk Assessment**: Although non-malicious according to traditional AV signatures, the file name structure (`PO_82_2301442_0_US.pdf`) mirrors standard Business Email Compromise (BEC) lure formatting. Such documents often utilize embedded hyperlinks pointing to target domains or credential harvesting landing pages. It requires dynamic sandbox verification to ensure no embedded QR codes, malicious external references, or web redirections are present.

#### Low / Info Severity
* Generic infrastructure exposure across shared hosting services (OVH, DigitalOcean) and Cloudflare proxy nodes.

---

## V. Undetected/Benign Observations

Analysis of associated URLs across both target domains confirms typical, benign administrative operation for academic procurement consortia. All evaluated URLs maintained a **0-vendor detection score** (Undetected/Clean).

### Evaluated Benign Resources

1. **Root Domains & Landing Pages**:
   * [https://nwupc.ac.uk/](https://www.virustotal.com/gui/url/e66acea39460f9d967b2924446bef97933dfbd98ab52f050573340f7ff1a669b) (0/92 malicious)
   * [http://nwupc.ac.uk/](https://www.virustotal.com/gui/url/2aded34a19f808be078aa2a78807ad5110fa7c8a2f848e0062949ff6c6f52c35) (0/92 malicious)
   * [https://www.nwupc.ac.uk/](https://www.virustotal.com/gui/url/2dd92fb57b4a939fda906d5d8a7358bdfc27cb5415c342d4ae705cd166208048) (0/95 malicious)
   * [https://www.ukupc.ac.uk/](https://www.virustotal.com/gui/url/17e6cb1b838d0b640e6759fca3a0fd3113005f7e1cb001919f6e841e01947951) (0/91 malicious)
   * [http://www.ukupc.ac.uk/](https://www.virustotal.com/gui/url/f4d35f779d686fb5b3336fc2a06543dac81d953539ffff9a4a9127f1bdd556d4) (0/98 malicious)
   * [http://ukupc.ac.uk:443/about.html](https://www.virustotal.com/gui/url/16646b1138a78e0f47e5b78b7ad0c8b84e2da37ade36d2686bc32a2f74de30c0) (0/88 malicious)

2. **Official Procurement & Policy Publications**:
   * [https://nwupc.ac.uk/sites/default/files/IR35%20Presentation.pptx](https://www.virustotal.com/gui/url/7711ad10d958113ec173d0547a0d4fa0f9ca7d8530ca50d3fc3180b022af1e11) (0/96 malicious) - Tax compliance presentation.
   * [https://nwupc.ac.uk/sites/default/files/News%20and%20Events/Newsletter/NWUPC%20Quarterly%20January%202023.pdf](https://www.virustotal.com/gui/url/ed41014e70aaa8462863ccab1a6cee641d97d3167726f9065ef827fd1ed5d5dd) (0/90 malicious) - Institutional newsletter.
   * [https://nwupc.ac.uk/sites/default/files/Social%20Value%20Engine%20-%20NWUPC.pdf](https://www.virustotal.com/gui/url/f8bea366112b75c74d87a79072fe03b7e7232b5d7c676dcb451442bb7c0b8bff) (0/87 malicious) - Social Value Framework documentation.
   * [https://nwupc.ac.uk/nwupc-qrg/22820.pdf](https://www.virustotal.com/gui/url/2c024c5b836a9ecf6a8b2e46e25f62171a6c363ec06f36c386c85edd882ce2d2) (0/98 malicious) - Quick Reference Guide.
   * [https://ukupc.ac.uk/pdf/ukupc_strategy_final.pdf](https://www.virustotal.com/gui/url/dc9d6fcc7fb69c66ab74c3625f202db0838952845f26abbc17322fe8a443fb11) (0/90 malicious) - Procurement Strategy document.
   * [https://ukupc.ac.uk/pdf/UKUPC_Green_Paper_Response.pdf](https://www.virustotal.com/gui/url/1910b6e599bc4da2419f10961dd5531d0df2e01bda77170d5440cde4575f4d9a) (0/93 malicious) - Sector policy response paper.

3. **Framework Portals & News Directories**:
   * [https://nwupc.ac.uk/frameworks/](https://www.virustotal.com/gui/url/03445322d39e556c494a73982f4fc6cd7a88ab4f733a999d687e6dd4e1f8bb15) (0/96 malicious)
   * [https://nwupc.ac.uk/frameworks](https://www.virustotal.com/gui/url/69f16ea7f4ca07ecb6da933fdb570793551a92b9053c6bad14bd5c9cd0b860ad) (0/90 malicious)
   * [https://nwupc.ac.uk/agreements/34134?agreements=34134](https://www.virustotal.com/gui/url/f4de465dae9e5d3d048343877b1328278484fae5803192a14e02ed4c8682800d) (0/96 malicious)
   * [https://nwupc.ac.uk/framework-agreement/library-resources-and-associated-services/](https://www.virustotal.com/gui/url/ab8a62a020eaf1d819178eb191b146f4fc9bea3607c17f146242624a204e04de) (0/96 malicious)
   * [https://nwupc.ac.uk/news/introducing-the-he-toms-higher-education-themes-outcomes-and-measures/news/](https://www.virustotal.com/gui/url/f30793caa04ccf8870c2d38f03eec19edb2153f0058c7995f6cd652d37b5c87e) (0/94 malicious)
   * [https://nwupc.ac.uk/ukupc](https://www.virustotal.com/gui/url/d7095497c714958b3f8d727e824bd960235cd19d2c1e1ad95966f480d7ea5c7f) (0/90 malicious)
   * [https://nwupc.ac.uk/news/desktops-and-notebooks-ndna-framework-launched](https://www.virustotal.com/gui/url/2e6a73604020b6003d72a4ba82f36134700f836fb611db275f01ffbddfdb135e) (0/90 malicious)

### Conclusion
Both [nwupc.ac.uk](https://www.virustotal.com/gui/domain/nwupc.ac.uk) and [ukupc.ac.uk](https://www.virustotal.com/gui/domain/ukupc.ac.uk) demonstrate standard operational characteristics without active malicious indicators. Security teams are advised to monitor communicating documents such as [PO_82_2301442_0_US.pdf (d5c94d24b3a2...)](https://www.virustotal.com/gui/file/d5c94d24b3a2071f72dafb716094d4746a03f07a954076b661ca448ce5a8cf47) as part of standard defensive hygiene against procurement-focused social engineering.

---

## Target (DOMAIN): [nwupc.ac.uk](https://www.virustotal.com/gui/domain/nwupc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://nwupc.ac.uk/](https://www.virustotal.com/gui/url/e66acea39460f9d967b2924446bef97933dfbd98ab52f050573340f7ff1a669b) *(Verdict: 0/92 malicious)*
  - [http://nwupc.ac.uk/](https://www.virustotal.com/gui/url/2aded34a19f808be078aa2a78807ad5110fa7c8a2f848e0062949ff6c6f52c35) *(Verdict: 0/92 malicious)*
  - [https://www.nwupc.ac.uk/](https://www.virustotal.com/gui/url/2dd92fb57b4a939fda906d5d8a7358bdfc27cb5415c342d4ae705cd166208048) *(Verdict: 0/95 malicious)*
  - [https://nwupc.ac.uk/nwupc-qrg/22820.pdf](https://www.virustotal.com/gui/url/2c024c5b836a9ecf6a8b2e46e25f62171a6c363ec06f36c386c85edd882ce2d2) *(Verdict: 0/98 malicious)*
  - [https://nwupc.ac.uk/sites/default/files/IR35%20Presentation.pptx](https://www.virustotal.com/gui/url/7711ad10d958113ec173d0547a0d4fa0f9ca7d8530ca50d3fc3180b022af1e11) *(Verdict: 0/96 malicious)*
  - [https://nwupc.ac.uk/frameworks/](https://www.virustotal.com/gui/url/03445322d39e556c494a73982f4fc6cd7a88ab4f733a999d687e6dd4e1f8bb15) *(Verdict: 0/96 malicious)*
  - [https://nwupc.ac.uk/agreements/34134?agreements=34134](https://www.virustotal.com/gui/url/f4de465dae9e5d3d048343877b1328278484fae5803192a14e02ed4c8682800d) *(Verdict: 0/96 malicious)*
  - [https://nwupc.ac.uk/framework-agreement/library-resources-and-associated-services/](https://www.virustotal.com/gui/url/ab8a62a020eaf1d819178eb191b146f4fc9bea3607c17f146242624a204e04de) *(Verdict: 0/96 malicious)*
  - [https://nwupc.ac.uk/news/introducing-the-he-toms-higher-education-themes-outcomes-and-measures/news/](https://www.virustotal.com/gui/url/f30793caa04ccf8870c2d38f03eec19edb2153f0058c7995f6cd652d37b5c87e) *(Verdict: 0/94 malicious)*
  - [https://nwupc.ac.uk/ukupc](https://www.virustotal.com/gui/url/d7095497c714958b3f8d727e824bd960235cd19d2c1e1ad95966f480d7ea5c7f) *(Verdict: 0/90 malicious)*
  - [https://nwupc.ac.uk/frameworks](https://www.virustotal.com/gui/url/69f16ea7f4ca07ecb6da933fdb570793551a92b9053c6bad14bd5c9cd0b860ad) *(Verdict: 0/90 malicious)*
  - [https://nwupc.ac.uk/sites/default/files/News%20and%20Events/Newsletter/NWUPC%20Quarterly%20January%202023.pdf](https://www.virustotal.com/gui/url/ed41014e70aaa8462863ccab1a6cee641d97d3167726f9065ef827fd1ed5d5dd) *(Verdict: 0/90 malicious)*
  - [https://nwupc.ac.uk/news/desktops-and-notebooks-ndna-framework-launched](https://www.virustotal.com/gui/url/2e6a73604020b6003d72a4ba82f36134700f836fb611db275f01ffbddfdb135e) *(Verdict: 0/90 malicious)*
  - [https://nwupc.ac.uk/sites/default/files/Social%20Value%20Engine%20-%20NWUPC.pdf](https://www.virustotal.com/gui/url/f8bea366112b75c74d87a79072fe03b7e7232b5d7c676dcb451442bb7c0b8bff) *(Verdict: 0/87 malicious)*
- **Communicating Malicious Files**:
  - [PO_82_2301442_0_US.pdf (d5c94d24b3a2...)](https://www.virustotal.com/gui/file/d5c94d24b3a2071f72dafb716094d4746a03f07a954076b661ca448ce5a8cf47) *(Verdict: 0/74 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1) *(Date: 2025-01-11)*
  - [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1) *(Date: 2025-01-11)*
  - [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1) *(Date: 2025-01-11)*
  - [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1) *(Date: 2025-01-11)*
  - [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1) *(Date: 2025-01-11)*
  - [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1) *(Date: 2025-01-11)*
  - [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1) *(Date: 2025-01-11)*
  - [188.114.96.0](https://www.virustotal.com/gui/ip-address/188.114.96.0) *(Date: 2022-02-25)*
  - [188.114.97.0](https://www.virustotal.com/gui/ip-address/188.114.97.0) *(Date: 2022-02-25)*
  - [104.21.12.142](https://www.virustotal.com/gui/ip-address/104.21.12.142) *(Date: 2021-02-15)*
  - [172.67.194.232](https://www.virustotal.com/gui/ip-address/172.67.194.232) *(Date: 2020-05-29)*
  - [104.31.70.124](https://www.virustotal.com/gui/ip-address/104.31.70.124) *(Date: 2019-11-28)*
  - [104.31.71.124](https://www.virustotal.com/gui/ip-address/104.31.71.124) *(Date: 2019-11-28)*
  - [217.182.216.154](https://www.virustotal.com/gui/ip-address/217.182.216.154) *(Date: 2018-08-01)*
  - [94.23.155.103](https://www.virustotal.com/gui/ip-address/94.23.155.103) *(Date: 2018-05-06)*
- **Subdomains**:
  - [nwupc.ac.uk](https://www.virustotal.com/gui/domain/nwupc.ac.uk)
  - [www.nwupc.ac.uk](https://www.virustotal.com/gui/domain/www.nwupc.ac.uk)
---
## Target (DOMAIN): [ukupc.ac.uk](https://www.virustotal.com/gui/domain/ukupc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.ukupc.ac.uk/](https://www.virustotal.com/gui/url/17e6cb1b838d0b640e6759fca3a0fd3113005f7e1cb001919f6e841e01947951) *(Verdict: 0/91 malicious)*
  - [http://www.ukupc.ac.uk/](https://www.virustotal.com/gui/url/f4d35f779d686fb5b3336fc2a06543dac81d953539ffff9a4a9127f1bdd556d4) *(Verdict: 0/98 malicious)*
  - [https://ukupc.ac.uk/pdf/ukupc_strategy_final.pdf](https://www.virustotal.com/gui/url/dc9d6fcc7fb69c66ab74c3625f202db0838952845f26abbc17322fe8a443fb11) *(Verdict: 0/90 malicious)*
  - [http://ukupc.ac.uk:443/about.html](https://www.virustotal.com/gui/url/16646b1138a78e0f47e5b78b7ad0c8b84e2da37ade36d2686bc32a2f74de30c0) *(Verdict: 0/88 malicious)*
  - [https://ukupc.ac.uk/pdf/UKUPC_Green_Paper_Response.pdf](https://www.virustotal.com/gui/url/1910b6e599bc4da2419f10961dd5531d0df2e01bda77170d5440cde4575f4d9a) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [178.62.127.59](https://www.virustotal.com/gui/ip-address/178.62.127.59) *(Date: 2020-10-08)*
- **Subdomains**:
  - [ukupc.ac.uk](https://www.virustotal.com/gui/domain/ukupc.ac.uk)
  - [www.ukupc.ac.uk](https://www.virustotal.com/gui/domain/www.ukupc.ac.uk)
---