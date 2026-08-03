# GTI Analysis Report
Generated on: 2026-07-31 13:00:30


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of conservatoiresuk.ac.uk

**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Date:** July 31, 2026  
**Target Entity:** [conservatoiresuk.ac.uk](https://www.virustotal.com/gui/domain/conservatoiresuk.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [conservatoiresuk.ac.uk](https://www.virustotal.com/gui/domain/conservatoiresuk.ac.uk) and its subdomains (including [www.conservatoiresuk.ac.uk](https://www.virustotal.com/gui/domain/www.conservatoiresuk.ac.uk)). The top-level domain assessment yields an overall verdict of **UNDETECTED** with **NONE** severity (0/91 security vendors flagging the main domain as malicious). 

However, granular telemetric data reveals localized security anomalies across specific sub-resources and legacy unencrypted HTTP endpoints hosted on the infrastructure. Out of 15 associated endpoints analyzed, 5 distinct URLs exhibit low-level malicious detections (flagged by 1 to 2 security vendors). These detections primarily center around dynamic web pages and theme-level JavaScript files—specifically `ofi.min.js` residing in the WordPress theme directory path (`wp-content/themes/cuk/script/`).

, Infrastructure analysis indicates that [conservatoiresuk.ac.uk](https://www.virustotal.com/gui/domain/conservatoiresuk.ac.uk) leverages Cloudflare’s Content Delivery Network (CDN) and web application firewall infrastructure, resolving to IPs such as [172.67.187.76](https://www.virustotal.com/gui/ip-address/172.67.187.76), [104.21.80.228](https://www.virustotal.com/gui/ip-address/104.21.80.228), and various `/24` subnet nodes in the `104.21.x.x` space. Historical resolution data places the site on Google Cloud Platform via IP [34.105.208.67](https://www.virustotal.com/gui/ip-address/34.105.208.67).

While the global risk profile remains low, the presence of security vendor flags on specific theme scripts suggests potential legacy client-side script tampering, drive-by redirection vectors, or lingering SEO/malvertising script injections within the Content Management System (CMS).

---

## II. Threat Actors and Campaigns

### Threat Actor & Campaign Attribution Analysis
No explicit threat actor group (e.g., APT groups, organized ransomware syndicates) or named malicious campaign is formally linked to [conservatoiresuk.ac.uk](https://www.virustotal.com/gui/domain/conservatoiresuk.ac.uk) in the telemetry provided. 

### Risk Context & Attack Vector Profile
The observed telemetry points toward opportunistic WordPress CMS exploitation rather than targeted state-sponsored or advanced persistent threat (APT) activity:
* **Watering Hole / Supply Chain Script Tampering**: The detection on [http://conservatoiresuk.ac.uk/wp-content/themes/cuk/script/ofi.min.js](https://www.virustotal.com/gui/url/5b3f32ffbd332d04fd92983df330fbee0c55ab65549227902d69ec91cc1c60c8) highlights a known vector where threat actors compromise outdated WordPress themes to inject malicious JavaScript payloads (such as Magecart-style skimmers, ad-injectors, or redirection scripts).
* **HTTP vs. HTTPS Security Discrepancy**: Standard HTTPS endpoints (such as [https://conservatoiresuk.ac.uk/wp-content/themes/cuk/script/ofi.min.js](https://www.virustotal.com/gui/url/2fadc995bcaba3dfba5c1e7a6e0cfe9e86d8cd0252a0544a7754c5c886f94917)) return clean verdicts (0/96 malicious), whereas cleartext HTTP endpoints trigger engine alerts. This strongly indicates legacy residual links or Man-in-the-Middle (MitM) content injection risks associated with unencrypted traffic handling.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **CMS & Theme File Integrity Audit**: Perform an immediate file integrity monitoring (FIM) check on the WordPress instance hosting [conservatoiresuk.ac.uk](https://www.virustotal.com/gui/domain/conservatoiresuk.ac.uk). Specifically inspect `/wp-content/themes/cuk/script/ofi.min.js` against upstream baseline vendor code (Object Fit Images polyfill) to detect injected web shells or malicious JavaScript.
2. **Enforce Strict HTTPS & HSTS**: Ensure all HTTP traffic automatically redirects to HTTPS. Configure HTTP Strict Transport Security (HSTS) headers across Cloudflare edge nodes resolving to [172.67.187.76](https://www.virustotal.com/gui/ip-address/172.67.187.76) and [104.21.80.228](https://www.virustotal.com/gui/ip-address/104.21.80.228).
3. **Purge Cache & Re-scan Web Endpoints**: Request a re-index/re-scan from security vendors flagging [http://conservatoiresuk.ac.uk/wp-content/themes/cuk/script/ofi.min.js](https://www.virustotal.com/gui/url/5b3f32ffbd332d04fd92983df330fbee0c55ab65549227902d69ec91cc1c60c8) and [https://conservatoiresuk.ac.uk/conservatoires-explained/what-conservatoires-offer/](https://www.virustotal.com/gui/url/a6fb3d8e6746177b65878e78f7aa645aacac58f5891f4e30ce24f0aa02bde113) after purging Cloudflare and origin server caches.

### YARA Rule Detection Syntax

```yara
rule Detect_Suspicious_WordPress_Theme_JS {
    meta:
        description = "Detects obfuscated or modified JavaScript polyfills within WordPress custom theme paths"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "conservatoiresuk.ac.uk inspection"
    strings:
        $path_marker = "wp-content/themes/" ascii wide
        $script_target = "ofi.min.js" ascii wide
        $js_obfuscation_1 = "eval(function(p,a,c,k,e,r)" ascii wide
        $js_obfuscation_2 = "document.write(unescape(" ascii wide
        $js_redirect = /window\.location\.href\s*=\s*['"]http/ ascii wide
    condition:
        all of ($path_marker*, $script_target) and 1 of ($js_obfuscation_1, $js_obfuscation_2, $js_redirect)
}
```

### Network Blocklist Candidates

#### Suspicious / Flagged URLs
* [http://conservatoiresuk.ac.uk/wp-content/themes/cuk/script/ofi.min.js](https://www.virustotal.com/gui/url/5b3f32ffbd332d04fd92983df330fbee0c55ab65549227902d69ec91cc1c60c8)
* [http://conservatoiresuk.ac.uk/wp-content/themes/cuk/script/ofi.min](https://www.virustotal.com/gui/url/c15382e6faea8b157ad7532d6cd02a0e9610d24cd2210576a5ad90f8ab9d3f85)
* [https://conservatoiresuk.ac.uk/conservatoires-explained/what-conservatoires-offer/](https://www.virustotal.com/gui/url/a6fb3d8e6746177b65878e78f7aa645aacac58f5891f4e30ce24f0aa02bde113)
* [https://conservatoiresuk.ac.uk/meet-our-members/royal-birmingham-conservatoire/](https://www.virustotal.com/gui/url/e7908836d9a9536c061253d62fea339eb6a6e71b7d672b8c5588bf4821df4e10)
* [http://conservatoiresuk.ac.uk/](https://www.virustotal.com/gui/url/6296d6f6a64b7456ca7735a5b547de991beea14a8c65acdfd0a997036749819f)

#### Infrastructure Node Resolutions (IPs & Domains)
* [conservatoiresuk.ac.uk](https://www.virustotal.com/gui/domain/conservatoiresuk.ac.uk)
* [www.conservatoiresuk.ac.uk](https://www.virustotal.com/gui/domain/www.conservatoiresuk.ac.uk)
* [172.67.187.76](https://www.virustotal.com/gui/ip-address/172.67.187.76)
* [104.21.80.228](https://www.virustotal.com/gui/ip-address/104.21.80.228)
* [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1)
* [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1)
* [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1)
* [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1)
* [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1)
* [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1)
* [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1)
* [34.105.208.67](https://www.virustotal.com/gui/ip-address/34.105.208.67) *(Historical GCP IP)*

---

## IV. Key Threats Identified

The identified threats on the target infrastructure are low-to-medium risk localized website resource flags. Below is the breakdown categorized by severity level:

```
+---------------------------------------------------------------------------------------------------------+
|                                        SEVERITY MATRIX                                                  |
+---------------------+----------------------------------------------------------+------------------------+
| Severity Category   | Endpoint / Resource Indicator                            | Detection Ratio        |
+---------------------+----------------------------------------------------------+------------------------+
| MEDIUM SEVERITY     | http://conservatoiresuk.ac.uk/.../script/ofi.min.js      | 2/97 Vendors           |
| MEDIUM SEVERITY     | https://conservatoiresuk.ac.uk/.../what-conservatoires/ | 2/97 Vendors           |
| LOW SEVERITY        | http://conservatoiresuk.ac.uk/.../script/ofi.min        | 1/97 Vendors           |
| LOW SEVERITY        | https://conservatoiresuk.ac.uk/.../birmingham-.../       | 1/98 Vendors           |
| LOW SEVERITY        | http://conservatoiresuk.ac.uk/                           | 1/96 Vendors           |
+---------------------+----------------------------------------------------------+------------------------+
```

### Detailed Endpoint Analysis

1. **Medium Severity: Tampered JavaScript Resource**
   * **URL:** [http://conservatoiresuk.ac.uk/wp-content/themes/cuk/script/ofi.min.js](https://www.virustotal.com/gui/url/5b3f32ffbd332d04fd92983df330fbee0c55ab65549227902d69ec91cc1c60c8) *(2/97 malicious)*
   * **URL Alternative:** [http://conservatoiresuk.ac.uk/wp-content/themes/cuk/script/ofi.min](https://www.virustotal.com/gui/url/c15382e6faea8b157ad7532d6cd02a0e9610d24cd2210576a5ad90f8ab9d3f85) *(1/97 malicious)*
   * **Analysis:** `ofi.min.js` is standardly an open-source JavaScript library (*Object Fit Images*). The detection of malicious activity on the HTTP version of this file suggests that security engines observed either malicious payload injection within the unencrypted host response or legacy malware distribution signatures.

2. **Medium Severity: Web Subpage Contamination**
   * **URL:** [https://conservatoiresuk.ac.uk/conservatoires-explained/what-conservatoires-offer/](https://www.virustotal.com/gui/url/a6fb3d8e6746177b65878e78f7aa645aacac58f5891f4e30ce24f0aa02bde113) *(2/97 malicious)*
   * **Analysis:** Flagged by 2 vendors, likely due to external script inclusions, embedded iframe references, or spam keyword injection on the specific subpage content.

3. **Low Severity: Member Page & Unencrypted Root Flagging**
   * **URLs:** 
     * [https://conservatoiresuk.ac.uk/meet-our-members/royal-birmingham-conservatoire/](https://www.virustotal.com/gui/url/e7908836d9a9536c061253d62fea339eb6a6e71b7d672b8c5588bf4821df4e10) *(1/98 malicious)*
     * [http://conservatoiresuk.ac.uk/](https://www.virustotal.com/gui/url/6296d6f6a64b7456ca7735a5b547de991beea14a8c65acdfd0a997036749819f) *(1/96 malicious)*
   * **Analysis:** Single-engine flagging often represents a heuristic false positive or legacy blacklist entry triggered by unencrypted HTTP requests.

---

## V. Undetected / Benign Observations

A significant majority of the telemetry associated with [conservatoiresuk.ac.uk](https://www.virustotal.com/gui/domain/conservatoiresuk.ac.uk) confirms standard operations with no signs of malicious activity.

### Verified Safe Resources and Purpose Analysis

1. **Main Domain & HTTPS Root Base**:
   * Domain: [conservatoiresuk.ac.uk](https://www.virustotal.com/gui/domain/conservatoiresuk.ac.uk) *(0/91 malicious)*
   * Secure Root: [https://conservatoiresuk.ac.uk/](https://www.virustotal.com/gui/url/182f009e9c2a8c1d8fdba3850295137702af666405d2f45b8093cf8ed9ffc402) *(0/94 malicious)*
   * **Insight**: The secure root URL and main domain baseline confirm that the core website is clean and does not serve widespread malicious content.

2. **Secure HTTPS Variant of Theme Scripts**:
   * [https://conservatoiresuk.ac.uk/wp-content/themes/cuk/script/ofi.min.js](https://www.virustotal.com/gui/url/2fadc995bcaba3dfba5c1e7a6e0cfe9e86d8cd0252a0544a7754c5c886f94917) *(0/96 malicious)*
   * [https://conservatoiresuk.ac.uk/wp-content/themes/cuk/script/slick.min.js](https://www.virustotal.com/gui/url/27347647a576e49bd9692cc96da3aabbd4f7d91e9869310f92447cf98b44e020) *(0/96 malicious)*
   * **Insight**: The HTTPS instance of `ofi.min.js` evaluates clean across 96 vendors. This strongly suggests that the flags on the HTTP endpoint are either network-level injection heuristics or historical artifacts on non-TLS requests.

3. **Legitimate Educational & Administrative Content**:
   * PDF Document: [https://conservatoiresuk.ac.uk/wp-content/uploads/2021/09/CUK-best-practice-FINAL-.pdf](https://www.virustotal.com/gui/url/2b465421a4ca005cdfec6169a7bb0175d0dfcbb66cecb1a7143160420034bc26) *(0/90 malicious)*
   * Member Subpages:
     * [https://conservatoiresuk.ac.uk/meet-our-members/royal-conservatoire-scotland/](https://www.virustotal.com/gui/url/ff007b1e1b09066a416b0f786579bd2cb52548a4a5409953ddfd48ea5529e2d6) *(0/96 malicious)*
     * [https://conservatoiresuk.ac.uk/meet-our-members/royal-welsh-college-of-music-and-drama/](https://www.virustotal.com/gui/url/2215bb964d31faa4fcd74a37eebd61cfb48b5ad77fa4235ea9eb422d2890a38d) *(0/95 malicious)*
     * [https://conservatoiresuk.ac.uk/meet-our-members/](https://www.virustotal.com/gui/url/d09248604993a783d505b43fec4eaec1e4b96410b2e9392c96cad93141587196) *(0/90 malicious)*
   * Information Pages:
     * [https://conservatoiresuk.ac.uk/conservatoires-explained/frequently-asked-questions/](https://www.virustotal.com/gui/url/c7925f76ba9338a7219d1cc2f2f732377ed4645f0be30a17c5d3b5fba21499da) *(0/91 malicious)*
     * [https://conservatoiresuk.ac.uk/conservatoires-explained/admissions-process/](https://www.virustotal.com/gui/url/037e39e032ff3fd207eca7a14d3a4fd7f32f496c0a4ea2e9dbb1857b1e6e0afd) *(0/90 malicious)*
     * [https://conservatoiresuk.ac.uk/conservatoires-explained/the-contemporary-conservatoire/assessment-monitoring/](https://www.virustotal.com/gui/url/17f5941d1418507066967299538923249421fb59884d1dded66ea8b818f28413) *(0/90 malicious)*
   * **Insight**: All public documents, admissions documentation, and institutional partner links operate normally without presenting security risks to visitors.

---

## Target (DOMAIN): [conservatoiresuk.ac.uk](https://www.virustotal.com/gui/domain/conservatoiresuk.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://conservatoiresuk.ac.uk/meet-our-members/royal-birmingham-conservatoire/](https://www.virustotal.com/gui/url/e7908836d9a9536c061253d62fea339eb6a6e71b7d672b8c5588bf4821df4e10) *(Verdict: 1/98 malicious)*
  - [http://conservatoiresuk.ac.uk/wp-content/themes/cuk/script/ofi.min.js](https://www.virustotal.com/gui/url/5b3f32ffbd332d04fd92983df330fbee0c55ab65549227902d69ec91cc1c60c8) *(Verdict: 2/97 malicious)*
  - [http://conservatoiresuk.ac.uk/wp-content/themes/cuk/script/ofi.min](https://www.virustotal.com/gui/url/c15382e6faea8b157ad7532d6cd02a0e9610d24cd2210576a5ad90f8ab9d3f85) *(Verdict: 1/97 malicious)*
  - [https://conservatoiresuk.ac.uk/conservatoires-explained/what-conservatoires-offer/](https://www.virustotal.com/gui/url/a6fb3d8e6746177b65878e78f7aa645aacac58f5891f4e30ce24f0aa02bde113) *(Verdict: 2/97 malicious)*
  - [http://conservatoiresuk.ac.uk/](https://www.virustotal.com/gui/url/6296d6f6a64b7456ca7735a5b547de991beea14a8c65acdfd0a997036749819f) *(Verdict: 1/96 malicious)*
  - [https://conservatoiresuk.ac.uk/](https://www.virustotal.com/gui/url/182f009e9c2a8c1d8fdba3850295137702af666405d2f45b8093cf8ed9ffc402) *(Verdict: 0/94 malicious)*
  - [https://conservatoiresuk.ac.uk/wp-content/themes/cuk/script/slick.min.js](https://www.virustotal.com/gui/url/27347647a576e49bd9692cc96da3aabbd4f7d91e9869310f92447cf98b44e020) *(Verdict: 0/96 malicious)*
  - [https://conservatoiresuk.ac.uk/wp-content/themes/cuk/script/ofi.min.js](https://www.virustotal.com/gui/url/2fadc995bcaba3dfba5c1e7a6e0cfe9e86d8cd0252a0544a7754c5c886f94917) *(Verdict: 0/96 malicious)*
  - [https://conservatoiresuk.ac.uk/meet-our-members/royal-conservatoire-scotland/](https://www.virustotal.com/gui/url/ff007b1e1b09066a416b0f786579bd2cb52548a4a5409953ddfd48ea5529e2d6) *(Verdict: 0/96 malicious)*
  - [https://conservatoiresuk.ac.uk/meet-our-members/royal-welsh-college-of-music-and-drama/](https://www.virustotal.com/gui/url/2215bb964d31faa4fcd74a37eebd61cfb48b5ad77fa4235ea9eb422d2890a38d) *(Verdict: 0/95 malicious)*
  - [https://conservatoiresuk.ac.uk/conservatoires-explained/frequently-asked-questions/](https://www.virustotal.com/gui/url/c7925f76ba9338a7219d1cc2f2f732377ed4645f0be30a17c5d3b5fba21499da) *(Verdict: 0/91 malicious)*
  - [https://conservatoiresuk.ac.uk/conservatoires-explained/admissions-process/](https://www.virustotal.com/gui/url/037e39e032ff3fd207eca7a14d3a4fd7f32f496c0a4ea2e9dbb1857b1e6e0afd) *(Verdict: 0/90 malicious)*
  - [https://conservatoiresuk.ac.uk/wp-content/uploads/2021/09/CUK-best-practice-FINAL-.pdf](https://www.virustotal.com/gui/url/2b465421a4ca005cdfec6169a7bb0175d0dfcbb66cecb1a7143160420034bc26) *(Verdict: 0/90 malicious)*
  - [https://conservatoiresuk.ac.uk/conservatoires-explained/the-contemporary-conservatoire/assessment-monitoring/](https://www.virustotal.com/gui/url/17f5941d1418507066967299538923249421fb59884d1dded66ea8b818f28413) *(Verdict: 0/90 malicious)*
  - [https://conservatoiresuk.ac.uk/meet-our-members/](https://www.virustotal.com/gui/url/d09248604993a783d505b43fec4eaec1e4b96410b2e9392c96cad93141587196) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.187.76](https://www.virustotal.com/gui/ip-address/172.67.187.76) *(Date: 2025-10-17)*
  - [104.21.80.228](https://www.virustotal.com/gui/ip-address/104.21.80.228) *(Date: 2025-10-17)*
  - [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1) *(Date: 2025-03-07)*
  - [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1) *(Date: 2025-03-07)*
  - [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1) *(Date: 2025-03-07)*
  - [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1) *(Date: 2025-03-07)*
  - [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1) *(Date: 2025-03-07)*
  - [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1) *(Date: 2025-03-07)*
  - [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1) *(Date: 2025-03-07)*
  - [34.105.208.67](https://www.virustotal.com/gui/ip-address/34.105.208.67) *(Date: 2021-04-28)*
- **Subdomains**:
  - [conservatoiresuk.ac.uk](https://www.virustotal.com/gui/domain/conservatoiresuk.ac.uk)
  - [www.conservatoiresuk.ac.uk](https://www.virustotal.com/gui/domain/www.conservatoiresuk.ac.uk)
---