# GTI Analysis Report
Generated on: 2026-07-31 12:10:54


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for `acmedsci.ac.uk`

---

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence evaluation of the domain [acmedsci.ac.uk](https://www.virustotal.com/gui/domain/acmedsci.ac.uk) (Academy of Medical Sciences) based on aggregated telemetry and graph analysis generated on 2026-07-31.

The overall security assessment verdict for the root domain [acmedsci.ac.uk](https://www.virustotal.com/gui/domain/acmedsci.ac.uk) stands at **UNDETECTED** (0/91 malicious vendor verdicts) with an initial baseline severity of **NONE**. However, deeper relational analysis reveals a critical risk indicator within the web application infrastructure. Specifically, an associated endpoint—[https://acmedsci.ac.uk/admin_assets/fileman/Uploads/Images/Yasmin/thorumns.html](https://www.virustotal.com/gui/url/0cf69d4be29b42049b80adcd720faa0f4c521339e1147c31db65a221bd99dc8e)—is explicitly flagged as **Malicious** by 7 security vendors.

The directory path structure (`/admin_assets/fileman/Uploads/Images/Yasmin/`) indicates an unauthorized file upload artifact, likely uploaded through an exploited or unauthenticated file management plugin (e.g., Fileman/ROXY Fileman). Adversaries frequently exploit file upload capabilities in web applications to deploy arbitrary HTML/JS files for phishing, defacement, drive-by downloads, or web shell staging while leveraging the high domain reputation of legitimate entities like the Academy of Medical Sciences.

Network mapping indicates that the primary domain utilizes Cloudflare reverse proxy services ([104.26.1.98](https://www.virustotal.com/gui/ip-address/104.26.1.98), [172.67.68.15](https://www.virustotal.com/gui/ip-address/172.67.68.15), [104.26.0.98](https://www.virustotal.com/gui/ip-address/104.26.0.98)), with historical direct host resolutions recorded on DigitalOcean infrastructure ([138.68.175.74](https://www.virustotal.com/gui/ip-address/138.68.175.74)) and legacy IP [212.67.214.80](https://www.virustotal.com/gui/ip-address/212.67.214.80). 

---

## II. Threat Actors and Campaigns

Currently, no specific Advanced Persistent Threat (APT) group or named Threat Actor (e.g., APT28, FIN7) has been explicitly attributed to this telemetry in public threat feeds. Furthermore, no formally designated cyber campaign string was present in the dataset.

However, based on threat intelligence tradecraft analysis, the Tactics, Techniques, and Procedures (TTPs) observed align with opportunistic web application exploitation and watering-hole / phishing infrastructure staging:

1. **Exploit Public-Facing Application (MITRE ATT&CK T1190):** Target selection and exploitation of web-based file management tools integrated into administrative asset management (`/admin_assets/fileman/`).
2. **Upload Malicious Content (MITRE ATT&CK T1608.002):** Staging arbitrary HTML resources (`thorumns.html`) nested inside deep image upload paths (`/Uploads/Images/Yasmin/`) to bypass simple file type checks or upload directory execution restrictions.
3. **Abuse of Trusted Domain Infrastructure:** Leveraging the institutional trust of [acmedsci.ac.uk](https://www.virustotal.com/gui/domain/acmedsci.ac.uk) to host content designed to evade automated email gateways and secure web gateways (SWGs).

---

## III. Actionable Summary

### Priority Remediation Steps

1. **Containment & Incident Response:**
   * Immediately purge the malicious file located at `/admin_assets/fileman/Uploads/Images/Yasmin/thorumns.html` from the web server document root.
   * Conduct a full file-integrity audit on the `/admin_assets/fileman/` directory tree to check for additional web shells, PHP backdoors, or unauthorized files.
2. **Vulnerability Remediation & Patching:**
   * Disable or restrict administrative access to the `fileman` asset utility. Ensure strict user authentication is enforced before accessing administrative media tools.
   * Implement strict server-side file upload validation (enforce MIME-type verification, extension whitelisting, and block executable/HTML script execution in public upload directories).
3. **Infrastructure Monitoring & Subdomain Hardening:**
   * Inspect exposure on administrative and access subdomains including [remote.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/remote.acmedsci.ac.uk), [legacy.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/legacy.acmedsci.ac.uk), and mail components ([webmail.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/webmail.acmedsci.ac.uk), [mail.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/mail.acmedsci.ac.uk)).

### YARA Rule Detection

The following YARA rule is designed to detect suspicious HTML files uploaded via web application file manager pathways:

```yara
rule Web_Fileman_Unauthorized_HTML_Upload {
    meta:
        description = "Detects suspicious HTML payloads staged within file manager upload directories"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium-High"
        target_entity = "acmedsci.ac.uk"
    strings:
        $path_ref1 = "fileman/Uploads" ascii wide nocase
        $path_ref2 = "admin_assets" ascii wide nocase
        $html_tag1 = "<html" ascii wide nocase
        $html_tag2 = "<script" ascii wide nocase
        $susp_filename = "thorumns.html" ascii wide nocase
    condition:
        ($susp_filename) or 
        (all of ($path_ref*) and any of ($html_tag*))
}
```

### Network Blocklist Candidates

**High-Risk Malicious Endpoints (Immediate Block / URL Filtering):**
* [https://acmedsci.ac.uk/admin_assets/fileman/Uploads/Images/Yasmin/thorumns.html](https://www.virustotal.com/gui/url/0cf69d4be29b42049b80adcd720faa0f4c521339e1147c31db65a221bd99dc8e)

**Historical Direct Server IP Candidates (Monitor / Audit Direct Access):**
* [138.68.175.74](https://www.virustotal.com/gui/ip-address/138.68.175.74) (DigitalOcean Host)
* [212.67.214.80](https://www.virustotal.com/gui/ip-address/212.67.214.80) (Legacy Resolution)

*Note: Shared CDN proxies ([104.26.1.98](https://www.virustotal.com/gui/ip-address/104.26.1.98), [172.67.68.15](https://www.virustotal.com/gui/ip-address/172.67.68.15), and [104.26.0.98](https://www.virustotal.com/gui/ip-address/104.26.0.98)) should be filtered at the URL/URI layer rather than wholesale IP blocks to avoid collateral impact.*

---

## IV. Key Threats Identified

### Medium-to-High Severity Threats

#### 1. Compromised Web Asset Path / Malicious HTML Hosting
* **URL Identifier:** [https://acmedsci.ac.uk/admin_assets/fileman/Uploads/Images/Yasmin/thorumns.html](https://www.virustotal.com/gui/url/0cf69d4be29b42049b80adcd720faa0f4c521339e1147c31db65a221bd99dc8e)
* **Verdict:** Flagged Malicious (7/71 Security Vendor Detections)
* **Severity:** **MEDIUM-HIGH**
* **Technical Analysis:** 
  The presence of `thorumns.html` under an image upload directory managed by a file management tool (`/admin_assets/fileman/Uploads/Images/`) indicates a successful arbitrary file upload bypass. Threat actors leverage HTML files uploaded to legitimate academic domains to bypass secure email gateways, execute credential phishing, host malicious web scripts, or establish initial redirection nodes for malware campaigns. The non-standard path subfolder `/Yasmin/` points to potential user directory creation or web shell staging.

---

## V. Undetected/Benign Observations

### Root Domain & Core Application
The target apex domain [acmedsci.ac.uk](https://www.virustotal.com/gui/domain/acmedsci.ac.uk) maintains a clean vendor score (0/91), indicating that the main domain has not been globally blacklisted by security vendors. Standard website entry points evaluated as benign include:
* [https://acmedsci.ac.uk/](https://www.virustotal.com/gui/url/eb478b9b8ee206e2d84386ea7ed36c46eac629ce08b641ac30320a1533305b0e) (0/92)
* [http://www.acmedsci.ac.uk/](https://www.virustotal.com/gui/url/a10a2886afdc43c34133ffa601b69c7c8091da7ae1abb219fd973b34df7fc76c) (0/92)
* [http://acmedsci.ac.uk/](https://www.virustotal.com/gui/url/7281ea97850c159ad0d74477fe7f15c609bf34e909c6aab05c301d38e210a35c) (0/92)

### Legitimate Business Content URLs
Multiple legitimate public resources, directory pages, research projects, and downloadable publication files were evaluated and confirmed clean across detection engines:
* **Fellows Directory Pages:** [https://acmedsci.ac.uk/fellows/fellows-directory/ordinary-fellows/fellow/Professor-John-Harris-0005702](https://www.virustotal.com/gui/url/640e0e1deb31873161a4eaa3cc3a0599444a1f257d6e2ade3033cd1c7416eb1c) and [https://acmedsci.ac.uk/fellows/fellows-directory/ordinary-fellows/fellow/Nicola%20J-Curtin-0033z000030vLKbAAM](https://www.virustotal.com/gui/url/6dc26d13b01ebcbef88944d85970a53ec3c1d04f1e02d47d954242565d7be473).
* **Policy & Events Pages:** [https://acmedsci.ac.uk/policy/policy-projects/multidisciplinary-research-in-epidemic-preparedness-and-response-](https://www.virustotal.com/gui/url/679d21f1626d8718f048fd19276787fc563983c31873dde8e2c9bc2a6f61f8c7), [https://acmedsci.ac.uk/more/events/forum-sir-colin-dollery-lecture-2026?utm_source=toolkit&utm_medium=social&utm_campaign=scd-lecture-toolkit](https://www.virustotal.com/gui/url/259f8b6b75e725aac305764c99aff6f7ca90a3eb8bdb06d463d4ac564a29524d), [https://acmedsci.ac.uk/policy/policy-projects/animals-containing-human-material](https://www.virustotal.com/gui/url/a97ecb613dca0bbdf756e7e477ea5eb197ecdcbf741a38d15ce0b7a7004c8481), [https://acmedsci.ac.uk/policy/policy-projects/treating-influenza](https://www.virustotal.com/gui/url/d8b345a750ca5004b633ae6e79840be76c2601cc4325cf54ca6ac276d3efb5e1), and [https://acmedsci.ac.uk/policy/policy-projects/future-proofing-uk-health-research](https://www.virustotal.com/gui/url/7a340e98b64909f0082a112999328f90b952a4dd3ed426f91351180feda6379b).
* **Document File Downloads:** Policy report PDFs under endpoints [https://acmedsci.ac.uk/file-download/39025244](https://www.virustotal.com/gui/url/3b9f6008b2cfce4d336ff4b1d5fe68f3e862852d8ecbba2ab186118b59c1b4a6), [https://acmedsci.ac.uk/file-download/24858714](https://www.virustotal.com/gui/url/86896399e43d70cbd0a147dae2c9f1b45059916682f42956ffe537f69e298755), [https://acmedsci.ac.uk/file-download/74634438](https://www.virustotal.com/gui/url/73bc10abf1fe911b84feeaf80f96f59dbee604315ce3fb711a0aa73689878429), and [https://acmedsci.ac.uk/file-download/22836484](https://www.virustotal.com/gui/url/84404664a3a3c33622e861c2e1eca62bbd4b4120258c9e5e6d74905ec8c9774f).

### Associated Subdomain Attack Surface Analysis
The organizational attack surface contains several functional subdomains. While unflagged, they represent key architectural components that should be continuously monitored:
* **Remote Access & Management:** [remote.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/remote.acmedsci.ac.uk) and [legacy.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/legacy.acmedsci.ac.uk).
* **Mail Infrastructure:** [mail.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/mail.acmedsci.ac.uk), [mail1.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/mail1.acmedsci.ac.uk), [webmail.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/webmail.acmedsci.ac.uk), [autodiscover.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.acmedsci.ac.uk), [email.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/email.acmedsci.ac.uk), and [info.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/info.acmedsci.ac.uk).
* **Web Services & Specialized Portals:** [www.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/www.acmedsci.ac.uk), [latest.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/latest.acmedsci.ac.uk), [elect2.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/elect2.acmedsci.ac.uk), and [covidpipeline.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/covidpipeline.acmedsci.ac.uk).

---

## Target (DOMAIN): [acmedsci.ac.uk](https://www.virustotal.com/gui/domain/acmedsci.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://acmedsci.ac.uk/admin_assets/fileman/Uploads/Images/Yasmin/thorumns.html](https://www.virustotal.com/gui/url/0cf69d4be29b42049b80adcd720faa0f4c521339e1147c31db65a221bd99dc8e) *(Verdict: 7/71 malicious)*
  - [https://acmedsci.ac.uk/](https://www.virustotal.com/gui/url/eb478b9b8ee206e2d84386ea7ed36c46eac629ce08b641ac30320a1533305b0e) *(Verdict: 0/92 malicious)*
  - [https://acmedsci.ac.uk/fellows/fellows-directory/ordinary-fellows/fellow/Professor-John-Harris-0005702](https://www.virustotal.com/gui/url/640e0e1deb31873161a4eaa3cc3a0599444a1f257d6e2ade3033cd1c7416eb1c) *(Verdict: 0/92 malicious)*
  - [http://www.acmedsci.ac.uk/](https://www.virustotal.com/gui/url/a10a2886afdc43c34133ffa601b69c7c8091da7ae1abb219fd973b34df7fc76c) *(Verdict: 0/92 malicious)*
  - [http://acmedsci.ac.uk/](https://www.virustotal.com/gui/url/7281ea97850c159ad0d74477fe7f15c609bf34e909c6aab05c301d38e210a35c) *(Verdict: 0/92 malicious)*
  - [https://acmedsci.ac.uk/fellows/fellows-directory/ordinary-fellows/fellow/Nicola%20J-Curtin-0033z000030vLKbAAM](https://www.virustotal.com/gui/url/6dc26d13b01ebcbef88944d85970a53ec3c1d04f1e02d47d954242565d7be473) *(Verdict: 0/92 malicious)*
  - [https://acmedsci.ac.uk/policy/policy-projects/multidisciplinary-research-in-epidemic-preparedness-and-response-](https://www.virustotal.com/gui/url/679d21f1626d8718f048fd19276787fc563983c31873dde8e2c9bc2a6f61f8c7) *(Verdict: 0/91 malicious)*
  - [https://acmedsci.ac.uk/more/events/forum-sir-colin-dollery-lecture-2026?utm_source=toolkit&utm_medium=social&utm_campaign=scd-lecture-toolkit](https://www.virustotal.com/gui/url/259f8b6b75e725aac305764c99aff6f7ca90a3eb8bdb06d463d4ac564a29524d) *(Verdict: 0/92 malicious)*
  - [https://acmedsci.ac.uk/policy/policy-projects/animals-containing-human-material](https://www.virustotal.com/gui/url/a97ecb613dca0bbdf756e7e477ea5eb197ecdcbf741a38d15ce0b7a7004c8481) *(Verdict: 0/93 malicious)*
  - [https://acmedsci.ac.uk/file-download/39025244](https://www.virustotal.com/gui/url/3b9f6008b2cfce4d336ff4b1d5fe68f3e862852d8ecbba2ab186118b59c1b4a6) *(Verdict: 0/93 malicious)*
  - [https://acmedsci.ac.uk/file-download/24858714](https://www.virustotal.com/gui/url/86896399e43d70cbd0a147dae2c9f1b45059916682f42956ffe537f69e298755) *(Verdict: 0/92 malicious)*
  - [https://acmedsci.ac.uk/policy/policy-projects/treating-influenza](https://www.virustotal.com/gui/url/d8b345a750ca5004b633ae6e79840be76c2601cc4325cf54ca6ac276d3efb5e1) *(Verdict: 0/92 malicious)*
  - [https://acmedsci.ac.uk/file-download/74634438](https://www.virustotal.com/gui/url/73bc10abf1fe911b84feeaf80f96f59dbee604315ce3fb711a0aa73689878429) *(Verdict: 0/91 malicious)*
  - [https://acmedsci.ac.uk/policy/policy-projects/future-proofing-uk-health-research](https://www.virustotal.com/gui/url/7a340e98b64909f0082a112999328f90b952a4dd3ed426f91351180feda6379b) *(Verdict: 0/91 malicious)*
  - [https://acmedsci.ac.uk/file-download/22836484](https://www.virustotal.com/gui/url/84404664a3a3c33622e861c2e1eca62bbd4b4120258c9e5e6d74905ec8c9774f) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [104.26.1.98](https://www.virustotal.com/gui/ip-address/104.26.1.98) *(Date: 2024-06-23)*
  - [172.67.68.15](https://www.virustotal.com/gui/ip-address/172.67.68.15) *(Date: 2024-06-23)*
  - [104.26.0.98](https://www.virustotal.com/gui/ip-address/104.26.0.98) *(Date: 2024-06-23)*
  - [138.68.175.74](https://www.virustotal.com/gui/ip-address/138.68.175.74) *(Date: 2019-11-13)*
  - [212.67.214.80](https://www.virustotal.com/gui/ip-address/212.67.214.80) *(Date: 2014-12-21)*
- **Subdomains**:
  - [legacy.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/legacy.acmedsci.ac.uk)
  - [info.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/info.acmedsci.ac.uk)
  - [email.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/email.acmedsci.ac.uk)
  - [latest.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/latest.acmedsci.ac.uk)
  - [autodiscover.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.acmedsci.ac.uk)
  - [remote.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/remote.acmedsci.ac.uk)
  - [mail1.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/mail1.acmedsci.ac.uk)
  - [webmail.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/webmail.acmedsci.ac.uk)
  - [mail.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/mail.acmedsci.ac.uk)
  - [elect2.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/elect2.acmedsci.ac.uk)
  - [covidpipeline.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/covidpipeline.acmedsci.ac.uk)
  - [acmedsci.ac.uk](https://www.virustotal.com/gui/domain/acmedsci.ac.uk)
  - [www.acmedsci.ac.uk](https://www.virustotal.com/gui/domain/www.acmedsci.ac.uk)
---