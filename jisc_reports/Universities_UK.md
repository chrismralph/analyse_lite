# GTI Analysis Report
Generated on: 2026-07-31 13:40:31


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Assessment of UK Academic Infrastructure

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date of Assessment:** 2026-07-31  

---

## I. Executive Summary

This Executive Risk Report provides an in-depth threat intelligence analysis of aggregated VirusTotal and Google Threat Intelligence (GTI) data targeting seventeen primary domain assets within the United Kingdom academic and higher education sector (`.ac.uk`). 

Across all evaluated target domain assets—including core administrative and collaborative platforms such as [universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/universitiesuk.ac.uk), [international.ac.uk](https://www.virustotal.com/gui/domain/international.ac.uk), [researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/researcherdevelopmentconcordat.ac.uk), and [uniswales.ac.uk](https://www.virustotal.com/gui/domain/uniswales.ac.uk)—the baseline vendor consensus assessment verdict is **UNDETECTED** with a **NONE** threat severity classification. Out of 91 participating security vendors, zero security engines flagged the target root domains as malicious or suspicious.

### Key Assessment Trends:
1. **Clean Reputation Baseline:** 100% of the root domains evaluated currently hold an undetected vendor status across global threat telemetry engines.
2. **Shared Hosting and Cloud CDN Reliance:** Threat telemetry reveals substantial reliance on shared web hosting and Cloud Delivery Networks (CDNs). Network infrastructure resolution data points to shared IP spaces, such as AWS hosting at [54.225.228.122](https://www.virustotal.com/gui/ip-address/54.225.228.122) (shared across [hew.ac.uk](https://www.virustotal.com/gui/domain/hew.ac.uk), [meddyliwchamgymru.ac.uk](https://www.virustotal.com/gui/domain/meddyliwchamgymru.ac.uk), [researchwales.ac.uk](https://www.virustotal.com/gui/domain/researchwales.ac.uk), and [thinkwales.ac.uk](https://www.virustotal.com/gui/domain/thinkwales.ac.uk)) and cPanel/shared hosting infrastructure at [77.72.4.90](https://www.virustotal.com/gui/ip-address/77.72.4.90) (shared across [heevents.ac.uk](https://www.virustotal.com/gui/domain/heevents.ac.uk), [researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/researcherdevelopmentconcordat.ac.uk), and [uniswales.ac.uk](https://www.virustotal.com/gui/domain/uniswales.ac.uk)).
3. **Low-Risk Communicating Artifacts:** File artifacts observed in communication with targeted web servers (e.g., standard PDF reports, Word documents, and system temporary files) show clean engine verdicts (0 malicious flags).

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
Based strictly on the aggregated threat intelligence dataset, **no active Threat Actors** have been attributed to the target infrastructure or associated communication streams. 

### Campaign Analysis
No targeted cyber-espionage, ransomware, or phishing campaigns were detected interacting directly with the listed assets. However, an analysis of the organizational context indicates that higher education bodies remain high-value targets for Advanced Persistent Threats (APTs) seeking intellectual property, research data, and credential harvesting. 

#### Exposure & Vulnerability Risk Analysis:
* **Shared Infrastructure Risks:** Web properties hosted on legacy shared IP addresses (such as [80.85.89.21](https://www.virustotal.com/gui/ip-address/80.85.89.21) linked to [europeunit.ac.uk](https://www.virustotal.com/gui/domain/europeunit.ac.uk) and [international.ac.uk](https://www.virustotal.com/gui/domain/international.ac.uk)) share hosting resources with third parties. A compromise on a neighboring site on shared infrastructure could expose these academic bodies to cross-site contamination or co-location risks.
* **Exposed Administrative Interfaces:** Subdomains such as [cpanel.heevents.ac.uk](https://www.virustotal.com/gui/domain/cpanel.heevents.ac.uk), [webmail.heevents.ac.uk](https://www.virustotal.com/gui/domain/webmail.heevents.ac.uk), [cpanel.researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/cpanel.researcherdevelopmentconcordat.ac.uk), and [webmail.researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/webmail.researcherdevelopmentconcordat.ac.uk) present public-facing administrative endpoints that are subject to automated brute-force attempts and credential spraying.

---

## III. Actionable Summary

### Prioritized Remediation & Risk Mitigation Steps

1. **Implement Continuous Subdomain Monitoring:** Audit exposed administrative interfaces, such as [cpanel.heevents.ac.uk](https://www.virustotal.com/gui/domain/cpanel.heevents.ac.uk) and [cpanel.researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/cpanel.researcherdevelopmentconcordat.ac.uk). Ensure multi-factor authentication (MFA) is strictly enforced and restrict cPanel access via IP whitelisting where feasible.
2. **Review Shared Hosting Infrastructure:** Audit assets hosted on multi-tenant server infrastructure ([54.225.228.122](https://www.virustotal.com/gui/ip-address/54.225.228.122), [77.72.4.90](https://www.virustotal.com/gui/ip-address/77.72.4.90), and [80.85.89.21](https://www.virustotal.com/gui/ip-address/80.85.89.21)) to verify isolate-level file permissions and prevent cross-site contamination.
3. **Content Security Policy (CSP) & SSL Enforcement:** Ensure legacy HTTP-accessible links (e.g., [http://concordats.ac.uk/](https://www.virustotal.com/gui/url/61992dbc9db872affd7289aa71a79f016f9a890b6df00595a0131a8e8d44ea25), [http://europeunit.ac.uk/](https://www.virustotal.com/gui/url/6c6b2b76c87c8dccaa0ef98901876a80f9ab9dadaa216e675f3e0c6ea7d2d4ae), and [http://hew.ac.uk/](https://www.virustotal.com/gui/url/e920eed528d40a13b9bc8b51b7ccfdd82fa07eccc0a1b006e2d2ff494784104f)) enforce HTTP Strict Transport Security (HSTS) and automatically redirect to secure HTTPS endpoints.

### Proactive Threat Hunting YARA Rules

The following draft YARA rules provide operational threat hunting capabilities for document artifacts and suspicious file patterns observed interacting with academic hosting infrastructure:

```yara
rule Academic_Document_Threat_Hunter {
    meta:
        description = "Proactive threat hunting for suspicious Office and PDF documents communicating with educational infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "GTI Academic Infrastructure Assessment"
        severity = "Low"

    strings:
        // Zip Magic Header for OpenXML (.docx)
        $pk_header = { 50 4B 03 04 }
        
        // PDF Magic Header
        $pdf_header = { 25 50 44 46 2D }
        
        // Embedded VBA Macros or Executable Streams in OpenXML/PDF
        $vba_dir = "word/vbaProject.bin" ascii
        $js_action = "/JavaScript" ascii wide
        $auto_open = "AutoOpen" ascii wide case_insensitive

    condition:
        ($pk_header at 0 and ($vba_dir or $auto_open)) or
        ($pdf_header at 0 and $js_action)
}

rule Suspicious_Linux_Temp_File_Artifact {
    meta:
        description = "Detects generic temporary file artifacts in Linux system paths similar to observed server communication artifacts"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"

    strings:
        $tmp_path = "/tmp/tmp" ascii
        $elf_magic = { 7F 45 4C 46 }

    condition:
        $elf_magic at 0 and $tmp_path
}
```

### Infrastructure Monitoring Candidates (IPs & Domains)

While all identified assets currently retain benign verdicts, the following IP addresses and domains are identified as key infrastructure candidates for regular network security monitoring due to their role as shared resolution endpoints or administrative interfaces:

#### IP Resolution Candidates:
* [54.225.228.122](https://www.virustotal.com/gui/ip-address/54.225.228.122) (AWS Shared Hosting)
* [77.72.4.90](https://www.virustotal.com/gui/ip-address/77.72.4.90) (Shared Web Hosting Endpoint)
* [80.85.89.21](https://www.virustotal.com/gui/ip-address/80.85.89.21) (Legacy Resolution Server)
* [91.204.209.211](https://www.virustotal.com/gui/ip-address/91.204.209.211) (Pharmacy Schools Council Endpoint)
* [185.181.117.146](https://www.virustotal.com/gui/ip-address/185.181.117.146) (Researcher Development Concordat Host)
* [91.238.163.149](https://www.virustotal.com/gui/ip-address/91.238.163.149) (Unis Wales Server)
* [172.66.161.171](https://www.virustotal.com/gui/ip-address/172.66.161.171) (Cloudflare CDN Node)
* [104.20.22.142](https://www.virustotal.com/gui/ip-address/104.20.22.142) (Cloudflare CDN Node)
* [35.214.60.93](https://www.virustotal.com/gui/ip-address/35.214.60.93) (GCP Hosting Endpoint)

#### High-Exposure Administrative Subdomains:
* [cpanel.heevents.ac.uk](https://www.virustotal.com/gui/domain/cpanel.heevents.ac.uk)
* [webmail.heevents.ac.uk](https://www.virustotal.com/gui/domain/webmail.heevents.ac.uk)
* [cpanel.researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/cpanel.researcherdevelopmentconcordat.ac.uk)
* [webmail.researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/webmail.researcherdevelopmentconcordat.ac.uk)
* [sip.mscassessment.ac.uk](https://www.virustotal.com/gui/domain/sip.mscassessment.ac.uk)
* [sip.pharmacyschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/sip.pharmacyschoolscouncil.ac.uk)
* [sip.uniswales.ac.uk](https://www.virustotal.com/gui/domain/sip.uniswales.ac.uk)

---

## IV. Key Threats Identified

A rigorous analysis of all communicated files and URLs reveals **no Critical, High, or Medium severity threats**. The files observed communicating with the target infrastructure represent benign legitimate documentation and operational temporary files.

### Low / Informational Threat Artifacts (Communicating Files)

1. **[/tmp/tmpuYwYEl.tmp (0441d2578912...)](https://www.virustotal.com/gui/file/0441d25789120f6a516bc89e70e9909d15f300ec073bc9ebba75073994678dd7)**
   * **Severity:** INFORMATIONAL
   * **Verdict:** 0/74 Vendor Detections (Undetected)
   * **Context:** Temporary file observed communicating with [universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/universitiesuk.ac.uk). Likely generated during standard web application processes or automated server backend routines.

2. **[Generic 10 days professional development FAQ 5.7.24_final.docx (ac630b57139f...)](https://www.virustotal.com/gui/file/ac630b57139f53075f62d2719119853cea7198deba7523639986cf14deaf2942)**
   * **Severity:** INFORMATIONAL
   * **Verdict:** 0/78 Vendor Detections (Undetected)
   * **Context:** Document file associated with [researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/researcherdevelopmentconcordat.ac.uk). Contains administrative FAQ content for professional development programs.

3. **[Higher-Education-Online-Safeguarding-Self-Review-Tool%202019.pdf (29ea2c0abeb5...)](https://www.virustotal.com/gui/file/29ea2c0abeb544e986b1212396a4a1d1169dee08d762ba7db75580d75aa3df80)**
   * **Severity:** INFORMATIONAL
   * **Verdict:** 0/75 Vendor Detections (Undetected)
   * **Context:** Standard PDF resource published by [universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/universitiesuk.ac.uk) detailing safeguarding self-review guidelines.

4. **[2015-16-uon-annual-statement-on-research-integrity-to-the-council.pdf (5911dcdda500...)](https://www.virustotal.com/gui/file/5911dcdda500c03c1b9042a3b9370ee8a024c63bac2be5fe02ed1eca723b7d93)**
   * **Severity:** INFORMATIONAL
   * **Verdict:** 0/75 Vendor Detections (Undetected)
   * **Context:** Academic PDF report published via [universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/universitiesuk.ac.uk).

---

## V. Undetected/Benign Observations

All seventeen primary target domains reviewed in this evaluation have been verified as benign by vendor engine consensus. Below is an analytical breakdown of these undetected domains, their network communications, and infrastructure profiles:

### 1. Primary Target Domain Assessments

* **[auc.ac.uk](https://www.virustotal.com/gui/domain/auc.ac.uk)**  
  * **Verdict:** 0/91 | **Severity:** NONE  
  * **Notes:** Academic domain with no malicious network resolutions or flagged URL associations.

* **[bigidea.ac.uk](https://www.virustotal.com/gui/domain/bigidea.ac.uk)**  
  * **Verdict:** 0/91 | **Severity:** NONE  
  * **Notes:** Standalone domain exhibiting no malicious activity telemetry.

* **[concordat.ac.uk](https://www.virustotal.com/gui/domain/concordat.ac.uk)**  
  * **Verdict:** 0/91 | **Severity:** NONE  
  * **Notes:** Fully clean status across security engines.

* **[concordats.ac.uk](https://www.virustotal.com/gui/domain/concordats.ac.uk)**  
  * **Verdict:** 0/91 | **Severity:** NONE  
  * **Associated URLs:** [http://concordats.ac.uk/](https://www.virustotal.com/gui/url/61992dbc9db872affd7289aa71a79f016f9a890b6df00595a0131a8e8d44ea25) (0/96 malicious).

* **[europeunit.ac.uk](https://www.virustotal.com/gui/domain/europeunit.ac.uk)**  
  * **Verdict:** 0/91 | **Severity:** NONE  
  * **Associated URLs:** [http://europeunit.ac.uk/](https://www.virustotal.com/gui/url/6c6b2b76c87c8dccaa0ef98901876a80f9ab9dadaa216e675f3e0c6ea7d2d4ae) (0/92), [https://europeunit.ac.uk/](https://www.virustotal.com/gui/url/222598b21a02e83890ea63e7c9e530326fc142844e496f725ca148146f5bc46b) (0/92).  
  * **Resolutions:** IP [80.85.89.21](https://www.virustotal.com/gui/ip-address/80.85.89.21) (Historical: 2015-08-07).  
  * **Subdomains:** [europeunit.ac.uk](https://www.virustotal.com/gui/domain/europeunit.ac.uk), [www.europeunit.ac.uk](https://www.virustotal.com/gui/domain/www.europeunit.ac.uk).

* **[healthcarescience.ac.uk](https://www.virustotal.com/gui/domain/healthcarescience.ac.uk)**  
  * **Verdict:** 0/91 | **Severity:** NONE  
  * **Notes:** Inactive or benign target with zero malicious indicators.

* **[heevents.ac.uk](https://www.virustotal.com/gui/domain/heevents.ac.uk)**  
  * **Verdict:** 0/91 | **Severity:** NONE  
  * **Associated URLs:** [https://heevents.ac.uk/](https://www.virustotal.com/gui/url/30158cbfa062f150fa229731b4fd080c231700e54007e23a1b5f065183f02c0b) (0/90).  
  * **Resolutions:** [185.199.220.66](https://www.virustotal.com/gui/ip-address/185.199.220.66), [77.72.4.90](https://www.virustotal.com/gui/ip-address/77.72.4.90).  
  * **Subdomains:** [webdisk.heevents.ac.uk](https://www.virustotal.com/gui/domain/webdisk.heevents.ac.uk), [cpanel.heevents.ac.uk](https://www.virustotal.com/gui/domain/cpanel.heevents.ac.uk), [webmail.heevents.ac.uk](https://www.virustotal.com/gui/domain/webmail.heevents.ac.uk), [cpcalendars.heevents.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.heevents.ac.uk), [www.heevents.ac.uk](https://www.virustotal.com/gui/domain/www.heevents.ac.uk), [mail.heevents.ac.uk](https://www.virustotal.com/gui/domain/mail.heevents.ac.uk), [cpcontacts.heevents.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.heevents.ac.uk).

* **[hew.ac.uk](https://www.virustotal.com/gui/domain/hew.ac.uk)**  
  * **Verdict:** 0/91 | **Severity:** NONE  
  * **Associated URLs:** [https://hew.ac.uk/](https://www.virustotal.com/gui/url/0582d85270bba434bd3288ab2b231fb9541163c4ba20076e0a20853eed49d024) (0/92), [http://hew.ac.uk/](https://www.virustotal.com/gui/url/e920eed528d40a13b9bc8b51b7ccfdd82fa07eccc0a1b006e2d2ff494784104f) (0/92).  
  * **Resolutions:** [54.225.228.122](https://www.virustotal.com/gui/ip-address/54.225.228.122).  
  * **Subdomains:** [hew.ac.uk](https://www.virustotal.com/gui/domain/hew.ac.uk), [surveys.hew.ac.uk](https://www.virustotal.com/gui/domain/surveys.hew.ac.uk), [hew08.hew.ac.uk](https://www.virustotal.com/gui/domain/hew08.hew.ac.uk), [www.hew.ac.uk](https://www.virustotal.com/gui/domain/www.hew.ac.uk).

* **[international.ac.uk](https://www.virustotal.com/gui/domain/international.ac.uk)**  
  * **Verdict:** 0/91 | **Severity:** NONE  
  * **Associated URLs:** [https://international.ac.uk/](https://www.virustotal.com/gui/url/a271eccbf6198c06021cca328594af19358f567b34fd32c99c5384ed73c555b5) (0/92), [http://sciencewithoutborders.international.ac.uk/](https://www.virustotal.com/gui/url/84be314c94bc8c0943f8f0d69b368109ca7d9012ba09c4db69aa1e8de4f055a7) (0/92), [https://go.international.ac.uk/](https://www.virustotal.com/gui/url/47866fa6d24047c45059e417c006e3426d854f5313fdc188d5251fdffbf08bcc) (0/92), [http://go.international.ac.uk/](https://www.virustotal.com/gui/url/48f72d63028428047669e711e8c1c755ec17708586b3855e069d8088c5a9d770) (0/92), [https://sciencewithoutborders.international.ac.uk/](https://www.virustotal.com/gui/url/769b57eeb15eb7cb71e6feda871b16076fa5c5accba8894ff5285c0d98e275e1) (0/92), [http://heglobal.international.ac.uk/](https://www.virustotal.com/gui/url/a2c60e1f48ee67b478fff3e5d2941642963fe5051a09622c08e032c6c7d30f0b) (0/92), [http://international.ac.uk/](https://www.virustotal.com/gui/url/c8d6e6ccf3a8caa3ceb963b2a329596fefe63b16d42479b1ed4a1e1388ad8d31) (0/92), [https://heglobal.international.ac.uk/](https://www.virustotal.com/gui/url/2aa4682ee78b04c18b70e9ca24a272ff0cbf8d3fba63e3c89919338e962bc1f8) (0/92), [http://international.ac.uk/member-services/country-profiles.aspx](https://www.virustotal.com/gui/url/3440ea934d5c607889d5181135b77041717479c86178468d1db4768cffb8d2a4) (0/98).  
  * **Resolutions:** [23.185.0.3](https://www.virustotal.com/gui/ip-address/23.185.0.3), [194.80.105.31](https://www.virustotal.com/gui/ip-address/194.80.105.31), [23.101.75.129](https://www.virustotal.com/gui/ip-address/23.101.75.129), [80.85.89.21](https://www.virustotal.com/gui/ip-address/80.85.89.21).  
  * **Subdomains:** [international.ac.uk](https://www.virustotal.com/gui/domain/international.ac.uk), [csfuk.international.ac.uk](https://www.virustotal.com/gui/domain/csfuk.international.ac.uk), [sciencewithoutborders.international.ac.uk](https://www.virustotal.com/gui/domain/sciencewithoutborders.international.ac.uk), [heglobal.international.ac.uk](https://www.virustotal.com/gui/domain/heglobal.international.ac.uk), [www.international.ac.uk](https://www.virustotal.com/gui/domain/www.international.ac.uk), [go.international.ac.uk](https://www.virustotal.com/gui/domain/go.international.ac.uk).

* **[meddyliwchamgymru.ac.uk](https://www.virustotal.com/gui/domain/meddyliwchamgymru.ac.uk)**  
  * **Verdict:** 0/91 | **Severity:** NONE  
  * **Resolutions:** [54.225.228.122](https://www.virustotal.com/gui/ip-address/54.225.228.122).

* **[mscassessment.ac.uk](https://www.virustotal.com/gui/domain/mscassessment.ac.uk)**  
  * **Verdict:** 0/91 | **Severity:** NONE  
  * **Subdomains:** [sip.mscassessment.ac.uk](https://www.virustotal.com/gui/domain/sip.mscassessment.ac.uk).

* **[pharmacyschools.ac.uk](https://www.virustotal.com/gui/domain/pharmacyschools.ac.uk)**  
  * **Verdict:** 0/91 | **Severity:** NONE

* **[pharmacyschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/pharmacyschoolscouncil.ac.uk)**  
  * **Verdict:** 0/91 | **Severity:** NONE  
  * **Associated URLs:** [https://www.pharmacyschoolscouncil.ac.uk/](https://www.virustotal.com/gui/url/9d4831d2610cad14b7e667ee03bf688466fc7968379d5176969ded08e0530ea6) (0/93), [http://www.pharmacyschoolscouncil.ac.uk/](https://www.virustotal.com/gui/url/dc0baea87952a5f62f38e59bd4f7515bab7bf26a0c267af3aee3dfc3cfe4d14e) (0/91).  
  * **Resolutions:** [91.204.209.211](https://www.virustotal.com/gui/ip-address/91.204.209.211), [185.151.28.163](https://www.virustotal.com/gui/ip-address/185.151.28.163), [40.108.163.43](https://www.virustotal.com/gui/ip-address/40.108.163.43).  
  * **Subdomains:** [sip.pharmacyschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/sip.pharmacyschoolscouncil.ac.uk), [www.pharmacyschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/www.pharmacyschoolscouncil.ac.uk).

* **[researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/researcherdevelopmentconcordat.ac.uk)**  
  * **Verdict:** 0/91 | **Severity:** NONE  
  * **Associated URLs:** [https://researcherdevelopmentconcordat.ac.uk/](https://www.virustotal.com/gui/url/4ffd6cb9036a802bb34b9f8d1d2afdd2317135331afd692842a0e1a0625ec321) (0/92), [http://researcherdevelopmentconcordat.ac.uk/](https://www.virustotal.com/gui/url/b7df35ccb670c600dbc95cbcf9d425ab48bb201c1def500e4a17c4fd767506f1) (0/93), [https://researcherdevelopmentconcordat.ac.uk/wp-content/uploads/2022/01/History-of-the-Concordat.pdf](https://www.virustotal.com/gui/url/cfb76124ac92146ee725ebd520510c3d852d7264f87953c52ba2cedab65f40e0) (0/98), [https://researcherdevelopmentconcordat.ac.uk/wp-content/uploads/2022/01/Researcher-Development-Concordat_Sept2019-1.pdf](https://www.virustotal.com/gui/url/e32d2f62ac6a789a5283ccaf2a16866c458efad1b2fd1a98a19af06f465a55a3) (0/96), [https://researcherdevelopmentconcordat.ac.uk/british-academy-pilots-network-for-early-career-researchers/](https://www.virustotal.com/gui/url/d67ffea1f24d27f840137b12de89830d95776ec88fa04114ff80715e938c633b) (0/92), [https://researcherdevelopmentconcordat.ac.uk/news/](https://www.virustotal.com/gui/url/1e8df56b8449e4b27f473134b63bcdb876fc0034fa5d5def265d8e088acbbe21) (0/90), [https://researcherdevelopmentconcordat.ac.uk/wp-content/uploads/2022/04/Highlight-Report-Concordat-to-Support-the-Career-Development-of-Researchers-March-2022.pdf](https://www.virustotal.com/gui/url/a009cc5f4901bb0f80badaa4542c71a0a5d7f69ad9d2c4eec8a32a529505a64c) (0/90), [2e8b1df78619c7f77a96f4039c7172b3eafe61f5085aafcf153cbc4c5ecd6f54](https://www.virustotal.com/gui/url/2e8b1df78619c7f77a96f4039c7172b3eafe61f5085aafcf153cbc4c5ecd6f54) (Undetected), [https://researcherdevelopmentconcordat.ac.uk/about/](https://www.virustotal.com/gui/url/d8353cf98bfe37f64951bcb9c9c5568ba516027f7026c2fdc4e1663b5a6148cd) (0/89).  
  * **Resolutions:** [185.181.117.146](https://www.virustotal.com/gui/ip-address/185.181.117.146), [78.137.115.52](https://www.virustotal.com/gui/ip-address/78.137.115.52), [77.72.4.90](https://www.virustotal.com/gui/ip-address/77.72.4.90).  
  * **Subdomains:** [webmail.researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/webmail.researcherdevelopmentconcordat.ac.uk), [www.researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/www.researcherdevelopmentconcordat.ac.uk), [cpanel.researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/cpanel.researcherdevelopmentconcordat.ac.uk), [mail.researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/mail.researcherdevelopmentconcordat.ac.uk), [cpcontacts.researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.researcherdevelopmentconcordat.ac.uk), [webdisk.researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/webdisk.researcherdevelopmentconcordat.ac.uk), [cpcalendars.researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.researcherdevelopmentconcordat.ac.uk), [researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/researcherdevelopmentconcordat.ac.uk).

* **[researchwales.ac.uk](https://www.virustotal.com/gui/domain/researchwales.ac.uk)**  
  * **Verdict:** 0/91 | **Severity:** NONE  
  * **Associated URLs:** [http://researchwales.ac.uk/](https://www.virustotal.com/gui/url/d88cd2084e18d0bdd67fb93929696dde7f4c62659a93d039d5af0c14de00b411) (0/71).  
  * **Resolutions:** [54.225.228.122](https://www.virustotal.com/gui/ip-address/54.225.228.122).  
  * **Subdomains:** [www.researchwales.ac.uk](https://www.virustotal.com/gui/domain/www.researchwales.ac.uk).

* **[thinkwales.ac.uk](https://www.virustotal.com/gui/domain/thinkwales.ac.uk)**  
  * **Verdict:** 0/91 | **Severity:** NONE  
  * **Resolutions:** [54.225.228.122](https://www.virustotal.com/gui/ip-address/54.225.228.122).  
  * **Subdomains:** [www.thinkwales.ac.uk](https://www.virustotal.com/gui/domain/www.thinkwales.ac.uk).

* **[uniswales.ac.uk](https://www.virustotal.com/gui/domain/uniswales.ac.uk)**  
  * **Verdict:** 0/91 | **Severity:** NONE  
  * **Associated URLs:** [https://uniswales.ac.uk/cy/arbenigedd-sero-net-ym-mhrifysgolion-cymru](https://www.virustotal.com/gui/url/f49bebfcbdddbd621f6ed3276aa556d1d959dbe14a3d7e2b70be6e1862c8b318) (0/92), [https://uniswales.ac.uk/net-zero-expertise-welsh-universities](https://www.virustotal.com/gui/url/ce0ef7fd461b8bb5748995ce444311c7e10c9276b5d6dce9322e59d056559ae9) (0/92), [https://uniswales.ac.uk/](https://www.virustotal.com/gui/url/125ff64456e2566c1e35c911021748900d8b03f1f4b425b4267a226b610056b5) (0/92), [http://uniswales.ac.uk/](https://www.virustotal.com/gui/url/ef7bb6fdee354ba417bc17b8d110f1b03f3665cf072b27c0da68dbb1fa5c2065) (0/92), [1078923fde7badaca3c2da49b0823ae8a6512043cf4e9ce23c421bb0fbc71fcd](https://www.virustotal.com/gui/url/1078923fde7badaca3c2da49b0823ae8a6512043cf4e9ce23c421bb0fbc71fcd) (Undetected), [https://uniswales.ac.uk/aberystwyth-innovation-and-enterprise-campus](https://www.virustotal.com/gui/url/30119703f32b107448f0d8ee4979838b5cb36b50f77c048b4ed89831764b2829) (0/97), [http://uniswales.ac.uk/?subject=&body](https://www.virustotal.com/gui/url/85efa1d9d9d7a52572a36cff44166f82412eab767744f230ac457807e8a0f380) (0/96), [https://uniswales.ac.uk/universities-wales-response-welsh-government-final-budget-2025-26](https://www.virustotal.com/gui/url/ed60e5929051f7c8f0541c8a203f0bbe9017d75a6de9efb27ab5b35e0c72d31f) (0/96), [https://uniswales.ac.uk/universities-wales-response-announcement-additional-support-higher-education](https://www.virustotal.com/gui/url/e99044c42d85e503dfc54349da3e7ed33d100a6274570d89f2b66a0b84e465ba) (0/96), [https://uniswales.ac.uk/aberystwyth-university-research-rural-youth-migration-presented-mps-evidence-week](https://www.virustotal.com/gui/url/b5ad79390dd4c8bb06a3e1e5a027dc37d9f34290b3f07e80e8432026af617d76) (0/96), [https://uniswales.ac.uk/global-wales-partnership-funding-now-open](https://www.virustotal.com/gui/url/3257c0bada2e381d47b177339c8b3bcdb6a578348e72ff9bbffb7f18a5ca4573) (0/96), [https://uniswales.ac.uk/m-sparc-bangor-university-company](https://www.virustotal.com/gui/url/b6e5ff1ed5640a27e3c0aee70185b5926b4af1eb5e997776d4dd3bfab4a5b1df) (0/96), [https://uniswales.ac.uk/our-work/global-wales](https://www.virustotal.com/gui/url/1e1b4160c70c6890421270a0008edb16f37b12e053dd0c6fd723b073ba25ad40) (0/94), [https://uniswales.ac.uk/sites/default/files/2024-04/Briefing%20-%20UK%20Immigration%20policy%20impact%20on%20Welsh%20universities%20-%20April%202024.pdf](https://www.virustotal.com/gui/url/11a0cb4a6cd03deb4ed2be5e525b3cb9a960c47ad72054b820d4fc9a9501ca77) (0/94), [http://uniswales.ac.uk/wales-national-hockey-team-gets-study-wales-backing-2023-world-cup](https://www.virustotal.com/gui/url/f8706c45f749f43ee4404a7efe73484ad9d72904894b805140bbb9e6bd25bde4) (0/92).  
  * **Resolutions:** [91.238.163.149](https://www.virustotal.com/gui/ip-address/91.238.163.149), [91.238.163.120](https://www.virustotal.com/gui/ip-address/91.238.163.120), [77.72.4.90](https://www.virustotal.com/gui/ip-address/77.72.4.90), [54.225.228.122](https://www.virustotal.com/gui/ip-address/54.225.228.122).  
  * **Subdomains:** [sip.uniswales.ac.uk](https://www.virustotal.com/gui/domain/sip.uniswales.ac.uk), [uniswales.ac.uk](https://www.virustotal.com/gui/domain/uniswales.ac.uk), [www.uniswales.ac.uk](https://www.virustotal.com/gui/domain/www.uniswales.ac.uk).

* **[universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/universitiesuk.ac.uk)**  
  * **Verdict:** 0/91 | **Severity:** NONE  
  * **Associated URLs:** [https://universitiesuk.ac.uk/](https://www.virustotal.com/gui/url/c1f173f7004f50cc24c7b7e6aed2c34e90318713f8cdc4fa45c260b9578fee23) (0/92), [https://www.universitiesuk.ac.uk/](https://www.virustotal.com/gui/url/b2e2184d21dd1073faf6bdcab05828e10e65ee7a7a25ec4c45de74f64e3932be) (0/92), [https://future.universitiesuk.ac.uk/](https://www.virustotal.com/gui/url/30db29ea584bf18f0585e19a91d573a74849327c9cf2019e36bc9f892df691d7) (0/92), [http://universitiesuk.ac.uk/aboutus/members/pages/default.aspx](https://www.virustotal.com/gui/url/6a955ccb5a7abd914a1199b0e5831e52f64b573270c61db0f35fdc08319bb53b) (0/92), [http://universitiesuk.ac.uk/](https://www.virustotal.com/gui/url/6bb68d5ce4c2a557558ecb9c6bdb84fdc1d7366bc9cdbb545a734cf03df826dc) (0/92), [http://www.universitiesuk.ac.uk/](https://www.virustotal.com/gui/url/e19d84a881c9520d897dfbc8fa1ae3cedb2b135596c2af9c7608f0d8d742f693) (0/93), [7a63abbe5b7952bec1594deae277609d32753b86948a9eb56664e8021e964446](https://www.virustotal.com/gui/url/7a63abbe5b7952bec1594deae277609d32753b86948a9eb56664e8021e964446) (Undetected), [https://strategicplan.universitiesuk.ac.uk/](https://www.virustotal.com/gui/url/095e70ce6e045164cdf4a3ddee226eeb9bb35604050a1e8b433ad07ee6cee591) (0/95), [https://universitiesuk.ac.uk/mh26](https://www.virustotal.com/gui/url/08671f6d408816d2b7de2d0a158118a63818b29e0f51d8ee69bca209d59e9e69) (0/97), [http://events@universitiesuk.ac.uk/](https://www.virustotal.com/gui/url/aa391dec6736cb057c0395735906e9c2afc3ec5fb6472c939560ac3d963b7fa9) (0/98), [https://universitiesuk.ac.uk/sites/default/files/field/downloads/2025-05/UUK-Transformation-and-Efficiency-Towards-a-new-era-of-collaboration-2025_1.pdf](https://www.virustotal.com/gui/url/8c06ff282cb42e0cd658507d34f79413326bebc53d14726dfedaeb0d33e29959) (0/98), [https://universitiesuk.ac.uk/universities-uk-international/insights-and-publications/uuki-blog/why-do-equitable-partnerships](https://www.virustotal.com/gui/url/9c7da1b559d38df37e103553f0678407a78c670cc54839781b19e50ed3c6f7e7) (0/98), [https://commshub.universitiesuk.ac.uk/](https://www.virustotal.com/gui/url/e54eac89a7ca205558c60eba227c21ea4781e925139e5866077571a546f7770d) (0/96), [http://universitiesuk.ac.uk/sites/default/files/uploads/Reports/ni-statement-of-expectations.pdf](https://www.virustotal.com/gui/url/33b825c318f517742730cad7707f822d8189cf85a3b063b089f3974dee1a22cb) (0/90), [66fe1e9c0ee24337b2cc7ddde1f061112e93d327366112868935023c389caf39](https://www.virustotal.com/gui/url/66fe1e9c0ee24337b2cc7ddde1f061112e93d327366112868935023c389caf39) (Undetected).  
  * **Resolutions:** [172.66.161.171](https://www.virustotal.com/gui/ip-address/172.66.161.171), [104.20.22.142](https://www.virustotal.com/gui/ip-address/104.20.22.142), [104.26.13.144](https://www.virustotal.com/gui/ip-address/104.26.13.144), [104.26.12.144](https://www.virustotal.com/gui/ip-address/104.26.12.144), [172.67.68.97](https://www.virustotal.com/gui/ip-address/172.67.68.97), [23.185.0.3](https://www.virustotal.com/gui/ip-address/23.185.0.3), [194.80.105.31](https://www.virustotal.com/gui/ip-address/194.80.105.31).  
  * **Subdomains:** [future.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/future.universitiesuk.ac.uk), [zoom.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/zoom.universitiesuk.ac.uk), [commshub.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/commshub.universitiesuk.ac.uk), [membersarea.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/membersarea.universitiesuk.ac.uk), [100faces.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/100faces.universitiesuk.ac.uk), [strategicplan.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/strategicplan.universitiesuk.ac.uk), [sip.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/sip.universitiesuk.ac.uk), [gw2.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/gw2.universitiesuk.ac.uk), [gw.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/gw.universitiesuk.ac.uk), [uukmrl1.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/uukmrl1.universitiesuk.ac.uk), [www-stg.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/www-stg.universitiesuk.ac.uk), [surveys.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/surveys.universitiesuk.ac.uk), [bmnsupport.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/bmnsupport.universitiesuk.ac.uk), [intranet2.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/intranet2.universitiesuk.ac.uk), [universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/universitiesuk.ac.uk).

* **[universitiesweek.ac.uk](https://www.virustotal.com/gui/domain/universitiesweek.ac.uk)**  
  * **Verdict:** 0/91 | **Severity:** NONE

* **[uuk.ac.uk](https://www.virustotal.com/gui/domain/uuk.ac.uk)**  
  * **Verdict:** 0/91 | **Severity:** NONE

* **[vetschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/vetschoolscouncil.ac.uk)**  
  * **Verdict:** 0/91 | **Severity:** NONE  
  * **Associated URLs:** [https://www.vetschoolscouncil.ac.uk/](https://www.virustotal.com/gui/url/e3a5346ddb7d0f446639187dea666bde912dbae98e6452e7d05e786a255c7d44) (0/92), [http://www.vetschoolscouncil.ac.uk/](https://www.virustotal.com/gui/url/6e648ae8b3615582d4f0c7a3dae0afe6ebb8b0d68b939f1886b1e84c141776de) (0/93), [https://vetschoolscouncil.ac.uk/](https://www.virustotal.com/gui/url/cf7e4362ccfec15510df6c0ca1ae3d671310aae42dc5b1ccf8068e1c22bcd13e) (0/94), [http://vetschoolscouncil.ac.uk/](https://www.virustotal.com/gui/url/563d6322d8a67199c17bf3305f4ee423f40c196e7f3beb0d1f6fcf329196b6ad) (0/94).  
  * **Resolutions:** [35.214.60.93](https://www.virustotal.com/gui/ip-address/35.214.60.93), [77.104.180.30](https://www.virustotal.com/gui/ip-address/77.104.180.30), [82.71.205.5](https://www.virustotal.com/gui/ip-address/82.71.205.5).  
  * **Subdomains:** [staging5.vetschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/staging5.vetschoolscouncil.ac.uk), [vetschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/vetschoolscouncil.ac.uk), [www.vetschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/www.vetschoolscouncil.ac.uk).

### Conclusion & Operational Outlook
The posture of the evaluated UK higher education domains demonstrates standard, secure operational baselines. Security teams should prioritize standard operational hygiene, SSL/TLS enforcement, access controls for administrative cPanel interfaces, and routine monitoring of shared IP hosting environments.

---

## Target (DOMAIN): [auc.ac.uk](https://www.virustotal.com/gui/domain/auc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [bigidea.ac.uk](https://www.virustotal.com/gui/domain/bigidea.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [concordat.ac.uk](https://www.virustotal.com/gui/domain/concordat.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [concordats.ac.uk](https://www.virustotal.com/gui/domain/concordats.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://concordats.ac.uk/](https://www.virustotal.com/gui/url/61992dbc9db872affd7289aa71a79f016f9a890b6df00595a0131a8e8d44ea25) *(Verdict: 0/96 malicious)*
---
## Target (DOMAIN): [europeunit.ac.uk](https://www.virustotal.com/gui/domain/europeunit.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://europeunit.ac.uk/](https://www.virustotal.com/gui/url/6c6b2b76c87c8dccaa0ef98901876a80f9ab9dadaa216e675f3e0c6ea7d2d4ae) *(Verdict: 0/92 malicious)*
  - [https://europeunit.ac.uk/](https://www.virustotal.com/gui/url/222598b21a02e83890ea63e7c9e530326fc142844e496f725ca148146f5bc46b) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [80.85.89.21](https://www.virustotal.com/gui/ip-address/80.85.89.21) *(Date: 2015-08-07)*
- **Subdomains**:
  - [europeunit.ac.uk](https://www.virustotal.com/gui/domain/europeunit.ac.uk)
  - [www.europeunit.ac.uk](https://www.virustotal.com/gui/domain/www.europeunit.ac.uk)
---
## Target (DOMAIN): [healthcarescience.ac.uk](https://www.virustotal.com/gui/domain/healthcarescience.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [heevents.ac.uk](https://www.virustotal.com/gui/domain/heevents.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://heevents.ac.uk/](https://www.virustotal.com/gui/url/30158cbfa062f150fa229731b4fd080c231700e54007e23a1b5f065183f02c0b) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [185.199.220.66](https://www.virustotal.com/gui/ip-address/185.199.220.66) *(Date: 2023-11-21)*
  - [77.72.4.90](https://www.virustotal.com/gui/ip-address/77.72.4.90) *(Date: 2020-12-18)*
- **Subdomains**:
  - [webdisk.heevents.ac.uk](https://www.virustotal.com/gui/domain/webdisk.heevents.ac.uk)
  - [cpanel.heevents.ac.uk](https://www.virustotal.com/gui/domain/cpanel.heevents.ac.uk)
  - [webmail.heevents.ac.uk](https://www.virustotal.com/gui/domain/webmail.heevents.ac.uk)
  - [cpcalendars.heevents.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.heevents.ac.uk)
  - [www.heevents.ac.uk](https://www.virustotal.com/gui/domain/www.heevents.ac.uk)
  - [mail.heevents.ac.uk](https://www.virustotal.com/gui/domain/mail.heevents.ac.uk)
  - [cpcontacts.heevents.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.heevents.ac.uk)
---
## Target (DOMAIN): [hew.ac.uk](https://www.virustotal.com/gui/domain/hew.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://hew.ac.uk/](https://www.virustotal.com/gui/url/0582d85270bba434bd3288ab2b231fb9541163c4ba20076e0a20853eed49d024) *(Verdict: 0/92 malicious)*
  - [http://hew.ac.uk/](https://www.virustotal.com/gui/url/e920eed528d40a13b9bc8b51b7ccfdd82fa07eccc0a1b006e2d2ff494784104f) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [54.225.228.122](https://www.virustotal.com/gui/ip-address/54.225.228.122) *(Date: 2019-09-30)*
- **Subdomains**:
  - [hew.ac.uk](https://www.virustotal.com/gui/domain/hew.ac.uk)
  - [surveys.hew.ac.uk](https://www.virustotal.com/gui/domain/surveys.hew.ac.uk)
  - [hew08.hew.ac.uk](https://www.virustotal.com/gui/domain/hew08.hew.ac.uk)
  - [www.hew.ac.uk](https://www.virustotal.com/gui/domain/www.hew.ac.uk)
---
## Target (DOMAIN): [international.ac.uk](https://www.virustotal.com/gui/domain/international.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://international.ac.uk/](https://www.virustotal.com/gui/url/a271eccbf6198c06021cca328594af19358f567b34fd32c99c5384ed73c555b5) *(Verdict: 0/92 malicious)*
  - [http://sciencewithoutborders.international.ac.uk/](https://www.virustotal.com/gui/url/84be314c94bc8c0943f8f0d69b368109ca7d9012ba09c4db69aa1e8de4f055a7) *(Verdict: 0/92 malicious)*
  - [https://go.international.ac.uk/](https://www.virustotal.com/gui/url/47866fa6d24047c45059e417c006e3426d854f5313fdc188d5251fdffbf08bcc) *(Verdict: 0/92 malicious)*
  - [http://go.international.ac.uk/](https://www.virustotal.com/gui/url/48f72d63028428047669e711e8c1c755ec17708586b3855e069d8088c5a9d770) *(Verdict: 0/92 malicious)*
  - [https://sciencewithoutborders.international.ac.uk/](https://www.virustotal.com/gui/url/769b57eeb15eb7cb71e6feda871b16076fa5c5accba8894ff5285c0d98e275e1) *(Verdict: 0/92 malicious)*
  - [http://heglobal.international.ac.uk/](https://www.virustotal.com/gui/url/a2c60e1f48ee67b478fff3e5d2941642963fe5051a09622c08e032c6c7d30f0b) *(Verdict: 0/92 malicious)*
  - [http://international.ac.uk/](https://www.virustotal.com/gui/url/c8d6e6ccf3a8caa3ceb963b2a329596fefe63b16d42479b1ed4a1e1388ad8d31) *(Verdict: 0/92 malicious)*
  - [https://heglobal.international.ac.uk/](https://www.virustotal.com/gui/url/2aa4682ee78b04c18b70e9ca24a272ff0cbf8d3fba63e3c89919338e962bc1f8) *(Verdict: 0/92 malicious)*
  - [http://international.ac.uk/member-services/country-profiles.aspx](https://www.virustotal.com/gui/url/3440ea934d5c607889d5181135b77041717479c86178468d1db4768cffb8d2a4) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [23.185.0.3](https://www.virustotal.com/gui/ip-address/23.185.0.3) *(Date: 2021-08-20)*
  - [194.80.105.31](https://www.virustotal.com/gui/ip-address/194.80.105.31) *(Date: 2019-06-03)*
  - [23.101.75.129](https://www.virustotal.com/gui/ip-address/23.101.75.129) *(Date: 2015-03-11)*
  - [80.85.89.21](https://www.virustotal.com/gui/ip-address/80.85.89.21) *(Date: 2014-09-29)*
- **Subdomains**:
  - [international.ac.uk](https://www.virustotal.com/gui/domain/international.ac.uk)
  - [csfuk.international.ac.uk](https://www.virustotal.com/gui/domain/csfuk.international.ac.uk)
  - [sciencewithoutborders.international.ac.uk](https://www.virustotal.com/gui/domain/sciencewithoutborders.international.ac.uk)
  - [heglobal.international.ac.uk](https://www.virustotal.com/gui/domain/heglobal.international.ac.uk)
  - [www.international.ac.uk](https://www.virustotal.com/gui/domain/www.international.ac.uk)
  - [go.international.ac.uk](https://www.virustotal.com/gui/domain/go.international.ac.uk)
---
## Target (DOMAIN): [meddyliwchamgymru.ac.uk](https://www.virustotal.com/gui/domain/meddyliwchamgymru.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [54.225.228.122](https://www.virustotal.com/gui/ip-address/54.225.228.122) *(Date: 2019-08-30)*
---
## Target (DOMAIN): [mscassessment.ac.uk](https://www.virustotal.com/gui/domain/mscassessment.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [sip.mscassessment.ac.uk](https://www.virustotal.com/gui/domain/sip.mscassessment.ac.uk)
---
## Target (DOMAIN): [pharmacyschools.ac.uk](https://www.virustotal.com/gui/domain/pharmacyschools.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [pharmacyschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/pharmacyschoolscouncil.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.pharmacyschoolscouncil.ac.uk/](https://www.virustotal.com/gui/url/9d4831d2610cad14b7e667ee03bf688466fc7968379d5176969ded08e0530ea6) *(Verdict: 0/93 malicious)*
  - [http://www.pharmacyschoolscouncil.ac.uk/](https://www.virustotal.com/gui/url/dc0baea87952a5f62f38e59bd4f7515bab7bf26a0c267af3aee3dfc3cfe4d14e) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [91.204.209.211](https://www.virustotal.com/gui/ip-address/91.204.209.211) *(Date: 2026-03-14)*
  - [185.151.28.163](https://www.virustotal.com/gui/ip-address/185.151.28.163) *(Date: 2019-09-02)*
  - [40.108.163.43](https://www.virustotal.com/gui/ip-address/40.108.163.43) *(Date: 2018-02-08)*
- **Subdomains**:
  - [sip.pharmacyschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/sip.pharmacyschoolscouncil.ac.uk)
  - [www.pharmacyschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/www.pharmacyschoolscouncil.ac.uk)
---
## Target (DOMAIN): [researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/researcherdevelopmentconcordat.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://researcherdevelopmentconcordat.ac.uk/](https://www.virustotal.com/gui/url/4ffd6cb9036a802bb34b9f8d1d2afdd2317135331afd692842a0e1a0625ec321) *(Verdict: 0/92 malicious)*
  - [http://researcherdevelopmentconcordat.ac.uk/](https://www.virustotal.com/gui/url/b7df35ccb670c600dbc95cbcf9d425ab48bb201c1def500e4a17c4fd767506f1) *(Verdict: 0/93 malicious)*
  - [https://researcherdevelopmentconcordat.ac.uk/wp-content/uploads/2022/01/History-of-the-Concordat.pdf](https://www.virustotal.com/gui/url/cfb76124ac92146ee725ebd520510c3d852d7264f87953c52ba2cedab65f40e0) *(Verdict: 0/98 malicious)*
  - [https://researcherdevelopmentconcordat.ac.uk/wp-content/uploads/2022/01/Researcher-Development-Concordat_Sept2019-1.pdf](https://www.virustotal.com/gui/url/e32d2f62ac6a789a5283ccaf2a16866c458efad1b2fd1a98a19af06f465a55a3) *(Verdict: 0/96 malicious)*
  - [https://researcherdevelopmentconcordat.ac.uk/british-academy-pilots-network-for-early-career-researchers/](https://www.virustotal.com/gui/url/d67ffea1f24d27f840137b12de89830d95776ec88fa04114ff80715e938c633b) *(Verdict: 0/92 malicious)*
  - [https://researcherdevelopmentconcordat.ac.uk/news/](https://www.virustotal.com/gui/url/1e8df56b8449e4b27f473134b63bcdb876fc0034fa5d5def265d8e088acbbe21) *(Verdict: 0/90 malicious)*
  - [https://researcherdevelopmentconcordat.ac.uk/wp-content/uploads/2022/04/Highlight-Report-Concordat-to-Support-the-Career-Development-of-Researchers-March-2022.pdf](https://www.virustotal.com/gui/url/a009cc5f4901bb0f80badaa4542c71a0a5d7f69ad9d2c4eec8a32a529505a64c) *(Verdict: 0/90 malicious)*
  - [2e8b1df78619c7f77a96f4039c7172b3eafe61f5085aafcf153cbc4c5ecd6f54](https://www.virustotal.com/gui/url/2e8b1df78619c7f77a96f4039c7172b3eafe61f5085aafcf153cbc4c5ecd6f54) *(Verdict: Undetected)*
  - [https://researcherdevelopmentconcordat.ac.uk/about/](https://www.virustotal.com/gui/url/d8353cf98bfe37f64951bcb9c9c5568ba516027f7026c2fdc4e1663b5a6148cd) *(Verdict: 0/89 malicious)*
- **Communicating Malicious Files**:
  - [Generic 10 days professional development FAQ 5.7.24_final.docx (ac630b57139f...)](https://www.virustotal.com/gui/file/ac630b57139f53075f62d2719119853cea7198deba7523639986cf14deaf2942) *(Verdict: 0/78 malicious)*
- **IP / Domain Resolutions**:
  - [185.181.117.146](https://www.virustotal.com/gui/ip-address/185.181.117.146) *(Date: 2024-04-24)*
  - [78.137.115.52](https://www.virustotal.com/gui/ip-address/78.137.115.52) *(Date: 2022-02-03)*
  - [77.72.4.90](https://www.virustotal.com/gui/ip-address/77.72.4.90) *(Date: 2022-01-22)*
- **Subdomains**:
  - [webmail.researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/webmail.researcherdevelopmentconcordat.ac.uk)
  - [www.researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/www.researcherdevelopmentconcordat.ac.uk)
  - [cpanel.researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/cpanel.researcherdevelopmentconcordat.ac.uk)
  - [mail.researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/mail.researcherdevelopmentconcordat.ac.uk)
  - [cpcontacts.researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.researcherdevelopmentconcordat.ac.uk)
  - [webdisk.researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/webdisk.researcherdevelopmentconcordat.ac.uk)
  - [cpcalendars.researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.researcherdevelopmentconcordat.ac.uk)
  - [researcherdevelopmentconcordat.ac.uk](https://www.virustotal.com/gui/domain/researcherdevelopmentconcordat.ac.uk)
---
## Target (DOMAIN): [researchwales.ac.uk](https://www.virustotal.com/gui/domain/researchwales.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://researchwales.ac.uk/](https://www.virustotal.com/gui/url/d88cd2084e18d0bdd67fb93929696dde7f4c62659a93d039d5af0c14de00b411) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [54.225.228.122](https://www.virustotal.com/gui/ip-address/54.225.228.122) *(Date: 2019-08-30)*
- **Subdomains**:
  - [www.researchwales.ac.uk](https://www.virustotal.com/gui/domain/www.researchwales.ac.uk)
---
## Target (DOMAIN): [thinkwales.ac.uk](https://www.virustotal.com/gui/domain/thinkwales.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [54.225.228.122](https://www.virustotal.com/gui/ip-address/54.225.228.122) *(Date: 2017-02-09)*
- **Subdomains**:
  - [www.thinkwales.ac.uk](https://www.virustotal.com/gui/domain/www.thinkwales.ac.uk)
---
## Target (DOMAIN): [uniswales.ac.uk](https://www.virustotal.com/gui/domain/uniswales.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://uniswales.ac.uk/cy/arbenigedd-sero-net-ym-mhrifysgolion-cymru](https://www.virustotal.com/gui/url/f49bebfcbdddbd621f6ed3276aa556d1d959dbe14a3d7e2b70be6e1862c8b318) *(Verdict: 0/92 malicious)*
  - [https://uniswales.ac.uk/net-zero-expertise-welsh-universities](https://www.virustotal.com/gui/url/ce0ef7fd461b8bb5748995ce444311c7e10c9276b5d6dce9322e59d056559ae9) *(Verdict: 0/92 malicious)*
  - [https://uniswales.ac.uk/](https://www.virustotal.com/gui/url/125ff64456e2566c1e35c911021748900d8b03f1f4b425b4267a226b610056b5) *(Verdict: 0/92 malicious)*
  - [http://uniswales.ac.uk/](https://www.virustotal.com/gui/url/ef7bb6fdee354ba417bc17b8d110f1b03f3665cf072b27c0da68dbb1fa5c2065) *(Verdict: 0/92 malicious)*
  - [1078923fde7badaca3c2da49b0823ae8a6512043cf4e9ce23c421bb0fbc71fcd](https://www.virustotal.com/gui/url/1078923fde7badaca3c2da49b0823ae8a6512043cf4e9ce23c421bb0fbc71fcd) *(Verdict: Undetected)*
  - [https://uniswales.ac.uk/aberystwyth-innovation-and-enterprise-campus](https://www.virustotal.com/gui/url/30119703f32b107448f0d8ee4979838b5cb36b50f77c048b4ed89831764b2829) *(Verdict: 0/97 malicious)*
  - [http://uniswales.ac.uk/?subject=&body](https://www.virustotal.com/gui/url/85efa1d9d9d7a52572a36cff44166f82412eab767744f230ac457807e8a0f380) *(Verdict: 0/96 malicious)*
  - [https://uniswales.ac.uk/universities-wales-response-welsh-government-final-budget-2025-26](https://www.virustotal.com/gui/url/ed60e5929051f7c8f0541c8a203f0bbe9017d75a6de9efb27ab5b35e0c72d31f) *(Verdict: 0/96 malicious)*
  - [https://uniswales.ac.uk/universities-wales-response-announcement-additional-support-higher-education](https://www.virustotal.com/gui/url/e99044c42d85e503dfc54349da3e7ed33d100a6274570d89f2b66a0b84e465ba) *(Verdict: 0/96 malicious)*
  - [https://uniswales.ac.uk/aberystwyth-university-research-rural-youth-migration-presented-mps-evidence-week](https://www.virustotal.com/gui/url/b5ad79390dd4c8bb06a3e1e5a027dc37d9f34290b3f07e80e8432026af617d76) *(Verdict: 0/96 malicious)*
  - [https://uniswales.ac.uk/global-wales-partnership-funding-now-open](https://www.virustotal.com/gui/url/3257c0bada2e381d47b177339c8b3bcdb6a578348e72ff9bbffb7f18a5ca4573) *(Verdict: 0/96 malicious)*
  - [https://uniswales.ac.uk/m-sparc-bangor-university-company](https://www.virustotal.com/gui/url/b6e5ff1ed5640a27e3c0aee70185b5926b4af1eb5e997776d4dd3bfab4a5b1df) *(Verdict: 0/96 malicious)*
  - [https://uniswales.ac.uk/our-work/global-wales](https://www.virustotal.com/gui/url/1e1b4160c70c6890421270a0008edb16f37b12e053dd0c6fd723b073ba25ad40) *(Verdict: 0/94 malicious)*
  - [https://uniswales.ac.uk/sites/default/files/2024-04/Briefing%20-%20UK%20Immigration%20policy%20impact%20on%20Welsh%20universities%20-%20April%202024.pdf](https://www.virustotal.com/gui/url/11a0cb4a6cd03deb4ed2be5e525b3cb9a960c47ad72054b820d4fc9a9501ca77) *(Verdict: 0/94 malicious)*
  - [http://uniswales.ac.uk/wales-national-hockey-team-gets-study-wales-backing-2023-world-cup](https://www.virustotal.com/gui/url/f8706c45f749f43ee4404a7efe73484ad9d72904894b805140bbb9e6bd25bde4) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [91.238.163.149](https://www.virustotal.com/gui/ip-address/91.238.163.149) *(Date: 2025-12-03)*
  - [91.238.163.120](https://www.virustotal.com/gui/ip-address/91.238.163.120) *(Date: 2022-01-14)*
  - [77.72.4.90](https://www.virustotal.com/gui/ip-address/77.72.4.90) *(Date: 2019-11-18)*
  - [54.225.228.122](https://www.virustotal.com/gui/ip-address/54.225.228.122) *(Date: 2018-09-08)*
- **Subdomains**:
  - [sip.uniswales.ac.uk](https://www.virustotal.com/gui/domain/sip.uniswales.ac.uk)
  - [uniswales.ac.uk](https://www.virustotal.com/gui/domain/uniswales.ac.uk)
  - [www.uniswales.ac.uk](https://www.virustotal.com/gui/domain/www.uniswales.ac.uk)
---
## Target (DOMAIN): [universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/universitiesuk.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://universitiesuk.ac.uk/](https://www.virustotal.com/gui/url/c1f173f7004f50cc24c7b7e6aed2c34e90318713f8cdc4fa45c260b9578fee23) *(Verdict: 0/92 malicious)*
  - [https://www.universitiesuk.ac.uk/](https://www.virustotal.com/gui/url/b2e2184d21dd1073faf6bdcab05828e10e65ee7a7a25ec4c45de74f64e3932be) *(Verdict: 0/92 malicious)*
  - [https://future.universitiesuk.ac.uk/](https://www.virustotal.com/gui/url/30db29ea584bf18f0585e19a91d573a74849327c9cf2019e36bc9f892df691d7) *(Verdict: 0/92 malicious)*
  - [http://universitiesuk.ac.uk/aboutus/members/pages/default.aspx](https://www.virustotal.com/gui/url/6a955ccb5a7abd914a1199b0e5831e52f64b573270c61db0f35fdc08319bb53b) *(Verdict: 0/92 malicious)*
  - [http://universitiesuk.ac.uk/](https://www.virustotal.com/gui/url/6bb68d5ce4c2a557558ecb9c6bdb84fdc1d7366bc9cdbb545a734cf03df826dc) *(Verdict: 0/92 malicious)*
  - [http://www.universitiesuk.ac.uk/](https://www.virustotal.com/gui/url/e19d84a881c9520d897dfbc8fa1ae3cedb2b135596c2af9c7608f0d8d742f693) *(Verdict: 0/93 malicious)*
  - [7a63abbe5b7952bec1594deae277609d32753b86948a9eb56664e8021e964446](https://www.virustotal.com/gui/url/7a63abbe5b7952bec1594deae277609d32753b86948a9eb56664e8021e964446) *(Verdict: Undetected)*
  - [https://strategicplan.universitiesuk.ac.uk/](https://www.virustotal.com/gui/url/095e70ce6e045164cdf4a3ddee226eeb9bb35604050a1e8b433ad07ee6cee591) *(Verdict: 0/95 malicious)*
  - [https://universitiesuk.ac.uk/mh26](https://www.virustotal.com/gui/url/08671f6d408816d2b7de2d0a158118a63818b29e0f51d8ee69bca209d59e9e69) *(Verdict: 0/97 malicious)*
  - [http://events@universitiesuk.ac.uk/](https://www.virustotal.com/gui/url/aa391dec6736cb057c0395735906e9c2afc3ec5fb6472c939560ac3d963b7fa9) *(Verdict: 0/98 malicious)*
  - [https://universitiesuk.ac.uk/sites/default/files/field/downloads/2025-05/UUK-Transformation-and-Efficiency-Towards-a-new-era-of-collaboration-2025_1.pdf](https://www.virustotal.com/gui/url/8c06ff282cb42e0cd658507d34f79413326bebc53d14726dfedaeb0d33e29959) *(Verdict: 0/98 malicious)*
  - [https://universitiesuk.ac.uk/universities-uk-international/insights-and-publications/uuki-blog/why-do-equitable-partnerships](https://www.virustotal.com/gui/url/9c7da1b559d38df37e103553f0678407a78c670cc54839781b19e50ed3c6f7e7) *(Verdict: 0/98 malicious)*
  - [https://commshub.universitiesuk.ac.uk/](https://www.virustotal.com/gui/url/e54eac89a7ca205558c60eba227c21ea4781e925139e5866077571a546f7770d) *(Verdict: 0/96 malicious)*
  - [http://universitiesuk.ac.uk/sites/default/files/uploads/Reports/ni-statement-of-expectations.pdf](https://www.virustotal.com/gui/url/33b825c318f517742730cad7707f822d8189cf85a3b063b089f3974dee1a22cb) *(Verdict: 0/90 malicious)*
  - [66fe1e9c0ee24337b2cc7ddde1f061112e93d327366112868935023c389caf39](https://www.virustotal.com/gui/url/66fe1e9c0ee24337b2cc7ddde1f061112e93d327366112868935023c389caf39) *(Verdict: Undetected)*
- **Communicating Malicious Files**:
  - [/tmp/tmpuYwYEl.tmp (0441d2578912...)](https://www.virustotal.com/gui/file/0441d25789120f6a516bc89e70e9909d15f300ec073bc9ebba75073994678dd7) *(Verdict: 0/74 malicious)*
  - [Higher-Education-Online-Safeguarding-Self-Review-Tool%202019.pdf (29ea2c0abeb5...)](https://www.virustotal.com/gui/file/29ea2c0abeb544e986b1212396a4a1d1169dee08d762ba7db75580d75aa3df80) *(Verdict: 0/75 malicious)*
  - [2015-16-uon-annual-statement-on-research-integrity-to-the-council.pdf (5911dcdda500...)](https://www.virustotal.com/gui/file/5911dcdda500c03c1b9042a3b9370ee8a024c63bac2be5fe02ed1eca723b7d93) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [172.66.161.171](https://www.virustotal.com/gui/ip-address/172.66.161.171) *(Date: 2025-11-06)*
  - [104.20.22.142](https://www.virustotal.com/gui/ip-address/104.20.22.142) *(Date: 2025-10-12)*
  - [104.26.13.144](https://www.virustotal.com/gui/ip-address/104.26.13.144) *(Date: 2024-04-12)*
  - [104.26.12.144](https://www.virustotal.com/gui/ip-address/104.26.12.144) *(Date: 2024-04-12)*
  - [172.67.68.97](https://www.virustotal.com/gui/ip-address/172.67.68.97) *(Date: 2024-04-12)*
  - [23.185.0.3](https://www.virustotal.com/gui/ip-address/23.185.0.3) *(Date: 2021-08-20)*
  - [194.80.105.31](https://www.virustotal.com/gui/ip-address/194.80.105.31) *(Date: 2019-12-13)*
- **Subdomains**:
  - [future.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/future.universitiesuk.ac.uk)
  - [zoom.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/zoom.universitiesuk.ac.uk)
  - [commshub.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/commshub.universitiesuk.ac.uk)
  - [membersarea.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/membersarea.universitiesuk.ac.uk)
  - [100faces.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/100faces.universitiesuk.ac.uk)
  - [strategicplan.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/strategicplan.universitiesuk.ac.uk)
  - [sip.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/sip.universitiesuk.ac.uk)
  - [gw2.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/gw2.universitiesuk.ac.uk)
  - [gw.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/gw.universitiesuk.ac.uk)
  - [uukmrl1.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/uukmrl1.universitiesuk.ac.uk)
  - [www-stg.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/www-stg.universitiesuk.ac.uk)
  - [surveys.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/surveys.universitiesuk.ac.uk)
  - [bmnsupport.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/bmnsupport.universitiesuk.ac.uk)
  - [intranet2.universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/intranet2.universitiesuk.ac.uk)
  - [universitiesuk.ac.uk](https://www.virustotal.com/gui/domain/universitiesuk.ac.uk)
---
## Target (DOMAIN): [universitiesweek.ac.uk](https://www.virustotal.com/gui/domain/universitiesweek.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [uuk.ac.uk](https://www.virustotal.com/gui/domain/uuk.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [vetschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/vetschoolscouncil.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.vetschoolscouncil.ac.uk/](https://www.virustotal.com/gui/url/e3a5346ddb7d0f446639187dea666bde912dbae98e6452e7d05e786a255c7d44) *(Verdict: 0/92 malicious)*
  - [http://www.vetschoolscouncil.ac.uk/](https://www.virustotal.com/gui/url/6e648ae8b3615582d4f0c7a3dae0afe6ebb8b0d68b939f1886b1e84c141776de) *(Verdict: 0/93 malicious)*
  - [https://vetschoolscouncil.ac.uk/](https://www.virustotal.com/gui/url/cf7e4362ccfec15510df6c0ca1ae3d671310aae42dc5b1ccf8068e1c22bcd13e) *(Verdict: 0/94 malicious)*
  - [http://vetschoolscouncil.ac.uk/](https://www.virustotal.com/gui/url/563d6322d8a67199c17bf3305f4ee423f40c196e7f3beb0d1f6fcf329196b6ad) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.60.93](https://www.virustotal.com/gui/ip-address/35.214.60.93) *(Date: 2020-07-28)*
  - [77.104.180.30](https://www.virustotal.com/gui/ip-address/77.104.180.30) *(Date: 2019-12-01)*
  - [82.71.205.5](https://www.virustotal.com/gui/ip-address/82.71.205.5) *(Date: 2018-04-22)*
- **Subdomains**:
  - [staging5.vetschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/staging5.vetschoolscouncil.ac.uk)
  - [vetschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/vetschoolscouncil.ac.uk)
  - [www.vetschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/www.vetschoolscouncil.ac.uk)
---