# GTI Analysis Report
Generated on: 2026-07-31 13:20:46


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic & Social Research Infrastructure Threat Assessment

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date of Assessment:** July 31, 2026  
**Data Sources:** VirusTotal / Google Threat Intelligence (GTI) Telemetry  

---

## I. Executive Summary

A comprehensive threat intelligence review was performed across five primary UK academic and social research web assets: [natcen.ac.uk](https://www.virustotal.com/gui/domain/natcen.ac.uk), [natsal.ac.uk](https://www.virustotal.com/gui/domain/natsal.ac.uk), [scpr.ac.uk](https://www.virustotal.com/gui/domain/scpr.ac.uk), [socres.ac.uk](https://www.virustotal.com/gui/domain/socres.ac.uk), and [whatscotlandthinks.ac.uk](https://www.virustotal.com/gui/domain/whatscotlandthinks.ac.uk). The primary target of evaluation, the National Centre for Social Research (NatCen) and its affiliated research domains, host critical public interest survey data, policy evaluations, and academic publications.

Key findings from the aggregated telemetry reveal **zero active malicious detections** across all assessed domain endpoints, subdomains, hosting IP resolutions, and associated files. Specifically, all five core domains currently maintain a clean vendor verdict (0/91 security engines flagging). Associated sample artifacts, such as [Gambling-behaviour-in-Great-Britain-2016.pdf (c05b61db2b78...)](https://www.virustotal.com/gui/file/c05b61db2b7887aec6262b7bd7c107098d89fc6e7439348e19c51e4a6ad8a5c9), demonstrated complete vendor cleanliness (0/74 detections).

Despite the benign verdict across the dataset, the analysis reveals a moderately large surface area of exposed subdomains (including AI interfaces, survey engines, and staging environments such as [ai.natcen.ac.uk](https://www.virustotal.com/gui/domain/ai.natcen.ac.uk), [stagingnatweb.natcen.ac.uk](https://www.virustotal.com/gui/domain/stagingnatweb.natcen.ac.uk), and [websurveys.natcen.ac.uk](https://www.virustotal.com/gui/domain/websurveys.natcen.ac.uk)). Organizations operating survey platforms present high-value targets for brand impersonation, spear-phishing, and credential harvesting campaigns aimed at survey respondents and academic institutions.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, there is **no direct telemetry attributing these specific assets to active Advanced Persistent Threat (APT) groups or cybercrime syndicates**. None of the domain infrastructure, associated hashes, or historical resolutions are tagged with known Threat Actor identifiers in the available GTI threat database.

### Campaign Analysis
No operational campaigns (e.g., watering hole attacks, ransomware distribution, credential harvesting drives) were observed leveraging these domains. However, from a threat modeling perspective, infrastructure supporting public survey tools—such as [websurveys.natcen.ac.uk](https://www.virustotal.com/gui/domain/websurveys.natcen.ac.uk) and [mysurvey.natcen.ac.uk](https://www.virustotal.com/gui/domain/mysurvey.natcen.ac.uk)—inherently carries a risk profile for spear-phishing spoofing campaigns. Attackers frequently impersonate survey organizations to deliver malicious links or collect user credentials under the guise of research participation.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Subdomain Attack Surface Reduction**: Audit and restrict external access to non-production endpoints such as [stagingnatweb.natcen.ac.uk](https://www.virustotal.com/gui/domain/stagingnatweb.natcen.ac.uk) and [demo.natcen.ac.uk](https://www.virustotal.com/gui/domain/demo.natcen.ac.uk). Ensure staging environments do not host real survey participant data or sensitive tokens.
2. **AI & Chat Endpoint Governance**: Secure new technology endpoints like [ai.natcen.ac.uk](https://www.virustotal.com/gui/domain/ai.natcen.ac.uk) and [chat.natcen.ac.uk](https://www.virustotal.com/gui/domain/chat.natcen.ac.uk) with robust authentication, application firewalls (WAF), and rate limiting to prevent model inversion or data leakage.
3. **Domain Protection & Email Security (DMARC/SPF/DKIM)**: Enforce strict `p=reject` DMARC policies across [natcen.ac.uk](https://www.virustotal.com/gui/domain/natcen.ac.uk) and [natsal.ac.uk](https://www.virustotal.com/gui/domain/natsal.ac.uk) to prevent threat actors from spoofing official survey notifications.
4. **Content Security Policy (CSP) & SSL Enforcement**: Enforce HSTS across all subdomains, particularly those handling public input like [websurveys.natcen.ac.uk](https://www.virustotal.com/gui/domain/websurveys.natcen.ac.uk) and [secure.scpr.ac.uk](https://www.virustotal.com/gui/domain/secure.scpr.ac.uk).

### Threat Hunting YARA Rule
Although the observed file hash is confirmed benign, the following draft YARA rule provides baseline validation for incoming research publications to detect anomalous PDF behavior (such as embedded JavaScript or auto-open actions) across target research endpoints:

```yara
rule Suspicious_Academic_PDF_Hunter {
    meta:
        description = "Detects anomalous structures or executable actions within research PDF documents"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        reference = "Threat Assessment - NatCen Infrastructure"
    strings:
        $pdf_magic = { 25 50 44 46 } // %PDF
        $js1 = "/JavaScript" ascii wide nocase
        $js2 = "/JS" ascii wide nocase
        $openaction = "/OpenAction" ascii wide nocase
        $launch = "/Launch" ascii wide nocase
    condition:
        $pdf_magic at 0 and ($openaction or $launch or ($js1 and $js2))
}
```

### Network Monitoring Baseline Candidates
*Note: The following IP addresses and domains showed no active malicious flags, but are cataloged below for perimeter baseline monitoring and EDR threat hunting verification.*

**Observed Infrastructure Candidates for Baseline Monitoring:**
*   [23.185.0.4](https://www.virustotal.com/gui/ip-address/23.185.0.4) (Pantheon Systems CDN)
*   [172.67.213.64](https://www.virustotal.com/gui/ip-address/172.67.213.64) (Cloudflare CDN)
*   [104.21.23.205](https://www.virustotal.com/gui/ip-address/104.21.23.205) (Cloudflare CDN)
*   [185.199.220.46](https://www.virustotal.com/gui/ip-address/185.199.220.46) (GitHub Pages)
*   [83.138.185.203](https://www.virustotal.com/gui/ip-address/83.138.185.203) (UK Web Hosting)
*   [92.52.115.120](https://www.virustotal.com/gui/ip-address/92.52.115.120) (UK Web Hosting)
*   [92.52.115.126](https://www.virustotal.com/gui/ip-address/92.52.115.126) (UK Web Hosting)
*   [212.24.65.33](https://www.virustotal.com/gui/ip-address/212.24.65.33) (UK Web Hosting)
*   [62.182.19.221](https://www.virustotal.com/gui/ip-address/62.182.19.221) (UK Web Hosting)
*   [77.72.204.4](https://www.virustotal.com/gui/ip-address/77.72.204.4) (UK Web Hosting)
*   [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10) (Highwinds/StackPath CDN)

---

## IV. Key Threats Identified

### Critical Severity Threats
*No critical severity threats detected.*

### High Severity Threats
*No high severity threats detected.*

### Medium Severity Threats
*No medium severity threats detected.*

### Low / Informational Severity Considerations

#### Exposure Vector: Unrestricted / Publicly Accessible Staging Infrastructure
* **Domain Target**: [stagingnatweb.natcen.ac.uk](https://www.virustotal.com/gui/domain/stagingnatweb.natcen.ac.uk)
* **Risk Breakdown**: Staging and development environments exposed to public DNS often expose legacy code, unpatched vulnerabilities, or sensitive configuration files.
* **Mitigation**: Implement IP whitelisting or HTTP Basic Authentication on all staging subdomains.

#### Exposure Vector: Emerging Tech Subdomain Attack Surface
* **Domain Targets**: [ai.natcen.ac.uk](https://www.virustotal.com/gui/domain/ai.natcen.ac.uk) and [chat.natcen.ac.uk](https://www.virustotal.com/gui/domain/chat.natcen.ac.uk)
* **Risk Breakdown**: Deployment of public-facing AI or chat assets presents risks associated with API abuse, prompt injection, or unauthorized access to back-end models.
* **Mitigation**: Enforce rigorous input sanitization, dynamic API rate limiting, and standard Web Application Firewall (WAF) rule sets.

---

## V. Undetected/Benign Observations

All target resources assessed within this dataset are rated **UNDETECTED (0 Security Vendor Detections)**. A granular breakdown of these benign observations is provided below:

### 1. Target Domains
* **[natcen.ac.uk](https://www.virustotal.com/gui/domain/natcen.ac.uk)**: Official domain for the National Centre for Social Research. Verdict: 0/91 malicious.
* **[natsal.ac.uk](https://www.virustotal.com/gui/domain/natsal.ac.uk)**: Official domain for the National Survey of Sexual Attitudes and Lifestyles. Verdict: 0/91 malicious.
* **[scpr.ac.uk](https://www.virustotal.com/gui/domain/scpr.ac.uk)**: Historical domain for Social and Community Planning Research. Verdict: 0/91 malicious.
* **[socres.ac.uk](https://www.virustotal.com/gui/domain/socres.ac.uk)**: Social research infrastructure asset. Verdict: 0/91 malicious.
* **[whatscotlandthinks.ac.uk](https://www.virustotal.com/gui/domain/whatscotlandthinks.ac.uk)**: Public policy research portal tracking public opinion in Scotland. Verdict: 0/91 malicious.

### 2. Communicating Files
* **[Gambling-behaviour-in-Great-Britain-2016.pdf (c05b61db2b78...)](https://www.virustotal.com/gui/file/c05b61db2b7887aec6262b7bd7c107098d89fc6e7439348e19c51e4a6ad8a5c9)**: Legitimate research publication in PDF format hosted on [natcen.ac.uk](https://www.virustotal.com/gui/domain/natcen.ac.uk). Verdict: 0/74 malicious. Complete absence of exploits or malicious macros.

### 3. Active Subdomains
The following subdomains were evaluated and determined to be legitimate operation endpoints:
* **Survey & Data Portals**: [websurveys.natcen.ac.uk](https://www.virustotal.com/gui/domain/websurveys.natcen.ac.uk), [mysurvey.natcen.ac.uk](https://www.virustotal.com/gui/domain/mysurvey.natcen.ac.uk), [bsa29.natcen.ac.uk](https://www.virustotal.com/gui/domain/bsa29.natcen.ac.uk), [ggs.natcen.ac.uk](https://www.virustotal.com/gui/domain/ggs.natcen.ac.uk), [youth.natcen.ac.uk](https://www.virustotal.com/gui/domain/youth.natcen.ac.uk), [ftz.natcen.ac.uk](https://www.virustotal.com/gui/domain/ftz.natcen.ac.uk), [secure.scpr.ac.uk](https://www.virustotal.com/gui/domain/secure.scpr.ac.uk), [www.scpr.ac.uk](https://www.virustotal.com/gui/domain/www.scpr.ac.uk), [www.socres.ac.uk](https://www.virustotal.com/gui/domain/www.socres.ac.uk), [www.natsal.ac.uk](https://www.virustotal.com/gui/domain/www.natsal.ac.uk).
* **Operational Infrastructure**: [tracking.natcen.ac.uk](https://www.virustotal.com/gui/domain/tracking.natcen.ac.uk), [proposals.natcen.ac.uk](https://www.virustotal.com/gui/domain/proposals.natcen.ac.uk), [contactus.natcen.ac.uk](https://www.virustotal.com/gui/domain/contactus.natcen.ac.uk), [status-page.natcen.ac.uk](https://www.virustotal.com/gui/domain/status-page.natcen.ac.uk), [info.natcen.ac.uk](https://www.virustotal.com/gui/domain/info.natcen.ac.uk).

### 4. IP Resolutions & Hosting Infrastructure
Historical and active IP resolutions connect these web assets to major, reputable content delivery networks (CDNs) and standard cloud/web hosting services:
* **Cloudflare Anycast CDN**: [172.67.213.64](https://www.virustotal.com/gui/ip-address/172.67.213.64), [104.21.23.205](https://www.virustotal.com/gui/ip-address/104.21.23.205) (Resolving [whatscotlandthinks.ac.uk](https://www.virustotal.com/gui/domain/whatscotlandthinks.ac.uk)).
* **GitHub Pages CDN**: [185.199.220.46](https://www.virustotal.com/gui/ip-address/185.199.220.46) (Resolving [natsal.ac.uk](https://www.virustotal.com/gui/domain/natsal.ac.uk)).
* **Pantheon Hosting**: [23.185.0.4](https://www.virustotal.com/gui/ip-address/23.185.0.4) (Resolving [natcen.ac.uk](https://www.virustotal.com/gui/domain/natcen.ac.uk)).
* **Legacy / Regional Web Servers**: [83.138.185.203](https://www.virustotal.com/gui/ip-address/83.138.185.203), [92.52.115.120](https://www.virustotal.com/gui/ip-address/92.52.115.120), [92.52.115.126](https://www.virustotal.com/gui/ip-address/92.52.115.126), [212.24.65.33](https://www.virustotal.com/gui/ip-address/212.24.65.33), [62.182.19.221](https://www.virustotal.com/gui/ip-address/62.182.19.221), [77.72.204.4](https://www.virustotal.com/gui/ip-address/77.72.204.4), [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10).

**Conclusion**: The evaluated network perimeter exhibits strong current security integrity with zero vendor detections across all assets. Maintenance of standard attack surface management and subdomain access controls remains the primary defense priority.

---

## Target (DOMAIN): [natcen.ac.uk](https://www.virustotal.com/gui/domain/natcen.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://natcen.ac.uk/publications/how-do-uk-workers-experience-respond-and-resolve-conflict-workplace](https://www.virustotal.com/gui/url/57bf9d6f6ca3abbb36abbcdf18f2ea104520192e37a0dbe292f803b184681af1) *(Verdict: 0/92 malicious)*
  - [http://natcen.ac.uk/](https://www.virustotal.com/gui/url/42c60ea3321cac7c1ce7c44504d65d9a3ee207e95078326f63965cd70c3ec3fc) *(Verdict: 0/92 malicious)*
  - [https://natcen.ac.uk/](https://www.virustotal.com/gui/url/127e394ba0c2cc2811f2981db81c1d650a48e47896f9fd8b226971b5b363ebbb) *(Verdict: 0/92 malicious)*
  - [https://natcen.ac.uk/publications/evaluating-long-term-impact-scotlands-tobacco-and-vaping-retail-register&ss=tw&rt=Evaluating+the+long+term+impact+of+Scotland's+Tobacco+and+Vaping+Retail+Register&cd=KhQxNjg2OTUzNTYxODk0Mjc3NDU2ODIeNDhkNWI0YjAzYjcxMWMyMDpjby51azplbjpHQjpM&ssp=AMJHsmW5cuqhSpfhAV8TWS8vetZXLczRRw](https://www.virustotal.com/gui/url/5ca1ef9ac3774166f77abd4b7fcffda32ef1c5805ddeb38e06d1deebe858d1a8) *(Verdict: 0/92 malicious)*
  - [https://natcen.ac.uk/publications/evaluating-long-term-impact-scotlands-tobacco-and-vaping-retail-register](https://www.virustotal.com/gui/url/28cc604d76b714cb252bf9b7dc40bc0392fef18febda2cc78520a11f512759e0) *(Verdict: 0/92 malicious)*
  - [https://natcen.ac.uk/publications/bsa-40-](https://www.virustotal.com/gui/url/ace98a4dac6e030eadb0f96b145766efbea9f997f4eb0eaeb9c3d3e8387cd26b) *(Verdict: 0/92 malicious)*
  - [https://natcen.ac.uk/sites/default/files/2026-06/bsa-43-|-higher-education-1926.pdf](https://www.virustotal.com/gui/url/ae1f7eca16a49b0f7f241bdc1585531037ee0afc5bb52ce92386d438f8c1d9c8) *(Verdict: 0/92 malicious)*
  - [https://natcen.ac.uk/publications/uk-and-us-attitudes-two-sides-same-coin](https://www.virustotal.com/gui/url/048ccebe5e01bbc2ce067da47598d3992294c7d1602e5083f6ebc0404c1fdd57) *(Verdict: 0/92 malicious)*
  - [https://natcen.ac.uk/sites/default/files/2024-02/Briefing-paper-Non-resident-fathers.pdf](https://www.virustotal.com/gui/url/695e98c69ab9d301029a55297451fbb59ef11b9abe874b84b375c577930075fe) *(Verdict: 0/91 malicious)*
  - [http://survey.natcen.ac.uk/](https://www.virustotal.com/gui/url/9a507922f0273b0ad0c19f9ce53cef1874851b793275222ed124e9ca04e7a4f2) *(Verdict: 0/92 malicious)*
  - [http://www.seed.natcen.ac.uk/](https://www.virustotal.com/gui/url/5b1b9ae5d03d76a072c395d9300da64296f4bedc3977d5a29fc599d2bd83a7da) *(Verdict: 0/92 malicious)*
  - [http://bsa-data.natcen.ac.uk/](https://www.virustotal.com/gui/url/c219b1b8d3f914e05c3828cf5d7e41b84e88fd316cce9eb320427269946dffa6) *(Verdict: 0/92 malicious)*
  - [http://bsa.natcen.ac.uk/](https://www.virustotal.com/gui/url/0e513f86af14948e6e563179c0e838deb41b18439bbfc863eecbfe0b8d03dd70) *(Verdict: 0/92 malicious)*
  - [http://bsa-30-data.natcen.ac.uk/](https://www.virustotal.com/gui/url/75d1777e2d1ceeb46f27656173ad91daf11824a0ed412964a27891e3d593f765) *(Verdict: 0/92 malicious)*
  - [https://bsa.natcen.ac.uk/](https://www.virustotal.com/gui/url/4b3a77df786e4748b6da5668a12ed06a4669662666fd247d8c8e0e4296136128) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [Gambling-behaviour-in-Great-Britain-2016.pdf (c05b61db2b78...)](https://www.virustotal.com/gui/file/c05b61db2b7887aec6262b7bd7c107098d89fc6e7439348e19c51e4a6ad8a5c9) *(Verdict: 0/74 malicious)*
- **IP / Domain Resolutions**:
  - [23.185.0.4](https://www.virustotal.com/gui/ip-address/23.185.0.4) *(Date: 2023-02-20)*
  - [83.138.185.203](https://www.virustotal.com/gui/ip-address/83.138.185.203) *(Date: 2019-12-06)*
  - [92.52.115.120](https://www.virustotal.com/gui/ip-address/92.52.115.120) *(Date: 2019-11-13)*
- **Subdomains**:
  - [tracking.natcen.ac.uk](https://www.virustotal.com/gui/domain/tracking.natcen.ac.uk)
  - [proposals.natcen.ac.uk](https://www.virustotal.com/gui/domain/proposals.natcen.ac.uk)
  - [chat.natcen.ac.uk](https://www.virustotal.com/gui/domain/chat.natcen.ac.uk)
  - [ai.natcen.ac.uk](https://www.virustotal.com/gui/domain/ai.natcen.ac.uk)
  - [contactus.natcen.ac.uk](https://www.virustotal.com/gui/domain/contactus.natcen.ac.uk)
  - [status-page.natcen.ac.uk](https://www.virustotal.com/gui/domain/status-page.natcen.ac.uk)
  - [bsa29.natcen.ac.uk](https://www.virustotal.com/gui/domain/bsa29.natcen.ac.uk)
  - [info.natcen.ac.uk](https://www.virustotal.com/gui/domain/info.natcen.ac.uk)
  - [demo.natcen.ac.uk](https://www.virustotal.com/gui/domain/demo.natcen.ac.uk)
  - [stagingnatweb.natcen.ac.uk](https://www.virustotal.com/gui/domain/stagingnatweb.natcen.ac.uk)
  - [websurveys.natcen.ac.uk](https://www.virustotal.com/gui/domain/websurveys.natcen.ac.uk)
  - [ggs.natcen.ac.uk](https://www.virustotal.com/gui/domain/ggs.natcen.ac.uk)
  - [ftz.natcen.ac.uk](https://www.virustotal.com/gui/domain/ftz.natcen.ac.uk)
  - [youth.natcen.ac.uk](https://www.virustotal.com/gui/domain/youth.natcen.ac.uk)
  - [mysurvey.natcen.ac.uk](https://www.virustotal.com/gui/domain/mysurvey.natcen.ac.uk)
---
## Target (DOMAIN): [natsal.ac.uk](https://www.virustotal.com/gui/domain/natsal.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.natsal.ac.uk/](https://www.virustotal.com/gui/url/8becb3358d735d917352f99eece5fb0cf03d03144b55f323a7fb6e0bf8019921) *(Verdict: 0/92 malicious)*
  - [http://natsal.ac.uk/](https://www.virustotal.com/gui/url/167aed8a2ff1c8c6b06ae735da9a2ebb121bb4bfbdf2b0afd0b505e1dcefd9f9) *(Verdict: 0/92 malicious)*
  - [https://natsal.ac.uk/](https://www.virustotal.com/gui/url/7589426098b1af2501e97e48564242a0ef7e4bd69f3fe34d89c32f97301cfa7c) *(Verdict: 0/92 malicious)*
  - [https://natsal.ac.uk/natsal-3](https://www.virustotal.com/gui/url/0423b7ec1a0b3a9e235752dbf305d74590de71f55ed8464c8374dc49dd6eddaf) *(Verdict: 0/90 malicious)*
  - [http://natsal.ac.uk/natsal-3](https://www.virustotal.com/gui/url/2b06af9017348a1f1a97f19d546e9ebea07d2d2602b700a18f8fc8b7ccd437fb) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [185.199.220.46](https://www.virustotal.com/gui/ip-address/185.199.220.46) *(Date: 2024-03-06)*
  - [62.182.19.221](https://www.virustotal.com/gui/ip-address/62.182.19.221) *(Date: 2023-08-15)*
  - [77.72.204.4](https://www.virustotal.com/gui/ip-address/77.72.204.4) *(Date: 2021-03-30)*
  - [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10) *(Date: 2021-01-27)*
  - [83.138.185.203](https://www.virustotal.com/gui/ip-address/83.138.185.203) *(Date: 2020-04-13)*
  - [92.52.115.120](https://www.virustotal.com/gui/ip-address/92.52.115.120) *(Date: 2019-08-05)*
  - [92.52.115.126](https://www.virustotal.com/gui/ip-address/92.52.115.126) *(Date: 2015-03-16)*
- **Subdomains**:
  - [natsal.ac.uk](https://www.virustotal.com/gui/domain/natsal.ac.uk)
  - [www.natsal.ac.uk](https://www.virustotal.com/gui/domain/www.natsal.ac.uk)
---
## Target (DOMAIN): [scpr.ac.uk](https://www.virustotal.com/gui/domain/scpr.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [secure.scpr.ac.uk](https://www.virustotal.com/gui/domain/secure.scpr.ac.uk)
  - [www.scpr.ac.uk](https://www.virustotal.com/gui/domain/www.scpr.ac.uk)
---
## Target (DOMAIN): [socres.ac.uk](https://www.virustotal.com/gui/domain/socres.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.24.65.33](https://www.virustotal.com/gui/ip-address/212.24.65.33) *(Date: 2019-11-29)*
- **Subdomains**:
  - [www.socres.ac.uk](https://www.virustotal.com/gui/domain/www.socres.ac.uk)
---
## Target (DOMAIN): [whatscotlandthinks.ac.uk](https://www.virustotal.com/gui/domain/whatscotlandthinks.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [172.67.213.64](https://www.virustotal.com/gui/ip-address/172.67.213.64) *(Date: 2024-09-30)*
  - [104.21.23.205](https://www.virustotal.com/gui/ip-address/104.21.23.205) *(Date: 2024-09-30)*
---