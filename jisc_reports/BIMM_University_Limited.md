# GTI Analysis Report
Generated on: 2026-07-31 12:50:34


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Threat Telemetry Assessment

**Report Prepared By:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Date of Assessment:** 2026-07-31  
**Dataset Scope:** Google Threat Intelligence (GTI) / VirusTotal Telemetry Evaluation  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on seven core web domains and associated digital infrastructure linked to BIMM University and its partner creative arts institutions. The primary target domains evaluated include:

* [bimm.ac.uk](https://www.virustotal.com/gui/domain/bimm.ac.uk)
* [bimmstudents.ac.uk](https://www.virustotal.com/gui/domain/bimmstudents.ac.uk)
* [email-bimm.ac.uk](https://www.virustotal.com/gui/domain/email-bimm.ac.uk)
* [ictheatre.ac.uk](https://www.virustotal.com/gui/domain/ictheatre.ac.uk)
* [ictheatrestudents.ac.uk](https://www.virustotal.com/gui/domain/ictheatrestudents.ac.uk)
* [screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/screenfilmschool.ac.uk)
* [sfsstudents.ac.uk](https://www.virustotal.com/gui/domain/sfsstudents.ac.uk)

### Key Findings & Security Posture
* **Overall Threat Severity:** **NONE / UNDETECTED**
* **Vendor Detections:** Across all evaluated primary domains, subdomains, communicated IP addresses, and associated web endpoints, **0 out of 91+ security vendors** reported malicious activity.
* **Infrastructure Composition:** The institutional network ecosystem relies heavily on Cloudflare reverse-proxy and CDN infrastructure (e.g., `104.26.x.x`, `172.67.x.x`, `104.21.x.x`) for performance optimization, DDoS mitigation, and SSL termination, alongside isolated Google Cloud Platform (GCP) hosting (`35.234.145.58`).
* **Attack Surface Risk:** While active malware infections, command-and-control (C2) communication, and malicious domain spoofing were not detected, open subdomains related to staging and QA environments (e.g., [develop.bimm.ac.uk](https://www.virustotal.com/gui/domain/develop.bimm.ac.uk), [qa.ictheatre.ac.uk](https://www.virustotal.com/gui/domain/qa.ictheatre.ac.uk), [staging.screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/staging.screenfilmschool.ac.uk)) represent potential shadow IT or pre-production exposure that warrants routine security monitoring.

---

## II. Threat Actors and Campaigns

Based strictly on current Google Threat Intelligence telemetry and VirusTotal multi-engine scans, **no specific Threat Actors or active Cybercrime Campaigns** have been observed targeting, compromising, or impersonating the analyzed infrastructure.

### Strategic Threat Context
Although no active malicious campaigns were detected in this dataset, educational and higher-education institutions globally remain high-value targets for specific threat categories:
1. **Credential Harvesting & Brand Impersonation:** Threat actors routinely establish lookalike domains targeting student and staff portals (such as [students.bimm.ac.uk](https://www.virustotal.com/gui/domain/students.bimm.ac.uk) or [techsupport.bimm.ac.uk](https://www.virustotal.com/gui/domain/techsupport.bimm.ac.uk)) to harvest single sign-on (SSO) credentials.
2. **Mail Server Exploitation:** Dedicated messaging domains such as [email-bimm.ac.uk](https://www.virustotal.com/gui/domain/email-bimm.ac.uk) and autodiscover services like [autodiscover.sfsstudents.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.sfsstudents.ac.uk) are potential vectors for BEC (Business Email Compromise) or phishing campaigns if email security configurations (SPF, DKIM, DMARC) are not strictly enforced.
3. **Pre-production Vulnerability Exploitation:** Unlinked development subdomains such as [develop.bimm.ac.uk](https://www.virustotal.com/gui/domain/develop.bimm.ac.uk) often lack the baseline security hardening present on production environments, making them targets for opportunistic scanning tools.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Implement Continuous Subdomain & Staging Monitoring:** Secure, restrict, or place authentication requirements behind development and testing endpoints including [develop.bimm.ac.uk](https://www.virustotal.com/gui/domain/develop.bimm.ac.uk), [qa.ictheatre.ac.uk](https://www.virustotal.com/gui/domain/qa.ictheatre.ac.uk), [staging.ictheatre.ac.uk](https://www.virustotal.com/gui/domain/staging.ictheatre.ac.uk), [qa.screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/qa.screenfilmschool.ac.uk), and [staging.screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/staging.screenfilmschool.ac.uk).
2. **Email Security Alignment:** Verify that [email-bimm.ac.uk](https://www.virustotal.com/gui/domain/email-bimm.ac.uk) and [sfsstudents.ac.uk](https://www.virustotal.com/gui/domain/sfsstudents.ac.uk) enforce strict `DMARC p=reject` policies to mitigate outbound domain spoofing.
3. **Brand Protection & Typosquat Hunting:** Execute proactive domain registration sweeps to identify external domains typosquatting target assets like [bimmstudents.ac.uk](https://www.virustotal.com/gui/domain/bimmstudents.ac.uk) or [ictheatrestudents.ac.uk](https://www.virustotal.com/gui/domain/ictheatrestudents.ac.uk).

### Proactive Threat Hunting YARA Rule
The following draft YARA rule is designed for threat hunting across web gateway logs, phishing kits, and scraped landing pages to identify unauthorized cloning or credential harvesting campaigns targeting BIMM University assets:

```yara
rule Proactive_Academic_Phishing_Hunter {
    meta:
        description = "Detects phishing kit artifacts and credential harvesters impersonating BIMM University entities"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        reference = "GTI-BIMM-Telemetry-Analysis"
    strings:
        $domain1 = "bimm.ac.uk" ascii wide nocase
        $domain2 = "ictheatre.ac.uk" ascii wide nocase
        $domain3 = "screenfilmschool.ac.uk" ascii wide nocase
        $portal1 = "students.bimm.ac.uk" ascii wide nocase
        $portal2 = "techsupport.bimm.ac.uk" ascii wide nocase
        $portal3 = "enrolmentsupport.bimm.ac.uk" ascii wide nocase
        $kw1 = "Student Login" ascii wide nocase
        $kw2 = "Academic Regulations" ascii wide nocase
    condition:
        any of ($domain*) and (any of ($portal*) or 1 of ($kw*))
}
```

### Infrastructure Telemetry & Monitoring Candidates
While all observed IP addresses and domains are currently marked **UNDETECTED**, the following resolving infrastructure should be maintained in network observability tools (SIEM/EDR/NDR) for traffic baseline benchmarking:

* **Primary Academic Domains:**
  * [bimm.ac.uk](https://www.virustotal.com/gui/domain/bimm.ac.uk)
  * [bimmstudents.ac.uk](https://www.virustotal.com/gui/domain/bimmstudents.ac.uk)
  * [email-bimm.ac.uk](https://www.virustotal.com/gui/domain/email-bimm.ac.uk)
  * [ictheatre.ac.uk](https://www.virustotal.com/gui/domain/ictheatre.ac.uk)
  * [ictheatrestudents.ac.uk](https://www.virustotal.com/gui/domain/ictheatrestudents.ac.uk)
  * [screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/screenfilmschool.ac.uk)
  * [sfsstudents.ac.uk](https://www.virustotal.com/gui/domain/sfsstudents.ac.uk)

* **Key Observed Resolution Nodes:**
  * [104.26.0.233](https://www.virustotal.com/gui/ip-address/104.26.0.233)
  * [172.67.71.195](https://www.virustotal.com/gui/ip-address/172.67.71.195)
  * [104.26.1.233](https://www.virustotal.com/gui/ip-address/104.26.1.233)
  * [172.67.204.44](https://www.virustotal.com/gui/ip-address/172.67.204.44)
  * [104.21.22.100](https://www.virustotal.com/gui/ip-address/104.21.22.100)
  * [35.234.145.58](https://www.virustotal.com/gui/ip-address/35.234.145.58)
  * [104.26.12.193](https://www.virustotal.com/gui/ip-address/104.26.12.193)
  * [104.26.11.163](https://www.virustotal.com/gui/ip-address/104.26.11.163)
  * [188.114.96.2](https://www.virustotal.com/gui/ip-address/188.114.96.2)
  * [213.246.110.162](https://www.virustotal.com/gui/ip-address/213.246.110.162)

---

## IV. Key Threats Identified

The dataset was thoroughly categorized by severity based on security vendor telemetry and technical assessments.

### 1. Critical Severity Threats
* **No Critical Severity Threats Identified.** No active malware, ransom tools, exploits, or C2 nodes were detected within the target dataset.

### 2. High Severity Threats
* **No High Severity Threats Identified.** No malicious file hashes, compromised endpoints, or flagged malicious URLs were discovered.

### 3. Medium Severity Threats
* **No Medium Severity Threats Identified.**

### 4. Low Severity / Operational Attack Surface Risks
* **Publicly Exposed Pre-Production Infrastructure:**  
  Several subdomains designated for development, QA, and staging are accessible in global DNS routing:
  * [develop.bimm.ac.uk](https://www.virustotal.com/gui/domain/develop.bimm.ac.uk)
  * [qa.ictheatre.ac.uk](https://www.virustotal.com/gui/domain/qa.ictheatre.ac.uk)
  * [staging.ictheatre.ac.uk](https://www.virustotal.com/gui/domain/staging.ictheatre.ac.uk)
  * [qa.screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/qa.screenfilmschool.ac.uk)
  * [staging.screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/staging.screenfilmschool.ac.uk)

  *Risk Impact:* Unprotected staging environments frequently harbor debugging features, unpatched software versions, or exposed configuration parameters that attackers utilize to gain an initial foothold.

---

## V. Undetected/Benign Observations

All targets evaluated in this report returned an assessment verdict of **UNDETECTED (0 Security Vendor Detections)**. A detailed breakdown of the legitimate institutional infrastructure is provided below:

### Target Domain Breakdown

#### 1. [bimm.ac.uk](https://www.virustotal.com/gui/domain/bimm.ac.uk)
* **Verdict:** 0/91 Malicious | UNDETECTED | Severity: NONE
* **Subdomain Network:** Encompasses key administrative and operational nodes including [studentsupport.bimm.ac.uk](https://www.virustotal.com/gui/domain/studentsupport.bimm.ac.uk), [enrolmentsupport.bimm.ac.uk](https://www.virustotal.com/gui/domain/enrolmentsupport.bimm.ac.uk), [enrollinks.bimm.ac.uk](https://www.virustotal.com/gui/domain/enrollinks.bimm.ac.uk), [connect.bimm.ac.uk](https://www.virustotal.com/gui/domain/connect.bimm.ac.uk), [techsupport.bimm.ac.uk](https://www.virustotal.com/gui/domain/techsupport.bimm.ac.uk), [mail.bimm.ac.uk](https://www.virustotal.com/gui/domain/mail.bimm.ac.uk), [online.bimm.ac.uk](https://www.virustotal.com/gui/domain/online.bimm.ac.uk), [bimmonline.bimm.ac.uk](https://www.virustotal.com/gui/domain/bimmonline.bimm.ac.uk), [links.bimm.ac.uk](https://www.virustotal.com/gui/domain/links.bimm.ac.uk), [library.bimm.ac.uk](https://www.virustotal.com/gui/domain/library.bimm.ac.uk), [students.bimm.ac.uk](https://www.virustotal.com/gui/domain/students.bimm.ac.uk), [box.bimm.ac.uk](https://www.virustotal.com/gui/domain/box.bimm.ac.uk), and [failover.bimm.ac.uk](https://www.virustotal.com/gui/domain/failover.bimm.ac.uk).
* **Analyzed URLs & Documents:** Verified benign endpoints such as [https://bimmonline.bimm.ac.uk/](https://www.virustotal.com/gui/url/23cd868719f2f49f91d3402031837e8753d3ae31794a9c1fcd2431e347809997), [http://bimm.ac.uk/](https://www.virustotal.com/gui/url/ada5507642233b87527e0ee5989419b644069c851f61e00feee5050f26b8065f), [https://bimm.ac.uk/](https://www.virustotal.com/gui/url/6d7e002b9b3a5c63851a4d07a863e7505d2ff8e9209f65f470c42585f46141e5), [https://www.bimm.ac.uk/](https://www.virustotal.com/gui/url/6eb6b84717995759219a3d975d3ecbabf9801215c525d0b55b940696760b470b), [https://techsupport.bimm.ac.uk/](https://www.virustotal.com/gui/url/881ddc0f735ac1f349813c1249fa70905d0052e668ac7555708bf569f0b271b5), [http://www.bimm.ac.uk/](https://www.virustotal.com/gui/url/c03ea665fe7880e4967d61e2ff263a6758cbf75f2f8c880240e1cbc5793a7605), [https://online.bimm.ac.uk/](https://www.virustotal.com/gui/url/695435da18eced063071fe59abb10cdd7143769df132c0dff46eb10b3d7b72f1), [https://develop.bimm.ac.uk/](https://www.virustotal.com/gui/url/6df6c6cac19721e201a89e4c411e43f21267b464abb59bac330ba21d1a8bce9e), [http://bimm.ac.uk/study/tutors](https://www.virustotal.com/gui/url/409721927f330ac705c3303c188186b63bd7b3e7f2ad7ca02fc5cb96fc272fcc), [http://bimm.ac.uk/document/student-disciplinary](https://www.virustotal.com/gui/url/ab7a0a8a2d5a6e3ffb651ad2168b81dca0f34fa008978ff9e3fa6ac28676a367), [http://bimm.ac.uk/academic-regulations-bimm](https://www.virustotal.com/gui/url/dc7004c9164e3ad7a2648ff3b1a8d560896b1142425b5272fe61b74d475ec875), [http://bimm.ac.uk/wp-content/documents/student-code-of-conduct.pdf?v4.0](https://www.virustotal.com/gui/url/6b702b204f9861efe9ce2195e245fbdfed6f1964cc51e4cd816d706fc437a592), [http://bimm.ac.uk/hamburg](https://www.virustotal.com/gui/url/161b793950a62ad7e83d17e56c478e910a373d7a7d28565bc20b0d74d14f0c62), [http://bimm.ac.uk/document/fitness-to-study](https://www.virustotal.com/gui/url/939e4c77e064596d0f6f3062de7e267298a5c80f9b2d04ccc20651cdf051228f), and [http://bimm.ac.uk/document/uk-terms-conditions](https://www.virustotal.com/gui/url/bcf2692a3058e15183d55558d9bbe2a84b8690cad5dfd27213d66fc54c98d6d3).
* **IP Resolutions:** Historically resolved to Cloudflare infrastructure including [104.26.0.233](https://www.virustotal.com/gui/ip-address/104.26.0.233), [172.67.71.195](https://www.virustotal.com/gui/ip-address/172.67.71.195), [104.26.1.233](https://www.virustotal.com/gui/ip-address/104.26.1.233), [172.67.204.44](https://www.virustotal.com/gui/ip-address/172.67.204.44), [104.21.22.100](https://www.virustotal.com/gui/ip-address/104.21.22.100), [104.20.84.130](https://www.virustotal.com/gui/ip-address/104.20.84.130), [172.67.3.218](https://www.virustotal.com/gui/ip-address/172.67.3.218), [104.20.85.130](https://www.virustotal.com/gui/ip-address/104.20.85.130), [104.20.238.117](https://www.virustotal.com/gui/ip-address/104.20.238.117), and [104.20.237.117](https://www.virustotal.com/gui/ip-address/104.20.237.117), alongside Google Cloud node [35.234.145.58](https://www.virustotal.com/gui/ip-address/35.234.145.58).

#### 2. [bimmstudents.ac.uk](https://www.virustotal.com/gui/domain/bimmstudents.ac.uk)
* **Verdict:** 0/91 Malicious | UNDETECTED | Severity: NONE
* **Subdomains:** [www.bimmstudents.ac.uk](https://www.virustotal.com/gui/domain/www.bimmstudents.ac.uk)
* **IP Resolutions:** Resolves via Cloudflare IPs [104.21.4.251](https://www.virustotal.com/gui/ip-address/104.21.4.251), [104.28.2.75](https://www.virustotal.com/gui/ip-address/104.28.2.75), [104.28.3.75](https://www.virustotal.com/gui/ip-address/104.28.3.75), and [172.67.132.170](https://www.virustotal.com/gui/ip-address/172.67.132.170).

#### 3. [email-bimm.ac.uk](https://www.virustotal.com/gui/domain/email-bimm.ac.uk)
* **Verdict:** 0/91 Malicious | UNDETECTED | Severity: NONE
* **Associated Endpoints:** Clean verdict associated with [http://email-bimm.ac.uk/](https://www.virustotal.com/gui/url/ee16b47daece780ee3d36d15be006443c9c3155b999946a3f21e0d70f2479c6d).

#### 4. [ictheatre.ac.uk](https://www.virustotal.com/gui/domain/ictheatre.ac.uk)
* **Verdict:** 0/91 Malicious | UNDETECTED | Severity: NONE
* **Subdomain Infrastructure:** Includes [lecturers.ictheatre.ac.uk](https://www.virustotal.com/gui/domain/lecturers.ictheatre.ac.uk), [library.ictheatre.ac.uk](https://www.virustotal.com/gui/domain/library.ictheatre.ac.uk), [www.ictheatre.ac.uk](https://www.virustotal.com/gui/domain/www.ictheatre.ac.uk), alongside testing subdomains [qa.ictheatre.ac.uk](https://www.virustotal.com/gui/domain/qa.ictheatre.ac.uk) and [staging.ictheatre.ac.uk](https://www.virustotal.com/gui/domain/staging.ictheatre.ac.uk).
* **Associated URLs:** [https://ictheatre.ac.uk/](https://www.virustotal.com/gui/url/eadb1a188349951cd73f99a94a4c99287f7db91fc6c6620123b4d9156e3c9ad9) and [http://ictheatre.ac.uk/](https://www.virustotal.com/gui/url/007a4895ba7c49a95769c89a2d3e64d5e63bb4803d4e67d34b130fff04382c3a).
* **IP Resolutions:** Resolves via Cloudflare IPs [104.26.12.193](https://www.virustotal.com/gui/ip-address/104.26.12.193), [104.26.13.193](https://www.virustotal.com/gui/ip-address/104.26.13.193), [172.67.71.164](https://www.virustotal.com/gui/ip-address/172.67.71.164), [104.21.29.175](https://www.virustotal.com/gui/ip-address/104.21.29.175), [104.31.80.159](https://www.virustotal.com/gui/ip-address/104.31.80.159), [104.31.81.159](https://www.virustotal.com/gui/ip-address/104.31.81.159), [172.67.149.143](https://www.virustotal.com/gui/ip-address/172.67.149.143), and GCP node [35.234.145.58](https://www.virustotal.com/gui/ip-address/35.234.145.58).

#### 5. [ictheatrestudents.ac.uk](https://www.virustotal.com/gui/domain/ictheatrestudents.ac.uk)
* **Verdict:** 0/91 Malicious | UNDETECTED | Severity: NONE
* **IP Resolutions:** Resolves to Cloudflare IP blocks [104.21.10.209](https://www.virustotal.com/gui/ip-address/104.21.10.209), [104.31.80.228](https://www.virustotal.com/gui/ip-address/104.31.80.228), [172.67.164.132](https://www.virustotal.com/gui/ip-address/172.67.164.132), and [104.31.81.228](https://www.virustotal.com/gui/ip-address/104.31.81.228).

#### 6. [screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/screenfilmschool.ac.uk)
* **Verdict:** 0/91 Malicious | UNDETECTED | Severity: NONE
* **Subdomain Network:** Encompasses [archive.screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/archive.screenfilmschool.ac.uk), [library.screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/library.screenfilmschool.ac.uk), [students.screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/students.screenfilmschool.ac.uk), [enterpriseenrollment.screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.screenfilmschool.ac.uk), [sip.screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/sip.screenfilmschool.ac.uk), [www.screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/www.screenfilmschool.ac.uk), and pre-production subdomains [qa.screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/qa.screenfilmschool.ac.uk) and [staging.screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/staging.screenfilmschool.ac.uk).
* **Associated Endpoints & Documents:** Evaluated clean web URLs include [http://screenfilmschool.ac.uk/](https://www.virustotal.com/gui/url/229df65cfdd9be1dbb1e1c8b4948868e83a041dc6fb08f8692a1ad056296e221), [https://screenfilmschool.ac.uk/?gad_source=1](https://www.virustotal.com/gui/url/81ecd8ed410623294909615ea0d7310edd692116ca13656367f182b0e10d5cf3), [https://screenfilmschool.ac.uk/news/the-uk-film-and-tv-industry-is-booming-are-you-ready-for-it/](https://www.virustotal.com/gui/url/9a9f3ffc7ba46a7f6c796dff4e4fcf8ea5755fe77817820b96bcd1084bb640e6), [https://screenfilmschool.ac.uk/](https://www.virustotal.com/gui/url/b74714a2bf4b976be45484222dcd9deeccfad1f631a20368a286fabfa6bea8b1), [https://screenfilmschool.ac.uk/courses/ba-hons-production-design/](https://www.virustotal.com/gui/url/a002f8116fab54a297c9cddddebc1ad800d4affc4ee881f6e97517b48c59d51b), [https://screenfilmschool.ac.uk/news/screen-and-film-school-brighton-announce-brand-new-building-for-2021-brighton-film-studios/](https://www.virustotal.com/gui/url/ecd469cb326d9f76006cde4279fdc926343818088cd4b2fc161ab73d29d3c5b3), static document [http://screenfilmschool.ac.uk/wp-content/uploads/2017/07/Film-Summer-School-2017-Topic-List.docx](https://www.virustotal.com/gui/url/51f6f8076983ba89ccfa4b272d675316411aa2291d6bd1d11516b713fc8fc917), resource link [96fac45c5344ae4426c34307885736ae0011ff8ad0049a7096c5af04a4e6f288](https://www.virustotal.com/gui/url/96fac45c5344ae4426c34307885736ae0011ff8ad0049a7096c5af04a4e6f288), [https://screenfilmschool.ac.uk/courses/ma-screen-film-production/](https://www.virustotal.com/gui/url/3dd79b6b7f334f6357aa18b52f859981bc04b1ef7c4d3be69b1930f0e19bdb89), [https://screenfilmschool.ac.uk/student-support/](https://www.virustotal.com/gui/url/8745e2c2db00acb212470d729bae1084120b70672b14cb578197a15711d1b6f7), [https://screenfilmschool.ac.uk/contact-us/](https://www.virustotal.com/gui/url/0886ee5222358960fe991a838f65444db7f7ccac92846be477e19d068c694484), [https://screenfilmschool.ac.uk/tutors/](https://www.virustotal.com/gui/url/12959c330147110105bcdcb5c2f4a5d0600bbc8c75c01816a135b3677f67e9ed), [https://screenfilmschool.ac.uk/tech-talk-chris-plevin/](https://www.virustotal.com/gui/url/f4e0cd360f9a8254452b0bf82a327cec87d95779195bbe7f3b159b121217b48e), [https://screenfilmschool.ac.uk/masterclass-grant-gee/](https://www.virustotal.com/gui/url/b56f6d9065e3b9e7fcc70b0f637414a8cf365a409c1cb2308d1b16703211e0b6), and [https://screenfilmschool.ac.uk/news-events/](https://www.virustotal.com/gui/url/9f6500ed2a2fac3730c47175da6594f72010e309d817224cc51325e47760fe51).
* **IP Resolutions:** [104.26.11.163](https://www.virustotal.com/gui/ip-address/104.26.11.163), [104.26.10.163](https://www.virustotal.com/gui/ip-address/104.26.10.163), [172.67.73.132](https://www.virustotal.com/gui/ip-address/172.67.73.132), [188.114.96.2](https://www.virustotal.com/gui/ip-address/188.114.96.2), [104.21.5.117](https://www.virustotal.com/gui/ip-address/104.21.5.117), [104.28.10.86](https://www.virustotal.com/gui/ip-address/104.28.10.86), [104.28.11.86](https://www.virustotal.com/gui/ip-address/104.28.11.86), [172.67.133.96](https://www.virustotal.com/gui/ip-address/172.67.133.96), GCP node [35.234.145.58](https://www.virustotal.com/gui/ip-address/35.234.145.58), and [213.246.110.162](https://www.virustotal.com/gui/ip-address/213.246.110.162).

#### 7. [sfsstudents.ac.uk](https://www.virustotal.com/gui/domain/sfsstudents.ac.uk)
* **Verdict:** 0/91 Malicious | UNDETECTED | Severity: NONE
* **Subdomains:** [autodiscover.sfsstudents.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.sfsstudents.ac.uk) (Exchange Autodiscover endpoint)
* **IP Resolutions:** Resolves to Cloudflare IP blocks [104.21.79.235](https://www.virustotal.com/gui/ip-address/104.21.79.235), [104.27.146.175](https://www.virustotal.com/gui/ip-address/104.27.146.175), [172.67.150.8](https://www.virustotal.com/gui/ip-address/172.67.150.8), and [104.27.147.175](https://www.virustotal.com/gui/ip-address/104.27.147.175).

### Summary Conclusion
The analyzed domain infrastructure shows **zero evidence of current compromise** across global security intelligence vendor engines. Security controls should remain focused on maintaining DNS integrity, auditing pre-production environment exposure, and enforcing strict SPF/DKIM/DMARC email protections across all official academic domains.

---

## Target (DOMAIN): [bimm.ac.uk](https://www.virustotal.com/gui/domain/bimm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://bimmonline.bimm.ac.uk/](https://www.virustotal.com/gui/url/23cd868719f2f49f91d3402031837e8753d3ae31794a9c1fcd2431e347809997) *(Verdict: 0/92 malicious)*
  - [http://bimm.ac.uk/](https://www.virustotal.com/gui/url/ada5507642233b87527e0ee5989419b644069c851f61e00feee5050f26b8065f) *(Verdict: 0/92 malicious)*
  - [https://bimm.ac.uk/](https://www.virustotal.com/gui/url/6d7e002b9b3a5c63851a4d07a863e7505d2ff8e9209f65f470c42585f46141e5) *(Verdict: 0/92 malicious)*
  - [https://www.bimm.ac.uk/](https://www.virustotal.com/gui/url/6eb6b84717995759219a3d975d3ecbabf9801215c525d0b55b940696760b470b) *(Verdict: 0/93 malicious)*
  - [https://techsupport.bimm.ac.uk/](https://www.virustotal.com/gui/url/881ddc0f735ac1f349813c1249fa70905d0052e668ac7555708bf569f0b271b5) *(Verdict: 0/92 malicious)*
  - [http://www.bimm.ac.uk/](https://www.virustotal.com/gui/url/c03ea665fe7880e4967d61e2ff263a6758cbf75f2f8c880240e1cbc5793a7605) *(Verdict: 0/91 malicious)*
  - [https://online.bimm.ac.uk/](https://www.virustotal.com/gui/url/695435da18eced063071fe59abb10cdd7143769df132c0dff46eb10b3d7b72f1) *(Verdict: 0/97 malicious)*
  - [https://develop.bimm.ac.uk/](https://www.virustotal.com/gui/url/6df6c6cac19721e201a89e4c411e43f21267b464abb59bac330ba21d1a8bce9e) *(Verdict: 0/97 malicious)*
  - [http://bimm.ac.uk/study/tutors](https://www.virustotal.com/gui/url/409721927f330ac705c3303c188186b63bd7b3e7f2ad7ca02fc5cb96fc272fcc) *(Verdict: 0/96 malicious)*
  - [http://bimm.ac.uk/document/student-disciplinary](https://www.virustotal.com/gui/url/ab7a0a8a2d5a6e3ffb651ad2168b81dca0f34fa008978ff9e3fa6ac28676a367) *(Verdict: 0/96 malicious)*
  - [http://bimm.ac.uk/academic-regulations-bimm](https://www.virustotal.com/gui/url/dc7004c9164e3ad7a2648ff3b1a8d560896b1142425b5272fe61b74d475ec875) *(Verdict: 0/96 malicious)*
  - [http://bimm.ac.uk/wp-content/documents/student-code-of-conduct.pdf?v4.0](https://www.virustotal.com/gui/url/6b702b204f9861efe9ce2195e245fbdfed6f1964cc51e4cd816d706fc437a592) *(Verdict: 0/96 malicious)*
  - [http://bimm.ac.uk/hamburg](https://www.virustotal.com/gui/url/161b793950a62ad7e83d17e56c478e910a373d7a7d28565bc20b0d74d14f0c62) *(Verdict: 0/96 malicious)*
  - [http://bimm.ac.uk/document/fitness-to-study](https://www.virustotal.com/gui/url/939e4c77e064596d0f6f3062de7e267298a5c80f9b2d04ccc20651cdf051228f) *(Verdict: 0/96 malicious)*
  - [http://bimm.ac.uk/document/uk-terms-conditions](https://www.virustotal.com/gui/url/bcf2692a3058e15183d55558d9bbe2a84b8690cad5dfd27213d66fc54c98d6d3) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [104.26.0.233](https://www.virustotal.com/gui/ip-address/104.26.0.233) *(Date: 2024-07-09)*
  - [172.67.71.195](https://www.virustotal.com/gui/ip-address/172.67.71.195) *(Date: 2024-04-08)*
  - [104.26.1.233](https://www.virustotal.com/gui/ip-address/104.26.1.233) *(Date: 2024-04-06)*
  - [172.67.204.44](https://www.virustotal.com/gui/ip-address/172.67.204.44) *(Date: 2024-02-23)*
  - [104.21.22.100](https://www.virustotal.com/gui/ip-address/104.21.22.100) *(Date: 2024-02-22)*
  - [104.20.84.130](https://www.virustotal.com/gui/ip-address/104.20.84.130) *(Date: 2020-10-02)*
  - [172.67.3.218](https://www.virustotal.com/gui/ip-address/172.67.3.218) *(Date: 2020-10-02)*
  - [104.20.85.130](https://www.virustotal.com/gui/ip-address/104.20.85.130) *(Date: 2020-10-02)*
  - [35.234.145.58](https://www.virustotal.com/gui/ip-address/35.234.145.58) *(Date: 2019-12-06)*
  - [104.20.238.117](https://www.virustotal.com/gui/ip-address/104.20.238.117) *(Date: 2019-08-19)*
  - [104.20.237.117](https://www.virustotal.com/gui/ip-address/104.20.237.117) *(Date: 2019-08-19)*
- **Subdomains**:
  - [studentsupport.bimm.ac.uk](https://www.virustotal.com/gui/domain/studentsupport.bimm.ac.uk)
  - [enrolmentsupport.bimm.ac.uk](https://www.virustotal.com/gui/domain/enrolmentsupport.bimm.ac.uk)
  - [enrollinks.bimm.ac.uk](https://www.virustotal.com/gui/domain/enrollinks.bimm.ac.uk)
  - [connect.bimm.ac.uk](https://www.virustotal.com/gui/domain/connect.bimm.ac.uk)
  - [techsupport.bimm.ac.uk](https://www.virustotal.com/gui/domain/techsupport.bimm.ac.uk)
  - [mail.bimm.ac.uk](https://www.virustotal.com/gui/domain/mail.bimm.ac.uk)
  - [online.bimm.ac.uk](https://www.virustotal.com/gui/domain/online.bimm.ac.uk)
  - [bimmonline.bimm.ac.uk](https://www.virustotal.com/gui/domain/bimmonline.bimm.ac.uk)
  - [develop.bimm.ac.uk](https://www.virustotal.com/gui/domain/develop.bimm.ac.uk)
  - [links.bimm.ac.uk](https://www.virustotal.com/gui/domain/links.bimm.ac.uk)
  - [bimm.ac.uk](https://www.virustotal.com/gui/domain/bimm.ac.uk)
  - [library.bimm.ac.uk](https://www.virustotal.com/gui/domain/library.bimm.ac.uk)
  - [students.bimm.ac.uk](https://www.virustotal.com/gui/domain/students.bimm.ac.uk)
  - [box.bimm.ac.uk](https://www.virustotal.com/gui/domain/box.bimm.ac.uk)
  - [failover.bimm.ac.uk](https://www.virustotal.com/gui/domain/failover.bimm.ac.uk)
---
## Target (DOMAIN): [bimmstudents.ac.uk](https://www.virustotal.com/gui/domain/bimmstudents.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [104.21.4.251](https://www.virustotal.com/gui/ip-address/104.21.4.251) *(Date: 2021-06-19)*
  - [104.28.2.75](https://www.virustotal.com/gui/ip-address/104.28.2.75) *(Date: 2020-08-10)*
  - [104.28.3.75](https://www.virustotal.com/gui/ip-address/104.28.3.75) *(Date: 2020-08-10)*
  - [172.67.132.170](https://www.virustotal.com/gui/ip-address/172.67.132.170) *(Date: 2020-08-10)*
- **Subdomains**:
  - [www.bimmstudents.ac.uk](https://www.virustotal.com/gui/domain/www.bimmstudents.ac.uk)
---
## Target (DOMAIN): [email-bimm.ac.uk](https://www.virustotal.com/gui/domain/email-bimm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://email-bimm.ac.uk/](https://www.virustotal.com/gui/url/ee16b47daece780ee3d36d15be006443c9c3155b999946a3f21e0d70f2479c6d) *(Verdict: 0/97 malicious)*
---
## Target (DOMAIN): [ictheatre.ac.uk](https://www.virustotal.com/gui/domain/ictheatre.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ictheatre.ac.uk/](https://www.virustotal.com/gui/url/eadb1a188349951cd73f99a94a4c99287f7db91fc6c6620123b4d9156e3c9ad9) *(Verdict: 0/92 malicious)*
  - [http://ictheatre.ac.uk/](https://www.virustotal.com/gui/url/007a4895ba7c49a95769c89a2d3e64d5e63bb4803d4e67d34b130fff04382c3a) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [104.26.12.193](https://www.virustotal.com/gui/ip-address/104.26.12.193) *(Date: 2024-06-27)*
  - [104.26.13.193](https://www.virustotal.com/gui/ip-address/104.26.13.193) *(Date: 2024-04-29)*
  - [172.67.71.164](https://www.virustotal.com/gui/ip-address/172.67.71.164) *(Date: 2024-04-08)*
  - [104.21.29.175](https://www.virustotal.com/gui/ip-address/104.21.29.175) *(Date: 2021-07-08)*
  - [104.31.80.159](https://www.virustotal.com/gui/ip-address/104.31.80.159) *(Date: 2020-10-27)*
  - [104.31.81.159](https://www.virustotal.com/gui/ip-address/104.31.81.159) *(Date: 2020-10-27)*
  - [172.67.149.143](https://www.virustotal.com/gui/ip-address/172.67.149.143) *(Date: 2020-10-27)*
  - [35.234.145.58](https://www.virustotal.com/gui/ip-address/35.234.145.58) *(Date: 2019-11-25)*
- **Subdomains**:
  - [ictheatre.ac.uk](https://www.virustotal.com/gui/domain/ictheatre.ac.uk)
  - [lecturers.ictheatre.ac.uk](https://www.virustotal.com/gui/domain/lecturers.ictheatre.ac.uk)
  - [library.ictheatre.ac.uk](https://www.virustotal.com/gui/domain/library.ictheatre.ac.uk)
  - [qa.ictheatre.ac.uk](https://www.virustotal.com/gui/domain/qa.ictheatre.ac.uk)
  - [staging.ictheatre.ac.uk](https://www.virustotal.com/gui/domain/staging.ictheatre.ac.uk)
  - [www.ictheatre.ac.uk](https://www.virustotal.com/gui/domain/www.ictheatre.ac.uk)
---
## Target (DOMAIN): [ictheatrestudents.ac.uk](https://www.virustotal.com/gui/domain/ictheatrestudents.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [104.21.10.209](https://www.virustotal.com/gui/ip-address/104.21.10.209) *(Date: 2021-01-14)*
  - [104.31.80.228](https://www.virustotal.com/gui/ip-address/104.31.80.228) *(Date: 2020-10-01)*
  - [172.67.164.132](https://www.virustotal.com/gui/ip-address/172.67.164.132) *(Date: 2020-10-01)*
  - [104.31.81.228](https://www.virustotal.com/gui/ip-address/104.31.81.228) *(Date: 2020-10-01)*
---
## Target (DOMAIN): [screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/screenfilmschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://screenfilmschool.ac.uk/](https://www.virustotal.com/gui/url/229df65cfdd9be1dbb1e1c8b4948868e83a041dc6fb08f8692a1ad056296e221) *(Verdict: 0/92 malicious)*
  - [https://screenfilmschool.ac.uk/?gad_source=1](https://www.virustotal.com/gui/url/81ecd8ed410623294909615ea0d7310edd692116ca13656367f182b0e10d5cf3) *(Verdict: 0/96 malicious)*
  - [https://screenfilmschool.ac.uk/news/the-uk-film-and-tv-industry-is-booming-are-you-ready-for-it/](https://www.virustotal.com/gui/url/9a9f3ffc7ba46a7f6c796dff4e4fcf8ea5755fe77817820b96bcd1084bb640e6) *(Verdict: 0/96 malicious)*
  - [https://screenfilmschool.ac.uk/](https://www.virustotal.com/gui/url/b74714a2bf4b976be45484222dcd9deeccfad1f631a20368a286fabfa6bea8b1) *(Verdict: 0/96 malicious)*
  - [https://screenfilmschool.ac.uk/courses/ba-hons-production-design/](https://www.virustotal.com/gui/url/a002f8116fab54a297c9cddddebc1ad800d4affc4ee881f6e97517b48c59d51b) *(Verdict: 0/95 malicious)*
  - [https://screenfilmschool.ac.uk/news/screen-and-film-school-brighton-announce-brand-new-building-for-2021-brighton-film-studios/](https://www.virustotal.com/gui/url/ecd469cb326d9f76006cde4279fdc926343818088cd4b2fc161ab73d29d3c5b3) *(Verdict: 0/92 malicious)*
  - [http://screenfilmschool.ac.uk/wp-content/uploads/2017/07/Film-Summer-School-2017-Topic-List.docx](https://www.virustotal.com/gui/url/51f6f8076983ba89ccfa4b272d675316411aa2291d6bd1d11516b713fc8fc917) *(Verdict: 0/90 malicious)*
  - [96fac45c5344ae4426c34307885736ae0011ff8ad0049a7096c5af04a4e6f288](https://www.virustotal.com/gui/url/96fac45c5344ae4426c34307885736ae0011ff8ad0049a7096c5af04a4e6f288) *(Verdict: Undetected)*
  - [https://screenfilmschool.ac.uk/courses/ma-screen-film-production/](https://www.virustotal.com/gui/url/3dd79b6b7f334f6357aa18b52f859981bc04b1ef7c4d3be69b1930f0e19bdb89) *(Verdict: 0/93 malicious)*
  - [https://screenfilmschool.ac.uk/student-support/](https://www.virustotal.com/gui/url/8745e2c2db00acb212470d729bae1084120b70672b14cb578197a15711d1b6f7) *(Verdict: 0/89 malicious)*
  - [https://screenfilmschool.ac.uk/contact-us/](https://www.virustotal.com/gui/url/0886ee5222358960fe991a838f65444db7f7ccac92846be477e19d068c694484) *(Verdict: 0/87 malicious)*
  - [https://screenfilmschool.ac.uk/tutors/](https://www.virustotal.com/gui/url/12959c330147110105bcdcb5c2f4a5d0600bbc8c75c01816a135b3677f67e9ed) *(Verdict: 0/79 malicious)*
  - [https://screenfilmschool.ac.uk/tech-talk-chris-plevin/](https://www.virustotal.com/gui/url/f4e0cd360f9a8254452b0bf82a327cec87d95779195bbe7f3b159b121217b48e) *(Verdict: 0/79 malicious)*
  - [https://screenfilmschool.ac.uk/masterclass-grant-gee/](https://www.virustotal.com/gui/url/b56f6d9065e3b9e7fcc70b0f637414a8cf365a409c1cb2308d1b16703211e0b6) *(Verdict: 0/79 malicious)*
  - [https://screenfilmschool.ac.uk/news-events/](https://www.virustotal.com/gui/url/9f6500ed2a2fac3730c47175da6594f72010e309d817224cc51325e47760fe51) *(Verdict: 0/78 malicious)*
- **IP / Domain Resolutions**:
  - [104.26.11.163](https://www.virustotal.com/gui/ip-address/104.26.11.163) *(Date: 2024-03-12)*
  - [104.26.10.163](https://www.virustotal.com/gui/ip-address/104.26.10.163) *(Date: 2024-03-12)*
  - [172.67.73.132](https://www.virustotal.com/gui/ip-address/172.67.73.132) *(Date: 2024-03-12)*
  - [188.114.96.2](https://www.virustotal.com/gui/ip-address/188.114.96.2) *(Date: 2023-11-14)*
  - [104.21.5.117](https://www.virustotal.com/gui/ip-address/104.21.5.117) *(Date: 2021-03-11)*
  - [104.28.10.86](https://www.virustotal.com/gui/ip-address/104.28.10.86) *(Date: 2020-10-27)*
  - [104.28.11.86](https://www.virustotal.com/gui/ip-address/104.28.11.86) *(Date: 2020-10-27)*
  - [172.67.133.96](https://www.virustotal.com/gui/ip-address/172.67.133.96) *(Date: 2020-10-27)*
  - [35.234.145.58](https://www.virustotal.com/gui/ip-address/35.234.145.58) *(Date: 2020-10-26)*
  - [213.246.110.162](https://www.virustotal.com/gui/ip-address/213.246.110.162) *(Date: 2019-11-28)*
- **Subdomains**:
  - [archive.screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/archive.screenfilmschool.ac.uk)
  - [library.screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/library.screenfilmschool.ac.uk)
  - [students.screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/students.screenfilmschool.ac.uk)
  - [screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/screenfilmschool.ac.uk)
  - [enterpriseenrollment.screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.screenfilmschool.ac.uk)
  - [sip.screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/sip.screenfilmschool.ac.uk)
  - [qa.screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/qa.screenfilmschool.ac.uk)
  - [staging.screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/staging.screenfilmschool.ac.uk)
  - [www.screenfilmschool.ac.uk](https://www.virustotal.com/gui/domain/www.screenfilmschool.ac.uk)
---
## Target (DOMAIN): [sfsstudents.ac.uk](https://www.virustotal.com/gui/domain/sfsstudents.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [104.21.79.235](https://www.virustotal.com/gui/ip-address/104.21.79.235) *(Date: 2021-01-16)*
  - [104.27.146.175](https://www.virustotal.com/gui/ip-address/104.27.146.175) *(Date: 2020-08-10)*
  - [172.67.150.8](https://www.virustotal.com/gui/ip-address/172.67.150.8) *(Date: 2020-08-10)*
  - [104.27.147.175](https://www.virustotal.com/gui/ip-address/104.27.147.175) *(Date: 2020-08-10)*
- **Subdomains**:
  - [autodiscover.sfsstudents.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.sfsstudents.ac.uk)
---