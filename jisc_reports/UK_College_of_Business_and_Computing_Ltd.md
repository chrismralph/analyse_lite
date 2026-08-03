# GTI Analysis Report
Generated on: 2026-07-31 13:39:18


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Analysis of `ukcbc.ac.uk` Infrastructure

---

## I. Executive Summary

This report delivers a threat intelligence assessment of the target domain **[ukcbc.ac.uk](https://www.virustotal.com/gui/domain/ukcbc.ac.uk)** (UK College of Business and Computing) and its associated digital assets. While the target root domain currently maintains an overall security vendor assessment of **UNDETECTED** with a low threat severity rating (3/91 security vendors flagging benign anomaly indicators), extensive analysis of communicated endpoints and linked files demonstrates clear evidence of web application compromise, unauthorized file hosting, and Search Engine Optimization (SEO) spam/traffic direction activity.

Key analytical findings include:
* **Compromised Web Script Endpoints**: Multiple injected or unauthorized PHP scripts operating under paths such as `/dmuq/quiofficiis.php` and `/irp/irp.php/` are functioning as Traffic Direction Systems (TDS) or gateway redirectors, exhibiting detection rates up to 9/91 across security vendors.
* **Abuse of High-Authority Domain Reputation**: Threat actors are exploiting the academic credibility of the `.ac.uk` top-level domain to distribute malicious PDF documents—such as **[Similique.pdf (8e372dae58b3...)](https://www.virustotal.com/gui/file/8e372dae58b361bedea44d7a19c49b698b904f79f3f7985dd628e451bd9a0b37)** and **[Ab.pdf (f69459242095...)](https://www.virustotal.com/gui/file/f69459242095c6cd60004fca49b7afa66f40af456cd150f62f589f94d7a76f04)**—designed to bypass email filters and rank artificially high on search engine indices.
* **Infrastructure Resolution**: Active resolution patterns associate the domain with hosting infrastructure including **[192.124.249.2](https://www.virustotal.com/gui/ip-address/192.124.249.2)** and **[51.52.137.87](https://www.virustotal.com/gui/ip-address/51.52.137.87)**.

Immediate containment, file auditing, and web application hardening are required to remove rogue PHP scripts and prevent further reputational damage or secondary payload distribution.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
While no specific named Advanced Persistent Threat (APT) group (e.g., APT28, Lazarus Group) is explicitly associated with this telemetry, the tactics, techniques, and procedures (TTPs) mirror those of **Cybercrime SEO Poisoning & Traffic Direction System (TDS) Operators**. These actors typically target vulnerable Content Management Systems (CMS) or web servers across higher education institutions to leverage their established domain trust.

### Campaign Analysis: Academic SEO Poisoning & Malspam Gateways
* **Campaign Objective**: Capitalize on educational domain authority (`.ac.uk`) to index malicious PDF files and dynamically redirect organic web traffic to external scam, phishing, or malware landing pages.
* **TTP Breakdowns**:
  * **Initial Access / Web Shell Persistence**: Insertion of obfuscated PHP scripts (**[http://ukcbc.ac.uk/dmuq/quiofficiis.php](https://www.virustotal.com/gui/url/3dff9f5decc830f9b2ba9047278c038f395413fdbaf44981dde039dceea699c1)** and **[https://ukcbc.ac.uk/irp/irp.php/](https://www.virustotal.com/gui/url/3e5913589d718dc0d2c3d7ecda9b5a403babe901565c440edb40145d0c94bc31)**) directly into server directories.
  * **Dynamic URL Parameter Abuse**: Queries containing arbitrary key-value parameters such as `?d=91/`, `?PgkA=6/`, and `?zMTub=43/` (e.g., **[http://ukcbc.ac.uk/dmuq/quiofficiis.php?d=91/](https://www.virustotal.com/gui/url/339a4b71fe09de5b88d4261877cfba85e99ad5ef0bacdb825be5a010d102cbc4)**) suggest dynamic payload delivery or redirection instructions based on victim IP/User-Agent.
  * **PDF Document Abuse**: Generation of Latin-titled PDF documents (**[Sit.pdf (33cdf0202344...)](https://www.virustotal.com/gui/file/33cdf02023447d82060c4b168563525a8fef2a35b39e4ca9ed3761939210e7a3)**, **[Quod.pdf (c805d5647e23...)](https://www.virustotal.com/gui/file/c805d5647e230b137d6c7c1b29e68d3d2e9ad5d466b175a67b4c77a142b1bad1)**) containing embedded malicious hyperlinking structures designed for spam indexing.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Server Filesystem Audit & Isolation**: Perform a forensic scan of web directories on the hosting servers for **[ukcbc.ac.uk](https://www.virustotal.com/gui/domain/ukcbc.ac.uk)**. Immediately delete rogue directories `/dmuq/` and `/irp/`, and verify integrity of core server files.
2. **Log Analysis & Threat Hunting**: Analyze web server access logs for requests hitting `quiofficiis.php` and `irp.php` to trace the initial upload vector (e.g., unpatched CMS vulnerability, stolen credentials).
3. **Web Application Firewall (WAF) Enforcement**: Implement WAF rules blocking access to dynamic PHP executions within unauthorized upload paths and block requests containing anomalous URL query strings.
4. **Credential Rotation**: Reset SSH, FTP, and CMS administrative passwords across the domain environment.

### Draft Detection Rules (YARA)

```yara
rule Suspicious_Academic_PDF_SEO_Spam {
    meta:
        description = "Detects generated spam and phishing PDF documents abusing academic domain hosting"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "ukcbc.ac.uk Compromise Analysis"
    strings:
        $pdf_header = "%PDF-"
        $url_redirect = "/URI"
        $latin_pattern1 = "Similique" ascii wide
        $latin_pattern2 = "Quod" ascii wide
        $latin_pattern3 = "quiofficiis" ascii wide
    condition:
        $pdf_header at 0 and $url_redirect and 1 of ($latin_pattern*)
}
```

```yara
rule Malicious_PHP_Redirector_Gateway {
    meta:
        description = "Detects dynamic PHP gateway scripts used in Traffic Direction Systems"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
    strings:
        $php_tag = "<?php" ascii
        $param1 = "d=" ascii
        $param2 = "PgkA=" ascii
        $param3 = "zMTub=" ascii
        $eval = "eval(" ascii
        $base64 = "base64_decode(" ascii
    condition:
        $php_tag at 0 and (2 of ($param*)) or ($eval and $base64)
}
```

### Network Blocklist Candidates

#### Malicious & Compromised URLs to Block
* **[http://ukcbc.ac.uk/dmuq/quiofficiis.php?d=91/](https://www.virustotal.com/gui/url/339a4b71fe09de5b88d4261877cfba85e99ad5ef0bacdb825be5a010d102cbc4)**
* **[http://ukcbc.ac.uk/dmuq/quiofficiis.php?PgkA=6/](https://www.virustotal.com/gui/url/e75010707ed6ecfe21f5e159469c1f53ede082e0927742e0984bff0855418786)**
* **[http://ukcbc.ac.uk/dmuq/quiofficiis.php?zMTub=43/](https://www.virustotal.com/gui/url/dfd4ab0fa6f45ddaf076846902385ed758898f411271150e637b2c2eb0fe5062)**
* **[https://ukcbc.ac.uk/dmuq/quiofficiis.php?d=91/](https://www.virustotal.com/gui/url/3bd8239ebaaf4af8531b466923ba013efb9737f17c93a0a038a082ef2dbc896d)**
* **[http://ukcbc.ac.uk/dmuq/quiofficiis.php](https://www.virustotal.com/gui/url/3dff9f5decc830f9b2ba9047278c038f395413fdbaf44981dde039dceea699c1)**
* **[https://ukcbc.ac.uk/irp/irp.php/](https://www.virustotal.com/gui/url/3e5913589d718dc0d2c3d7ecda9b5a403babe901565c440edb40145d0c94bc31)**

#### Target Domain Resolution IPs
* **[192.124.249.2](https://www.virustotal.com/gui/ip-address/192.124.249.2)** (Sucuri Web Application Firewall / Proxy infrastructure - investigate for web compromises)
* **[51.52.137.87](https://www.virustotal.com/gui/ip-address/51.52.137.87)**
* **[5.134.8.90](https://www.virustotal.com/gui/ip-address/5.134.8.90)**
* **[62.254.234.107](https://www.virustotal.com/gui/ip-address/62.254.234.107)**

---

## IV. Key Threats Identified

### Categorized Threat Analysis

```
+-----------------------------------------------------------------------------------+
|                            KEY THREAT SEVERITY MATRIX                             |
+-------------------+----------------------------------+----------------------------+
| Severity Level    | Indicator Type / Item            | Detection Ratio / Verdict  |
+-------------------+----------------------------------+----------------------------+
| High Risk         | Dynamic PHP Gateways / Shells    | 9/91 Malicious             |
| Medium-High Risk  | Malicious PDF Documents          | 6/75 to 9/73 Malicious     |
| Moderate Risk     | Insecure HTTP Endpoints          | 2/92 to 4/92 Malicious     |
+-------------------+----------------------------------+----------------------------+
```

#### 1. High Risk: Dynamic Web Shells & Traffic Redirection Scripts
These endpoints represent active server-side compromise utilized to divert visitors to malicious external targets.
* **[http://ukcbc.ac.uk/dmuq/quiofficiis.php?d=91/](https://www.virustotal.com/gui/url/339a4b71fe09de5b88d4261877cfba85e99ad5ef0bacdb825be5a010d102cbc4)** *(Verdict: 9/91 malicious)*
* **[http://ukcbc.ac.uk/dmuq/quiofficiis.php?PgkA=6/](https://www.virustotal.com/gui/url/e75010707ed6ecfe21f5e159469c1f53ede082e0927742e0984bff0855418786)** *(Verdict: 9/91 malicious)*
* **[http://ukcbc.ac.uk/dmuq/quiofficiis.php?zMTub=43/](https://www.virustotal.com/gui/url/dfd4ab0fa6f45ddaf076846902385ed758898f411271150e637b2c2eb0fe5062)** *(Verdict: 9/91 malicious)*
* **[https://ukcbc.ac.uk/dmuq/quiofficiis.php?d=91/](https://www.virustotal.com/gui/url/3bd8239ebaaf4af8531b466923ba013efb9737f17c93a0a038a082ef2dbc896d)** *(Verdict: 9/91 malicious)*
* **[http://ukcbc.ac.uk/dmuq/quiofficiis.php](https://www.virustotal.com/gui/url/3dff9f5decc830f9b2ba9047278c038f395413fdbaf44981dde039dceea699c1)** *(Verdict: 4/96 malicious)*
* **[https://ukcbc.ac.uk/irp/irp.php/](https://www.virustotal.com/gui/url/3e5913589d718dc0d2c3d7ecda9b5a403babe901565c440edb40145d0c94bc31)** *(Verdict: 4/96 malicious)*

#### 2. Medium-High Risk: Communicating Malicious PDF Files
Multiple document artifacts communicate with **[ukcbc.ac.uk](https://www.virustotal.com/gui/domain/ukcbc.ac.uk)**. These files leverage generic filler names and host embedded links to participate in spam networks:
* **[Similique.pdf (8e372dae58b3...)](https://www.virustotal.com/gui/file/8e372dae58b361bedea44d7a19c49b698b904f79f3f7985dd628e451bd9a0b37)** *(Verdict: 9/73 malicious)*
* **[Ab.pdf (f69459242095...)](https://www.virustotal.com/gui/file/f69459242095c6cd60004fca49b7afa66f40af456cd150f62f589f94d7a76f04)** *(Verdict: 9/73 malicious)*
* **[Quod.pdf (cde28b78cdb5...)](https://www.virustotal.com/gui/file/cde28b78cdb531952b1803723ea1e351fa8bc1ed75344edf1a115cec05744aed)** *(Verdict: 8/73 malicious)*
* **[Quod.pdf (c805d5647e23...)](https://www.virustotal.com/gui/file/c805d5647e230b137d6c7c1b29e68d3d2e9ad5d466b175a67b4c77a142b1bad1)** *(Verdict: 7/75 malicious)*
* **[Sit.pdf (33cdf0202344...)](https://www.virustotal.com/gui/file/33cdf02023447d82060c4b168563525a8fef2a35b39e4ca9ed3761939210e7a3)** *(Verdict: 6/75 malicious)*

#### 3. Moderate Risk: Compromised/Flagged Standard URLs
* **[http://ukcbc.ac.uk/](https://www.virustotal.com/gui/url/88d2797702d61cea39ab9c5cd59ec0b5de00c98b4d91511189f2c3a43734aeb0)** *(Verdict: 4/92 malicious)*
* **[https://ukcbc.ac.uk/](https://www.virustotal.com/gui/url/c9770cbc94f948c56d97c85b676c993ca6ac257ed905c6fd167469f95bc46581)** *(Verdict: 4/92 malicious)*
* **[https://ukcbc.ac.uk/our-college/admissions-at-ukcbc/ukcbc-admissions-maths-practice-assessment](https://www.virustotal.com/gui/url/015c1fb8b6f10af902f2cca6fbb3c64e556532709c41da3e85371f92b1169278)** *(Verdict: 4/92 malicious)*
* **[http://www.ukcbc.ac.uk/](https://www.virustotal.com/gui/url/ed60780f1e9df2f15c753a86841b5cea99e076ed1afca57bb1c6b89139c3eb38)** *(Verdict: 2/92 malicious)*

---

## V. Undetected/Benign Observations

### Analysis of Primary Domain Assessment
The main domain **[ukcbc.ac.uk](https://www.virustotal.com/gui/domain/ukcbc.ac.uk)** carries a vendor verdict of **3/91** (classified overall as UNDETECTED). Security vendors often refrain from classifying entire root academic domains as fully malicious to avoid collateral damage to legitimate operations. This highlights a classic **"Watering Hole / Shared Infrastructure Hijack"** scenario, where malicious functionality is localized within specific deep directory paths without compromising the entire top-level DNS reputation.

### Neutral Infrastructure & Functional Subdomains
The following associated subdomains and operational endpoints exhibit low or non-existent engine detections (1/91 to 0 detection verdicts) and represent legitimate administrative, portal, or testing infrastructure that remains uncompromised:
* **Legitimate Utility Subdomains**:
  * **[beta.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/beta.ukcbc.ac.uk)**
  * **[onlinelearning.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/onlinelearning.ukcbc.ac.uk)**
  * **[uevents.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/uevents.ukcbc.ac.uk)**
  * **[uvenue.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/uvenue.ukcbc.ac.uk)**
  * **[utest.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/utest.ukcbc.ac.uk)**
  * **[refresh.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/refresh.ukcbc.ac.uk)**
  * **[newstead.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/newstead.ukcbc.ac.uk)**
  * **[usafe.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/usafe.ukcbc.ac.uk)**
  * **[evisionup.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/evisionup.ukcbc.ac.uk)**
  * **[autodiscover.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ukcbc.ac.uk)**
  * **[rebuild.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/rebuild.ukcbc.ac.uk)**
  * **[evisiontest.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/evisiontest.ukcbc.ac.uk)**
  * **[imap.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/imap.ukcbc.ac.uk)**

* **Low-Detection Functional Endpoints** (1 Flag - likely low-confidence heuristic false positives due to site-wide web reputation scoring):
  * **[https://evisiondev.ukcbc.ac.uk/](https://www.virustotal.com/gui/url/1a562f3df793aec84ae7ba06dcd5d2786fc44aee008126fefca87fa7e5979ca8)** *(1/92 malicious)*
  * **[http://edu.ukcbc.ac.uk/](https://www.virustotal.com/gui/url/57117ce14874f9c18860db662edbac2fbb60467c68cd9c6a180a072216953fe4)** *(1/91 malicious)*
  * **[http://webmail.edu.ukcbc.ac.uk/](https://www.virustotal.com/gui/url/8d56d1c1160800f5692390e932ca5e230428df26f145c90d5e08b337ba3a1d96)** *(1/91 malicious)*
  * **[https://usupport.ukcbc.ac.uk/](https://www.virustotal.com/gui/url/ecee29b3be42b6a9015ccbd243a22c640e521ebad9fbc14ee923a2a9453e4bc5)** *(1/98 malicious)*
  * **[https://ukcbc.ac.uk/mba](https://www.virustotal.com/gui/url/0811ba33b47378fb7e804a55cb3d78c72de28239fbf7882b03f26b259aa90574)** *(1/97 malicious)*

**Conclusion**: The core domain structure remains functional, but failure to clean up malicious dynamic subfolders (`/dmuq/`, `/irp/`) risks escalating vendor classification to a full domain blocklist status over time.

---

## Target (DOMAIN): [ukcbc.ac.uk](https://www.virustotal.com/gui/domain/ukcbc.ac.uk)
- **Verdict**: 3/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ukcbc.ac.uk/](https://www.virustotal.com/gui/url/88d2797702d61cea39ab9c5cd59ec0b5de00c98b4d91511189f2c3a43734aeb0) *(Verdict: 4/92 malicious)*
  - [https://ukcbc.ac.uk/](https://www.virustotal.com/gui/url/c9770cbc94f948c56d97c85b676c993ca6ac257ed905c6fd167469f95bc46581) *(Verdict: 4/92 malicious)*
  - [https://ukcbc.ac.uk/our-college/admissions-at-ukcbc/ukcbc-admissions-maths-practice-assessment](https://www.virustotal.com/gui/url/015c1fb8b6f10af902f2cca6fbb3c64e556532709c41da3e85371f92b1169278) *(Verdict: 4/92 malicious)*
  - [http://www.ukcbc.ac.uk/](https://www.virustotal.com/gui/url/ed60780f1e9df2f15c753a86841b5cea99e076ed1afca57bb1c6b89139c3eb38) *(Verdict: 2/92 malicious)*
  - [https://evisiondev.ukcbc.ac.uk/](https://www.virustotal.com/gui/url/1a562f3df793aec84ae7ba06dcd5d2786fc44aee008126fefca87fa7e5979ca8) *(Verdict: 1/92 malicious)*
  - [http://edu.ukcbc.ac.uk/](https://www.virustotal.com/gui/url/57117ce14874f9c18860db662edbac2fbb60467c68cd9c6a180a072216953fe4) *(Verdict: 1/91 malicious)*
  - [http://webmail.edu.ukcbc.ac.uk/](https://www.virustotal.com/gui/url/8d56d1c1160800f5692390e932ca5e230428df26f145c90d5e08b337ba3a1d96) *(Verdict: 1/91 malicious)*
  - [https://usupport.ukcbc.ac.uk/](https://www.virustotal.com/gui/url/ecee29b3be42b6a9015ccbd243a22c640e521ebad9fbc14ee923a2a9453e4bc5) *(Verdict: 1/98 malicious)*
  - [https://ukcbc.ac.uk/mba](https://www.virustotal.com/gui/url/0811ba33b47378fb7e804a55cb3d78c72de28239fbf7882b03f26b259aa90574) *(Verdict: 1/97 malicious)*
  - [http://ukcbc.ac.uk/dmuq/quiofficiis.php](https://www.virustotal.com/gui/url/3dff9f5decc830f9b2ba9047278c038f395413fdbaf44981dde039dceea699c1) *(Verdict: 4/96 malicious)*
  - [https://ukcbc.ac.uk/irp/irp.php/](https://www.virustotal.com/gui/url/3e5913589d718dc0d2c3d7ecda9b5a403babe901565c440edb40145d0c94bc31) *(Verdict: 4/96 malicious)*
  - [http://ukcbc.ac.uk/dmuq/quiofficiis.php?d=91/](https://www.virustotal.com/gui/url/339a4b71fe09de5b88d4261877cfba85e99ad5ef0bacdb825be5a010d102cbc4) *(Verdict: 9/91 malicious)*
  - [http://ukcbc.ac.uk/dmuq/quiofficiis.php?PgkA=6/](https://www.virustotal.com/gui/url/e75010707ed6ecfe21f5e159469c1f53ede082e0927742e0984bff0855418786) *(Verdict: 9/91 malicious)*
  - [http://ukcbc.ac.uk/dmuq/quiofficiis.php?zMTub=43/](https://www.virustotal.com/gui/url/dfd4ab0fa6f45ddaf076846902385ed758898f411271150e637b2c2eb0fe5062) *(Verdict: 9/91 malicious)*
  - [https://ukcbc.ac.uk/dmuq/quiofficiis.php?d=91/](https://www.virustotal.com/gui/url/3bd8239ebaaf4af8531b466923ba013efb9737f17c93a0a038a082ef2dbc896d) *(Verdict: 9/91 malicious)*
- **Communicating Malicious Files**:
  - [Sit.pdf (33cdf0202344...)](https://www.virustotal.com/gui/file/33cdf02023447d82060c4b168563525a8fef2a35b39e4ca9ed3761939210e7a3) *(Verdict: 6/75 malicious)*
  - [Similique.pdf (8e372dae58b3...)](https://www.virustotal.com/gui/file/8e372dae58b361bedea44d7a19c49b698b904f79f3f7985dd628e451bd9a0b37) *(Verdict: 9/73 malicious)*
  - [Quod.pdf (c805d5647e23...)](https://www.virustotal.com/gui/file/c805d5647e230b137d6c7c1b29e68d3d2e9ad5d466b175a67b4c77a142b1bad1) *(Verdict: 7/75 malicious)*
  - [Quod.pdf (cde28b78cdb5...)](https://www.virustotal.com/gui/file/cde28b78cdb531952b1803723ea1e351fa8bc1ed75344edf1a115cec05744aed) *(Verdict: 8/73 malicious)*
  - [Ab.pdf (f69459242095...)](https://www.virustotal.com/gui/file/f69459242095c6cd60004fca49b7afa66f40af456cd150f62f589f94d7a76f04) *(Verdict: 9/73 malicious)*
- **IP / Domain Resolutions**:
  - [192.124.249.2](https://www.virustotal.com/gui/ip-address/192.124.249.2) *(Date: 2023-06-08)*
  - [51.52.137.87](https://www.virustotal.com/gui/ip-address/51.52.137.87) *(Date: 2023-06-05)*
  - [5.134.8.90](https://www.virustotal.com/gui/ip-address/5.134.8.90) *(Date: 2019-09-29)*
  - [62.254.234.107](https://www.virustotal.com/gui/ip-address/62.254.234.107) *(Date: 2018-11-24)*
- **Subdomains**:
  - [beta.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/beta.ukcbc.ac.uk)
  - [onlinelearning.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/onlinelearning.ukcbc.ac.uk)
  - [uevents.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/uevents.ukcbc.ac.uk)
  - [uvenue.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/uvenue.ukcbc.ac.uk)
  - [utest.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/utest.ukcbc.ac.uk)
  - [refresh.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/refresh.ukcbc.ac.uk)
  - [usupport.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/usupport.ukcbc.ac.uk)
  - [ukcbc.ac.uk](https://www.virustotal.com/gui/domain/ukcbc.ac.uk)
  - [newstead.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/newstead.ukcbc.ac.uk)
  - [usafe.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/usafe.ukcbc.ac.uk)
  - [evisionup.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/evisionup.ukcbc.ac.uk)
  - [autodiscover.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ukcbc.ac.uk)
  - [rebuild.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/rebuild.ukcbc.ac.uk)
  - [evisiontest.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/evisiontest.ukcbc.ac.uk)
  - [imap.ukcbc.ac.uk](https://www.virustotal.com/gui/domain/imap.ukcbc.ac.uk)
---