# GTI Analysis Report
Generated on: 2026-07-31 13:33:23


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of seldensociety.ac.uk

## I. Executive Summary

A threat intelligence assessment was conducted on the domain **[seldensociety.ac.uk](https://www.virustotal.com/gui/domain/seldensociety.ac.uk)** and its associated digital infrastructure using telemetry from VirusTotal/GTI. The primary domain is registered under the `.ac.uk` country-code top-level domain (ccTLD), typically reserved for higher education and research institutions in the United Kingdom (specifically associated with the Selden Society, a legal history learned society).

### Key Findings
* **Verdict & Threat Severity**: The primary target domain **[seldensociety.ac.uk](https://www.virustotal.com/gui/domain/seldensociety.ac.uk)** currently holds a verdict of **UNDETECTED** (0/91 security vendors flagging it as malicious) with an overall threat severity assessment of **NONE**.
* **Associated Infrastructure & Content**: Communicating URLs, such as the apex site **[https://seldensociety.ac.uk/](https://www.virustotal.com/gui/url/2b5cd7d8d27393cf1148296791a8fe4bea9f3e0773bc6103f40f8912f83bfd8b)**, an unusual reply scheme URL **[http://rply@seldensociety.ac.uk/](https://www.virustotal.com/gui/url/6eff7d63d25d379807ab326edcc617904df0401bf90dc972e8708764b35f4450)**, and a hosted PDF document **[https://seldensociety.ac.uk/wp-content/uploads/2024/11/A-SCOTSMAN-CAUGHT-YOUNG-004.pdf](https://www.virustotal.com/gui/url/c9dbff974b836033ed0eefca60f2b5148a089a262c9ba4a3ef191349134dbf94)**, all returned zero malicious vendor detections.
* **Correlated Asset Analysis**: Three distinct file hashes have been identified through favicon hash correlations: **[b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7)**, **[3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1)**, and **[e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f)**. While favicons can link related web properties, there is currently no indication of active exploitation or malicious behavior tied to these files.
* **Infrastructure Trends**: IP resolution history reveals several legacy IP hosting changes ranging from **[85.13.218.206](https://www.virustotal.com/gui/ip-address/85.13.218.206)** (2018) to **[61.23.16.251](https://www.virustotal.com/gui/ip-address/61.23.16.251)** (2019) and **[161.23.16.251](https://www.virustotal.com/gui/ip-address/161.23.16.251)** (2020), indicating routine server migrations over time.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
Based on the current intelligence dataset provided by VirusTotal/GTI:
* **No specific Threat Actor (APT or Cybercrime group)** is explicitly linked to the infrastructure of **[seldensociety.ac.uk](https://www.virustotal.com/gui/domain/seldensociety.ac.uk)** or its associated subdomains.
* Vendor engine consensus and threat intelligence correlation feeds do not currently associate the infrastructure with known adversary infrastructure, command-and-control (C2) networks, or active malware distribution efforts.

### Campaign Analysis & Strategic Risk
Although no active malicious campaign is attributed to this domain, analysts should take note of the following strategic risk factors:
1. **Brand Impersonation & Favicon Analysis**: Threat actors frequently capture valid favicons from legitimate institutional domains (such as academic or legal research entities) to construct lookalike phishing sites. The files **[b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7)**, **[3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1)**, and **[e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f)** represent assets sharing the site's favicon. Monitoring these correlations helps detect typosquatting or phishing sites targeting institutional users.
2. **Abuse of Subdomains and Web Administrative Portals**: The subdomains **[whm.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/whm.seldensociety.ac.uk)** and **[webmail.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/webmail.seldensociety.ac.uk)** indicate standard WebHost Manager (WHM) / cPanel hosting architecture. Broadly accessible management interfaces present a potential vector for brute-force attacks or credential harvesting if access controls are insufficient.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps
1. **Restrict Access to Administrative Interfaces**: Secure administrative portals such as **[whm.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/whm.seldensociety.ac.uk)** behind IP allowlists, VPN requirements, and mandatory Multi-Factor Authentication (MFA).
2. **WordPress Security Hardening**: The presence of the file path in **[https://seldensociety.ac.uk/wp-content/uploads/2024/11/A-SCOTSMAN-CAUGHT-YOUNG-004.pdf](https://www.virustotal.com/gui/url/c9dbff974b836033ed0eefca60f2b5148a089a262c9ba4a3ef191349134dbf94)** demonstrates a WordPress deployment. Ensure core WordPress software, plugins, and themes are kept updated to prevent exploit attempts targeting known CMS vulnerabilities.
3. **Monitor URL Structures for Abuse**: Evaluate email and web filtering policies to flag anomalous syntax such as **[http://rply@seldensociety.ac.uk/](https://www.virustotal.com/gui/url/6eff7d63d25d379807ab326edcc617904df0401bf90dc972e8708764b35f4450)**, which utilizes basic HTTP auth formatting that can be leveraged in obfuscation attempts or open redirect exploits.

### Draft YARA Rule Syntax
The following YARA rule is designed to detect web application artifacts or uploaded documents associated with the **[seldensociety.ac.uk](https://www.virustotal.com/gui/domain/seldensociety.ac.uk)** infrastructure or related content paths:

```yara
rule Suspicious_SeldenSociety_Artifacts {
    meta:
        description = "Detects references to Selden Society web assets and uploaded WordPress paths"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "GTI Analysis - seldensociety.ac.uk"
        severity = "Informational"
    strings:
        $domain = "seldensociety.ac.uk" ascii wide nocase
        $wp_upload = "wp-content/uploads" ascii wide
        $pdf_name = "A-SCOTSMAN-CAUGHT-YOUNG-004.pdf" ascii wide
    condition:
        $domain or ($wp_upload and $pdf_name)
}
```

### Network Monitoring Candidates
While none of the following network indicators are currently flagged as malicious by security engines, they are logged for perimeter awareness and security monitoring:

* **Domains**:
  * **[seldensociety.ac.uk](https://www.virustotal.com/gui/domain/seldensociety.ac.uk)**
  * **[www.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/www.seldensociety.ac.uk)**
  * **[mail.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/mail.seldensociety.ac.uk)**
  * **[webmail.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/webmail.seldensociety.ac.uk)**
  * **[webdisk.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/webdisk.seldensociety.ac.uk)**
  * **[autodiscover.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.seldensociety.ac.uk)**
  * **[whm.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/whm.seldensociety.ac.uk)**
  * **[cpcalendars.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.seldensociety.ac.uk)**
* **Historical IP Resolutions**:
  * **[161.23.16.251](https://www.virustotal.com/gui/ip-address/161.23.16.251)**
  * **[61.23.16.251](https://www.virustotal.com/gui/ip-address/61.23.16.251)**
  * **[85.13.218.206](https://www.virustotal.com/gui/ip-address/85.13.218.206)**

---

## IV. Key Threats Identified

### High / Critical Severity Threats
* **None Identified**: No files, URLs, or domains in the dataset returned positive detection flags from AV engines or threat intelligence feeds.

### Low / Suspicious Risk Observations
1. **Favicon Correlation Files**:
   * File **[b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7)**
   * File **[3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1)**
   * File **[e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f)**
   * *Analysis*: These files share identical favicon hashes with **[seldensociety.ac.uk](https://www.virustotal.com/gui/domain/seldensociety.ac.uk)**. Although currently unflagged, shared favicons can indicate cloned sites, content delivery network (CDN) dependencies, or branding components reused across multiple sites. Threat hunting teams should monitor these files for unexpected content changes or brand mimicry.

2. **Anomalous URL Formats**:
   * URL: **[http://rply@seldensociety.ac.uk/](https://www.virustotal.com/gui/url/6eff7d63d25d379807ab326edcc617904df0401bf90dc972e8708764b35f4450)** (0/92 malicious)
   * *Analysis*: This URL includes an `@` symbol prefixing the domain, which in standard URI schemes denotes user info credentials (`username@host`). While flagged clean, this structure can be misused in social engineering emails to obscure actual destination hosts.

---

## V. Undetected/Benign Observations

A thorough review of the target domain and associated telemetry confirms that the infrastructure appears legitimate and benign at present:

### 1. Domain Status & Subdomains
The primary domain **[seldensociety.ac.uk](https://www.virustotal.com/gui/domain/seldensociety.ac.uk)** has an assessment verdict of **UNDETECTED** with 0/91 engine detections. The associated subdomains reflect standard corporate/academic web hosting services:
* **[www.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/www.seldensociety.ac.uk)**: Standard web host entry.
* **[mail.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/mail.seldensociety.ac.uk)** & **[webmail.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/webmail.seldensociety.ac.uk)**: Mail routing and cPanel webmail client endpoints.
* **[autodiscover.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.seldensociety.ac.uk)**: Automated email client configuration endpoint.
* **[webdisk.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/webdisk.seldensociety.ac.uk)**: WebDAV/cPanel remote storage endpoint.
* **[whm.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/whm.seldensociety.ac.uk)**: WebHost Manager interface endpoint.
* **[cpcalendars.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.seldensociety.ac.uk)**: cPanel calendar/contacts synchronization protocol endpoint.

### 2. Evaluated Web Resources
* **[https://seldensociety.ac.uk/](https://www.virustotal.com/gui/url/2b5cd7d8d27393cf1148296791a8fe4bea9f3e0773bc6103f40f8912f83bfd8b)**: Core homepage URL (0/92 malicious).
* **[https://seldensociety.ac.uk/wp-content/uploads/2024/11/A-SCOTSMAN-CAUGHT-YOUNG-004.pdf](https://www.virustotal.com/gui/url/c9dbff974b836033ed0eefca60f2b5148a089a262c9ba4a3ef191349134dbf94)**: Hosted academic publication PDF (0/97 malicious).

### 3. IP Resolution History
Historical resolutions demonstrate consistent, non-suspicious infrastructure updates over time:
* **[161.23.16.251](https://www.virustotal.com/gui/ip-address/161.23.16.251)** (Observed Nov 1, 2020)
* **[61.23.16.251](https://www.virustotal.com/gui/ip-address/61.23.16.251)** (Observed Oct 25, 2019)
* **[85.13.218.206](https://www.virustotal.com/gui/ip-address/85.13.218.206)** (Observed Jul 26, 2018)

**Conclusion**: The domain **[seldensociety.ac.uk](https://www.virustotal.com/gui/domain/seldensociety.ac.uk)** currently presents no direct threat to enterprise operations. Periodic posture checks and routine vulnerability maintenance on WordPress plugins and administrative interfaces remain recommended.

---

## Target (DOMAIN): [seldensociety.ac.uk](https://www.virustotal.com/gui/domain/seldensociety.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7) (Type: FILE)
  - [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1) (Type: FILE)
  - [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://seldensociety.ac.uk/](https://www.virustotal.com/gui/url/2b5cd7d8d27393cf1148296791a8fe4bea9f3e0773bc6103f40f8912f83bfd8b) *(Verdict: 0/92 malicious)*
  - [http://rply@seldensociety.ac.uk/](https://www.virustotal.com/gui/url/6eff7d63d25d379807ab326edcc617904df0401bf90dc972e8708764b35f4450) *(Verdict: 0/92 malicious)*
  - [https://seldensociety.ac.uk/wp-content/uploads/2024/11/A-SCOTSMAN-CAUGHT-YOUNG-004.pdf](https://www.virustotal.com/gui/url/c9dbff974b836033ed0eefca60f2b5148a089a262c9ba4a3ef191349134dbf94) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [161.23.16.251](https://www.virustotal.com/gui/ip-address/161.23.16.251) *(Date: 2020-11-01)*
  - [61.23.16.251](https://www.virustotal.com/gui/ip-address/61.23.16.251) *(Date: 2019-10-25)*
  - [85.13.218.206](https://www.virustotal.com/gui/ip-address/85.13.218.206) *(Date: 2018-07-26)*
- **Subdomains**:
  - [seldensociety.ac.uk](https://www.virustotal.com/gui/domain/seldensociety.ac.uk)
  - [webmail.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/webmail.seldensociety.ac.uk)
  - [webdisk.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/webdisk.seldensociety.ac.uk)
  - [autodiscover.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.seldensociety.ac.uk)
  - [whm.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/whm.seldensociety.ac.uk)
  - [cpcalendars.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.seldensociety.ac.uk)
  - [mail.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/mail.seldensociety.ac.uk)
  - [www.seldensociety.ac.uk](https://www.virustotal.com/gui/domain/www.seldensociety.ac.uk)
---