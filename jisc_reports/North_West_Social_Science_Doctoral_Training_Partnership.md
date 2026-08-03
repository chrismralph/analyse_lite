# GTI Analysis Report
Generated on: 2026-07-31 13:24:46


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

This Executive Risk Report provides an in-depth threat intelligence assessment of the target domain **[nwssdtp.ac.uk](https://www.virustotal.com/gui/domain/nwssdtp.ac.uk)** (North West Social Science Doctoral Training Partnership). Analysis of security telemetry aggregated from VirusTotal and Google Threat Intelligence (GTI) yields a overall assessment verdict of **UNDETECTED** with a threat severity rating of **NONE**. 

Out of 91 evaluating security vendors, **0** flagged the primary domain as malicious or suspicious. Furthermore, evaluation of communicating infrastructure, subdomains, and hosted web resources—including academic documentation, application pathway portals, and institutional handbooks—revealed no security detections or signs of malicious compromise across all analyzed endpoint URLs. The historical IP resolutions ([192.0.78.24](https://www.virustotal.com/gui/ip-address/192.0.78.24) and [192.0.78.25](https://www.virustotal.com/gui/ip-address/192.0.78.25)) resolve to legitimate web hosting services (WordPress / Automattic infrastructure). 

Given the current dataset, **[nwssdtp.ac.uk](https://www.virustotal.com/gui/domain/nwssdtp.ac.uk)** represents a low-risk, benign academic asset with zero observed active threats or associated adversary infrastructure.

---

## II. Threat Actors and Campaigns

Based on current threat telemetry and multi-vendor scanning data:

* **Threat Actors**: No explicit Threat Actors or Advanced Persistent Threat (APT) groups have been linked to **[nwssdtp.ac.uk](https://www.virustotal.com/gui/domain/nwssdtp.ac.uk)** or its infrastructure.
* **Campaigns**: No malicious active or historical threat campaigns were identified in connection with this domain, its associated subdomains (**[mail.nwssdtp.ac.uk](https://www.virustotal.com/gui/domain/mail.nwssdtp.ac.uk)**, **[www.nwssdtp.ac.uk](https://www.virustotal.com/gui/domain/www.nwssdtp.ac.uk)**), or any hosted sub-paths.

The domain functions as a standard legitimate educational resource hub without indicators of strategic web compromise (watering hole operations), domain squatting, or phishing campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Defensive Steps
1. **Maintain Standard Baseline Controls**: Continue routine security logging and periodic domain monitoring for **[nwssdtp.ac.uk](https://www.virustotal.com/gui/domain/nwssdtp.ac.uk)** to detect potential future web application vulnerability exploits or unauthorized content modification.
2. **Subdomain Security Oversight**: Maintain regular vulnerability scanning for public-facing subdomains such as **[mail.nwssdtp.ac.uk](https://www.virustotal.com/gui/domain/mail.nwssdtp.ac.uk)** and **[www.nwssdtp.ac.uk](https://www.virustotal.com/gui/domain/www.nwssdtp.ac.uk)** to prevent mail spoofing (DNS TXT/SPF/DMARC/DKIM management).
3. **Allowlisting & Routine Traffic Handling**: Outbound traffic to **[nwssdtp.ac.uk](https://www.virustotal.com/gui/domain/nwssdtp.ac.uk)** does not require perimeter blocking and should be treated as legitimate academic web traffic.

### YARA Rule Syntax
Because no malicious binaries or files were identified in the telemetry, the following proactive draft YARA rule is provided to monitor network and file assets for potential future anomalies or unauthorized PDF uploads within WordPress content pathways matching the infrastructure patterns observed.

```yara
rule Baseline_Academic_Document_Structure {
    meta:
        description = "Detects PDF documents originating from WordPress uploads directories associated with academic assets"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "INFORMATIONAL"
        target_domain = "nwssdtp.ac.uk"
    strings:
        $pdf_magic = { 25 50 44 46 2D } // %PDF-
        $wp_path = "wp-content/uploads" ascii lower
        $doc_keyword1 = "handbook" ascii lower
        $doc_keyword2 = "studentship" ascii lower
    condition:
        $pdf_magic at 0 and ($wp_path or 1 of ($doc_keyword*))
}
```

### Network Blocklist Candidates
* **Malicious IPs**: None identified. (Current resolved IPs [192.0.78.24](https://www.virustotal.com/gui/ip-address/192.0.78.24) and [192.0.78.25](https://www.virustotal.com/gui/ip-address/192.0.78.25) are benign shared hosting infrastructure and **should not** be blocked).
* **Malicious Domains**: None identified.

---

## IV. Key Threats Identified

A comprehensive evaluation of the file telemetry and associated network endpoints shows **no malicious files** associated with the target infrastructure. 

### Categorization by Severity:
* **Critical Severity Threats**: None observed (0 files/indicators).
* **High Severity Threats**: None observed (0 files/indicators).
* **Medium Severity Threats**: None observed (0 files/indicators).
* **Low Severity Threats**: None observed (0 files/indicators).

No executable payloads, malicious scripts, exploited PDFs, or command-and-control (C2) channels were detected within the scope of this dataset.

---

## V. Undetected/Benign Observations

All assets associated with **[nwssdtp.ac.uk](https://www.virustotal.com/gui/domain/nwssdtp.ac.uk)** show clean verdicts across vendors and represent legitimate educational services and materials.

### 1. Domain & Infrastructure Assessment
* **Primary Target**: **[nwssdtp.ac.uk](https://www.virustotal.com/gui/domain/nwssdtp.ac.uk)** (Verdict: 0/91 vendors malicious, UNDETECTED).
* **Subdomains Identified**:
  * **[mail.nwssdtp.ac.uk](https://www.virustotal.com/gui/domain/mail.nwssdtp.ac.uk)**
  * **[nwssdtp.ac.uk](https://www.virustotal.com/gui/domain/nwssdtp.ac.uk)**
  * **[www.nwssdtp.ac.uk](https://www.virustotal.com/gui/domain/www.nwssdtp.ac.uk)**
* **Historical IP Resolutions**:
  * **[192.0.78.24](https://www.virustotal.com/gui/ip-address/192.0.78.24)** (Date: 2019-12-05)
  * **[192.0.78.25](https://www.virustotal.com/gui/ip-address/192.0.78.25)** (Date: 2019-12-05)

### 2. Associated Web Resources & Benign URLs
All analyzed URLs attached to **[nwssdtp.ac.uk](https://www.virustotal.com/gui/domain/nwssdtp.ac.uk)** returned clean security vendor scores:

* **Core Web Endpoints**:
  * **[http://nwssdtp.ac.uk/](https://www.virustotal.com/gui/url/58615373c372b1d2eca0d08603d4638e6cfb3867da5d7ba04fb032b70892c54c)** *(0/92 malicious)*
  * **[https://nwssdtp.ac.uk/](https://www.virustotal.com/gui/url/fa651f3d4fef1705f167983e2aa8edb0f9ea2e0e9270b155299977ad0fd7374e)** *(0/92 malicious)*

* **Academic Resources & PDF Documentation**:
  * **[https://nwssdtp.ac.uk/wp-content/uploads/2020/04/doing-fieldwork-in-a-pandemic2-google-docs.pdf)/IsMa](https://www.virustotal.com/gui/url/8e4e5dbfcad3f5f4a5fab5fa1ff0f396a3315f4851955c8e8452ee8461a9e4c3)** *(0/97 malicious)*
  * **[https://nwssdtp.ac.uk/wp-content/uploads/2022/11/nwssdtp-pathway-representatives-handbook-2022-23-1.pdf](https://www.virustotal.com/gui/url/5210af50812bf291a87e9f064a78b7bb23dd18e33fc681f93af3be7c7ddfb07c)** *(0/97 malicious)*
  * **[https://nwssdtp.ac.uk/wp-content/uploads/2024/01/nwssdtp-student-handbook-2023-24.pdf](https://www.virustotal.com/gui/url/ac5619da138594c450f7bf575b67ff514c7fc2295e0d866cd52123e8e7a3cb23)** *(0/96 malicious)*
  * **[https://nwssdtp.ac.uk/wp-content/uploads/2023/12/case-studentship-guidance.pdf](https://www.virustotal.com/gui/url/2e5a5211b9b21f90c1c2537dc45ac7456017dd4e579f7ff9f92cab58d4467e7b)** *(0/96 malicious)*

* **Academic Pathways & Program Portals**:
  * **[https://nwssdtp.ac.uk/how-to-apply/pathways/socio-legal-studies/](https://www.virustotal.com/gui/url/7bfb34f667d5dfcad9e765e5bc2605c3e3f725c69a35c1d78d669209ed6ff75c)** *(0/97 malicious)*
  * **[https://nwssdtp.ac.uk/how-to-apply/global-majority-directed-studentships/](https://www.virustotal.com/gui/url/eb661037ebdc2bcc815fc3bf62f9294253dbb3d07f6bebefec9f4f8dc90cb5d9)** *(0/96 malicious)*
  * **[https://nwssdtp.ac.uk/how-to-apply/pathways/cspsw/](https://www.virustotal.com/gui/url/7c0db3614942fefe6debab554de3148891678219e2895b5c67fcb1374869604f)** *(0/96 malicious)*
  * **[https://nwssdtp.ac.uk/how-to-apply/pathways/economics/](https://www.virustotal.com/gui/url/07300d44943719fdaf15f978940d74f8b42a2df73b34af70b43aa5d10c9a4589)** *(0/95 malicious)*
  * **[https://nwssdtp.ac.uk/current-students/rtsg/](https://www.virustotal.com/gui/url/9cfa98e8dabd10b8784cf55dbb1b1c48b6679d059c0020b96e037636ac6b7172)** *(0/94 malicious)*
  * **[https://nwssdtp.ac.uk/how-to-apply/pathways/dhiuw-archived/](https://www.virustotal.com/gui/url/b6194b89492d34bdc2cb58bf126d218f4a7319f98f0186961a27b5199592f926)** *(0/90 malicious)*
  * **[https://nwssdtp.ac.uk/2023/02/15/symposium-illiberal-nation-projection-through-sport-culture-entertainment-and-international-broadcasting/](https://www.virustotal.com/gui/url/66f442484c015dc762cb10852320e4298a991579da0b19672208eb63d4be846d)** *(0/90 malicious)*
  * **[https://nwssdtp.ac.uk/how-to-apply/pathways/](https://www.virustotal.com/gui/url/65698bf17dfea4917f4682848d8fd90ff355a0bc97cacb05fd6620416ff71dcc)** *(0/90 malicious)*
  * **[53cd0c885cd109d22cbed8d2bf747046545cb801eacb785fd049446f68fb3dfb](https://www.virustotal.com/gui/url/53cd0c885cd109d22cbed8d2bf747046545cb801eacb785fd049446f68fb3dfb)** *(Undetected)*

Conclusion: The resources analyzed serve standard institutional functions for academic applications, student guidance, and research symposium details. No further immediate security interventions are required.

---

## Target (DOMAIN): [nwssdtp.ac.uk](https://www.virustotal.com/gui/domain/nwssdtp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://nwssdtp.ac.uk/](https://www.virustotal.com/gui/url/58615373c372b1d2eca0d08603d4638e6cfb3867da5d7ba04fb032b70892c54c) *(Verdict: 0/92 malicious)*
  - [https://nwssdtp.ac.uk/](https://www.virustotal.com/gui/url/fa651f3d4fef1705f167983e2aa8edb0f9ea2e0e9270b155299977ad0fd7374e) *(Verdict: 0/92 malicious)*
  - [https://nwssdtp.ac.uk/wp-content/uploads/2020/04/doing-fieldwork-in-a-pandemic2-google-docs.pdf)/IsMa](https://www.virustotal.com/gui/url/8e4e5dbfcad3f5f4a5fab5fa1ff0f396a3315f4851955c8e8452ee8461a9e4c3) *(Verdict: 0/97 malicious)*
  - [https://nwssdtp.ac.uk/how-to-apply/pathways/socio-legal-studies/](https://www.virustotal.com/gui/url/7bfb34f667d5dfcad9e765e5bc2605c3e3f725c69a35c1d78d669209ed6ff75c) *(Verdict: 0/97 malicious)*
  - [https://nwssdtp.ac.uk/wp-content/uploads/2022/11/nwssdtp-pathway-representatives-handbook-2022-23-1.pdf](https://www.virustotal.com/gui/url/5210af50812bf291a87e9f064a78b7bb23dd18e33fc681f93af3be7c7ddfb07c) *(Verdict: 0/97 malicious)*
  - [https://nwssdtp.ac.uk/wp-content/uploads/2024/01/nwssdtp-student-handbook-2023-24.pdf](https://www.virustotal.com/gui/url/ac5619da138594c450f7bf575b67ff514c7fc2295e0d866cd52123e8e7a3cb23) *(Verdict: 0/96 malicious)*
  - [https://nwssdtp.ac.uk/wp-content/uploads/2023/12/case-studentship-guidance.pdf](https://www.virustotal.com/gui/url/2e5a5211b9b21f90c1c2537dc45ac7456017dd4e579f7ff9f92cab58d4467e7b) *(Verdict: 0/96 malicious)*
  - [https://nwssdtp.ac.uk/how-to-apply/global-majority-directed-studentships/](https://www.virustotal.com/gui/url/eb661037ebdc2bcc815fc3bf62f9294253dbb3d07f6bebefec9f4f8dc90cb5d9) *(Verdict: 0/96 malicious)*
  - [https://nwssdtp.ac.uk/how-to-apply/pathways/cspsw/](https://www.virustotal.com/gui/url/7c0db3614942fefe6debab554de3148891678219e2895b5c67fcb1374869604f) *(Verdict: 0/96 malicious)*
  - [https://nwssdtp.ac.uk/how-to-apply/pathways/economics/](https://www.virustotal.com/gui/url/07300d44943719fdaf15f978940d74f8b42a2df73b34af70b43aa5d10c9a4589) *(Verdict: 0/95 malicious)*
  - [https://nwssdtp.ac.uk/current-students/rtsg/](https://www.virustotal.com/gui/url/9cfa98e8dabd10b8784cf55dbb1b1c48b6679d059c0020b96e037636ac6b7172) *(Verdict: 0/94 malicious)*
  - [https://nwssdtp.ac.uk/how-to-apply/pathways/dhiuw-archived/](https://www.virustotal.com/gui/url/b6194b89492d34bdc2cb58bf126d218f4a7319f98f0186961a27b5199592f926) *(Verdict: 0/90 malicious)*
  - [53cd0c885cd109d22cbed8d2bf747046545cb801eacb785fd049446f68fb3dfb](https://www.virustotal.com/gui/url/53cd0c885cd109d22cbed8d2bf747046545cb801eacb785fd049446f68fb3dfb) *(Verdict: Undetected)*
  - [https://nwssdtp.ac.uk/2023/02/15/symposium-illiberal-nation-projection-through-sport-culture-entertainment-and-international-broadcasting/](https://www.virustotal.com/gui/url/66f442484c015dc762cb10852320e4298a991579da0b19672208eb63d4be846d) *(Verdict: 0/90 malicious)*
  - [https://nwssdtp.ac.uk/how-to-apply/pathways/](https://www.virustotal.com/gui/url/65698bf17dfea4917f4682848d8fd90ff355a0bc97cacb05fd6620416ff71dcc) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [192.0.78.24](https://www.virustotal.com/gui/ip-address/192.0.78.24) *(Date: 2019-12-05)*
  - [192.0.78.25](https://www.virustotal.com/gui/ip-address/192.0.78.25) *(Date: 2019-12-05)*
- **Subdomains**:
  - [mail.nwssdtp.ac.uk](https://www.virustotal.com/gui/domain/mail.nwssdtp.ac.uk)
  - [nwssdtp.ac.uk](https://www.virustotal.com/gui/domain/nwssdtp.ac.uk)
  - [www.nwssdtp.ac.uk](https://www.virustotal.com/gui/domain/www.nwssdtp.ac.uk)
---