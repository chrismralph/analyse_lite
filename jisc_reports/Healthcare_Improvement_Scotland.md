# GTI Analysis Report
Generated on: 2026-07-31 13:08:40


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of `sign.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Target Entity:** [sign.ac.uk](https://www.virustotal.com/gui/domain/sign.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [sign.ac.uk](https://www.virustotal.com/gui/domain/sign.ac.uk), which belongs to the Scottish Intercollegiate Guidelines Network (SIGN), an official body responsible for publishing evidence-based clinical practice guidelines. 

The primary target [sign.ac.uk](https://www.virustotal.com/gui/domain/sign.ac.uk) received an overall verdict of **UNDETECTED** with a **NONE** severity rating across 91 security vendor engines. Analysis of the associated infrastructure—including 15 distinct subdomains, 15 associated endpoints/URLs, and 7 communicating files—revealed zero indicators of malicious compromise, active malware distribution, or C2 (Command and Control) hosting. All inspected files and URLs consist of legitimate medical research documents, patient guidelines, and administrative web endpoints.

While the current assessment confirms that [sign.ac.uk](https://www.virustotal.com/gui/domain/sign.ac.uk) poses no immediate operational threat to the environment, academic and official healthcare domain infrastructure remains a frequent target for credential harvesting, spear-phishing, and watering hole attacks. Regular monitoring and defensive controls should remain active.

---

## II. Threat Actors and Campaigns

Based on the aggregated VirusTotal/GTI telemetry, **no explicit Threat Actors or targeted Campaigns were identified** in connection with [sign.ac.uk](https://www.virustotal.com/gui/domain/sign.ac.uk).

### Analytical Context:
* **Sector Risk Profile:** Although no active threat campaigns currently pivot off this infrastructure, educational/academic (`.ac.uk`) and healthcare sectors are high-value targets for Advanced Persistent Threat (APT) groups focusing on IP theft, state-sponsored cyber espionage, or ransomware precursor activity.
* **Infrastructure Vulnerability:** Infrastructure containing subdomains dedicated to remote access ([remote.sign.ac.uk](https://www.virustotal.com/gui/domain/remote.sign.ac.uk)), development control ([svn.sign.ac.uk](https://www.virustotal.com/gui/domain/svn.sign.ac.uk)), and mail routing ([mx1.sign.ac.uk](https://www.virustotal.com/gui/domain/mx1.sign.ac.uk)) require continuous audit to prevent unauthorized adversary leverage in future campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Maintain Allowlisting Baseline:** Ensure traffic to [sign.ac.uk](https://www.virustotal.com/gui/domain/sign.ac.uk) and its subdomains is allowed for legitimate operational needs while maintaining active SSL/TLS decryption and inspection for hosted document downloads.
2. **Subdomain Attack Surface Management:** Conduct periodic DNS audits for remote endpoints like [remote.sign.ac.uk](https://www.virustotal.com/gui/domain/remote.sign.ac.uk), [gateway.sign.ac.uk](https://www.virustotal.com/gui/domain/gateway.sign.ac.uk), and internal code repositories such as [svn.sign.ac.uk](https://www.virustotal.com/gui/domain/svn.sign.ac.uk) to prevent subdomain takeover or exposure of sensitive development repositories.
3. **Email Authentication Monitoring:** Validate SPF, DKIM, and DMARC enforcement across mail servers including [mx1.sign.ac.uk](https://www.virustotal.com/gui/domain/mx1.sign.ac.uk), [mx3.sign.ac.uk](https://www.virustotal.com/gui/domain/mx3.sign.ac.uk), [mx02.sign.ac.uk](https://www.virustotal.com/gui/domain/mx02.sign.ac.uk), [mailapp.sign.ac.uk](https://www.virustotal.com/gui/domain/mailapp.sign.ac.uk), and [correo.sign.ac.uk](https://www.virustotal.com/gui/domain/correo.sign.ac.uk) to prevent spoofing.

### YARA Rule (Suspicious Medical PDF & Guideline Impersonation Baseline)
Because no malicious files were identified, the following hunting rule is designed to inspect incoming PDF documents claiming association with SIGN guidelines to detect potential lure documents or malicious obfuscation.

```yara
rule Hunt_Suspicious_SIGN_Guideline_Lure {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects potentially spoofed or malicious PDF documents referencing SIGN clinical guidelines"
        severity = "Informational"
        date = "2026-07-31"

    strings:
        $pdf_magic = { 25 50 44 46 }
        $str_sign1 = "Scottish Intercollegiate Guidelines Network" ascii wide nocase
        $str_sign2 = "sign.ac.uk" ascii wide nocase
        $susp_js = "/JS" ascii
        $susp_javascript = "/JavaScript" ascii
        $susp_openaction = "/OpenAction" ascii

    condition:
        $pdf_magic at 0 and
        any of ($str_sign*) and
        any of ($susp_js, $susp_javascript, $susp_openaction)
}
```

### Network Monitoring Candidates

#### Historical / Associated IP Resolutions
* [20.0.114.104](https://www.virustotal.com/gui/ip-address/20.0.114.104) (Microsoft Azure Infrastructure - Last observed: 2024-03-05)
* [193.195.78.74](https://www.virustotal.com/gui/ip-address/193.195.78.74) (JANET Academic Network UK - Last observed: 2019-12-13)

#### Subdomain Infrastructure for Logging and Audit
* [svn.sign.ac.uk](https://www.virustotal.com/gui/domain/svn.sign.ac.uk)
* [wwww.sign.ac.uk](https://www.virustotal.com/gui/domain/wwww.sign.ac.uk)
* [mbox.sign.ac.uk](https://www.virustotal.com/gui/domain/mbox.sign.ac.uk)
* [mx3.sign.ac.uk](https://www.virustotal.com/gui/domain/mx3.sign.ac.uk)
* [gateway.sign.ac.uk](https://www.virustotal.com/gui/domain/gateway.sign.ac.uk)
* [ws.sign.ac.uk](https://www.virustotal.com/gui/domain/ws.sign.ac.uk)
* [correo.sign.ac.uk](https://www.virustotal.com/gui/domain/correo.sign.ac.uk)
* [mailapp.sign.ac.uk](https://www.virustotal.com/gui/domain/mailapp.sign.ac.uk)
* [relay.sign.ac.uk](https://www.virustotal.com/gui/domain/relay.sign.ac.uk)
* [mx1.sign.ac.uk](https://www.virustotal.com/gui/domain/mx1.sign.ac.uk)
* [mail12.sign.ac.uk](https://www.virustotal.com/gui/domain/mail12.sign.ac.uk)
* [secure.sign.ac.uk](https://www.virustotal.com/gui/domain/secure.sign.ac.uk)
* [server.sign.ac.uk](https://www.virustotal.com/gui/domain/server.sign.ac.uk)
* [remote.sign.ac.uk](https://www.virustotal.com/gui/domain/remote.sign.ac.uk)
* [mx02.sign.ac.uk](https://www.virustotal.com/gui/domain/mx02.sign.ac.uk)

---

## IV. Key Threats Identified

A critical evaluation of all files, URLs, and communication paths associated with [sign.ac.uk](https://www.virustotal.com/gui/domain/sign.ac.uk) revealed **no malicious threats**. 

| Threat Severity | Identified Threats | Assessment Summary |
| :--- | :--- | :--- |
| **CRITICAL** | None | Zero high-confidence threats or critical exploits detected. |
| **HIGH** | None | No active malware payloads or dangerous scripts linked to host. |
| **MEDIUM** | None | No suspicious redirects, credential harvesting, or phishing endpoints found. |
| **LOW / NONE** | Baseline Infrastructure | Entire domain and child subdomains evaluated as clean (0/91 vendors). |

---

## V. Undetected/Benign Observations

Analysis of files and network communication associated with [sign.ac.uk](https://www.virustotal.com/gui/domain/sign.ac.uk) confirms that all endpoints and downloaded assets are legitimate, non-malicious medical literature and systemic platform resources.

### 1. Associated Communicating Files (All Clean/Undetected)
The following files were observed communicating with or originating from [sign.ac.uk](https://www.virustotal.com/gui/domain/sign.ac.uk). All files returned clean detection scores (0 Malicious verdicts):

* **[sign-142-osteoporosis-v3.pdf (0c14efdaca5a...)](https://www.virustotal.com/gui/file/0c14efdaca5a150d7d5aa60b8302601976857b3d6becc95ea6e47fb189b74daf)**
  * Verdict: 0/74 Security Vendors Flagged.  
  * Type: PDF Document (Clinical guideline covering management of osteoporosis).
* **[L’Infarctus du myocarde .pdf (19911b451ad5...)](https://www.virustotal.com/gui/file/19911b451ad52f672fa3d2a77a70ad6573697db188fe775ed34c84cb4921d0d2)**
  * Verdict: 0/73 Security Vendors Flagged.  
  * Type: PDF Document (Medical documentation regarding myocardial infarction).
* **[/tmp/tmpNpX9AN.tmp (20e67d7d32f3...)](https://www.virustotal.com/gui/file/20e67d7d32f37d6401f6b7b639b05380ca1d129e930f0f6bd13d2afe98a56979)**
  * Verdict: 0/75 Security Vendors Flagged.  
  * Type: Temporary cache/system file.
* **[2503c9bcb843 (2503c9bcb843...)](https://www.virustotal.com/gui/file/2503c9bcb843fb5d309df0a2cc3db2dd4dbd7b6c45e6842c1795b849f6b09a9c)**
  * Verdict: 0/71 Security Vendors Flagged.  
  * Type: Binary/Data Blob artifact.
* **[/tmp/61d8ad08-2c7c-46c2-8a9f-a7fdfc884d76/CADIME_ALGORITMO_OSTEOPOROSIS_POST.pdf (9b7d62bc249c...)](https://www.virustotal.com/gui/file/9b7d62bc249c6d30690648a60b975a46c7fd260a1b4897ad206d073397f6b9b9)**
  * Verdict: 0/75 Security Vendors Flagged.  
  * Type: Medical algorithm documentation regarding postmenopausal osteoporosis.
* **[/tmp/eb4a32e1-808c-4e7e-aa24-6bd5438c3a4d/CADIME_ALGORITMO_TTO_OSTEOPOROSIS_POSTMENOPAUSICA.pdf (b2bf52362142...)](https://www.virustotal.com/gui/file/b2bf5236214251976afe82fca805dbd69c891d69988a4cf0a026092ed20d4ee9)**
  * Verdict: 0/75 Security Vendors Flagged.  
  * Type: Medical treatment algorithm documentation.
* **[e3ea5f33531c (e3ea5f33531c...)](https://www.virustotal.com/gui/file/e3ea5f33531cd3bc99538bec87829bc62bba9af6bb4dea531b1e39309f3631cd)**
  * Verdict: 0/75 Security Vendors Flagged.  
  * Type: Benign file artifact.

### 2. Associated Web Endpoints & Guidelines
All queried HTTP/HTTPS endpoints hosted under the domain are benign reference links for medical guidelines:
* [https://sign.ac.uk/](https://www.virustotal.com/gui/url/34da9ddecb700430704a2e43bab511ef976119a99ce8db35969e22e93ca65d34) (0/92 malicious)
* [http://www.sign.ac.uk/](https://www.virustotal.com/gui/url/f6f486891db46030b7631fbed9fbff7b90dcf1d9ff3ae4b2ac8eb9dd2b7bbdc2) (0/92 malicious)
* [https://www.sign.ac.uk/](https://www.virustotal.com/gui/url/3bee7c21d1065a8a7f7089d5c4cfb910cc37f020dc0a31b108c54de459a5c958) (0/93 malicious)
* [http://sign.ac.uk/](https://www.virustotal.com/gui/url/b4d017aa9079331e5124ea4c27ca2c666c9706993ae19477e1eedee5cbcf4e9a) (0/92 malicious)
* [http://sign.ac.uk/pdf/SIGN142.pdf](https://www.virustotal.com/gui/url/f4b2e35b890706b4180a0b74065a4c2f77ce0658eb6f3b923cea8482c745c227) (0/97 malicious)
* [http://sign.ac.uk/pdf/SIGN136.pdf](https://www.virustotal.com/gui/url/01248cc37aeedab06eda22b4f4b121b558411f38dba4349a4db2d0cd6d5d6258) (0/97 malicious)
* [http://sign.ac.uk/methodology/index.html](https://www.virustotal.com/gui/url/91adb50afcefec659cca726bb0257aeaa0332ad6f041f907e427414bbe413fba) (0/98 malicious)
* [http://sign.ac.uk/patients/index.html](https://www.virustotal.com/gui/url/8d056b51ea13e4bb68c9a6f73dd6b00b632fb0fc1b2b24dbad8ff86e2e745eb3) (0/98 malicious)
* Full-text Guideline Endpoints:
  * [http://sign.ac.uk/guidelines/fulltext/95/contents.html](https://www.virustotal.com/gui/url/86353b9bea386124a620fbd0079b590370bf0a1d82eb42a253ea4f74b4ce1b28) (0/93 malicious)
  * [http://sign.ac.uk/guidelines/fulltext/118/index.html](https://www.virustotal.com/gui/url/d5a6c46153ddc21aa0846b3cc3479de57ee156145404bbe054af2cdbd39ceb09) (0/98 malicious)
  * [http://sign.ac.uk/guidelines/fulltext/124/index.html](https://www.virustotal.com/gui/url/88d30911d8078106c7a097e0002f8e561f8502ceedc2e6e785e56c1deff1398f) (0/98 malicious)
  * [http://sign.ac.uk/guidelines/fulltext/104/index.html](https://www.virustotal.com/gui/url/39c66bc51a3d6f863ef9fac8996b92229eabb2dbaf4d2f9227c032eb05c7a6e2) (0/98 malicious)
  * [http://sign.ac.uk/guidelines/fulltext/114/index.html](https://www.virustotal.com/gui/url/f1d7432c15496e6ba9d65f2a0dcddfdabdb85b9838884173b1dcc19da9287232) (0/98 malicious)
  * [http://sign.ac.uk/guidelines/fulltext/122/index.html](https://www.virustotal.com/gui/url/1f68f2a20ec8e0541c75b181ff8ff0c5a449f523104cdb46844132a13902467f) (0/98 malicious)
  * [http://sign.ac.uk/guidelines/fulltext/68/index.html](https://www.virustotal.com/gui/url/efcc52da28cfe0c25f4dd9a36be22506b22bcca5a488fe308d13d170bdcb6896) (0/98 malicious)

### Conclusion
The target domain [sign.ac.uk](https://www.virustotal.com/gui/domain/sign.ac.uk) exhibits a pristine security posture with no malicious telemetry. Continuous routine threat hunting and network visibility remain standard recommended practices.

---

## Target (DOMAIN): [sign.ac.uk](https://www.virustotal.com/gui/domain/sign.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sign.ac.uk/](https://www.virustotal.com/gui/url/34da9ddecb700430704a2e43bab511ef976119a99ce8db35969e22e93ca65d34) *(Verdict: 0/92 malicious)*
  - [http://www.sign.ac.uk/](https://www.virustotal.com/gui/url/f6f486891db46030b7631fbed9fbff7b90dcf1d9ff3ae4b2ac8eb9dd2b7bbdc2) *(Verdict: 0/92 malicious)*
  - [http://sign.ac.uk/guidelines/fulltext/95/contents.html](https://www.virustotal.com/gui/url/86353b9bea386124a620fbd0079b590370bf0a1d82eb42a253ea4f74b4ce1b28) *(Verdict: 0/93 malicious)*
  - [https://www.sign.ac.uk/](https://www.virustotal.com/gui/url/3bee7c21d1065a8a7f7089d5c4cfb910cc37f020dc0a31b108c54de459a5c958) *(Verdict: 0/93 malicious)*
  - [http://sign.ac.uk/](https://www.virustotal.com/gui/url/b4d017aa9079331e5124ea4c27ca2c666c9706993ae19477e1eedee5cbcf4e9a) *(Verdict: 0/92 malicious)*
  - [http://sign.ac.uk/pdf/SIGN142.pdf](https://www.virustotal.com/gui/url/f4b2e35b890706b4180a0b74065a4c2f77ce0658eb6f3b923cea8482c745c227) *(Verdict: 0/97 malicious)*
  - [http://sign.ac.uk/pdf/SIGN136.pdf](https://www.virustotal.com/gui/url/01248cc37aeedab06eda22b4f4b121b558411f38dba4349a4db2d0cd6d5d6258) *(Verdict: 0/97 malicious)*
  - [http://sign.ac.uk/methodology/index.html](https://www.virustotal.com/gui/url/91adb50afcefec659cca726bb0257aeaa0332ad6f041f907e427414bbe413fba) *(Verdict: 0/98 malicious)*
  - [http://sign.ac.uk/guidelines/fulltext/118/index.html](https://www.virustotal.com/gui/url/d5a6c46153ddc21aa0846b3cc3479de57ee156145404bbe054af2cdbd39ceb09) *(Verdict: 0/98 malicious)*
  - [http://sign.ac.uk/guidelines/fulltext/124/index.html](https://www.virustotal.com/gui/url/88d30911d8078106c7a097e0002f8e561f8502ceedc2e6e785e56c1deff1398f) *(Verdict: 0/98 malicious)*
  - [http://sign.ac.uk/patients/index.html](https://www.virustotal.com/gui/url/8d056b51ea13e4bb68c9a6f73dd6b00b632fb0fc1b2b24dbad8ff86e2e745eb3) *(Verdict: 0/98 malicious)*
  - [http://sign.ac.uk/guidelines/fulltext/104/index.html](https://www.virustotal.com/gui/url/39c66bc51a3d6f863ef9fac8996b92229eabb2dbaf4d2f9227c032eb05c7a6e2) *(Verdict: 0/98 malicious)*
  - [http://sign.ac.uk/guidelines/fulltext/114/index.html](https://www.virustotal.com/gui/url/f1d7432c15496e6ba9d65f2a0dcddfdabdb85b9838884173b1dcc19da9287232) *(Verdict: 0/98 malicious)*
  - [http://sign.ac.uk/guidelines/fulltext/122/index.html](https://www.virustotal.com/gui/url/1f68f2a20ec8e0541c75b181ff8ff0c5a449f523104cdb46844132a13902467f) *(Verdict: 0/98 malicious)*
  - [http://sign.ac.uk/guidelines/fulltext/68/index.html](https://www.virustotal.com/gui/url/efcc52da28cfe0c25f4dd9a36be22506b22bcca5a488fe308d13d170bdcb6896) *(Verdict: 0/98 malicious)*
- **Communicating Malicious Files**:
  - [sign-142-osteoporosis-v3.pdf (0c14efdaca5a...)](https://www.virustotal.com/gui/file/0c14efdaca5a150d7d5aa60b8302601976857b3d6becc95ea6e47fb189b74daf) *(Verdict: 0/74 malicious)*
  - [L’Infarctus du myocarde .pdf (19911b451ad5...)](https://www.virustotal.com/gui/file/19911b451ad52f672fa3d2a77a70ad6573697db188fe775ed34c84cb4921d0d2) *(Verdict: 0/73 malicious)*
  - [/tmp/tmpNpX9AN.tmp (20e67d7d32f3...)](https://www.virustotal.com/gui/file/20e67d7d32f37d6401f6b7b639b05380ca1d129e930f0f6bd13d2afe98a56979) *(Verdict: 0/75 malicious)*
  - [2503c9bcb843 (2503c9bcb843...)](https://www.virustotal.com/gui/file/2503c9bcb843fb5d309df0a2cc3db2dd4dbd7b6c45e6842c1795b849f6b09a9c) *(Verdict: 0/71 malicious)*
  - [/tmp/61d8ad08-2c7c-46c2-8a9f-a7fdfc884d76/CADIME_ALGORITMO_OSTEOPOROSIS_POST.pdf (9b7d62bc249c...)](https://www.virustotal.com/gui/file/9b7d62bc249c6d30690648a60b975a46c7fd260a1b4897ad206d073397f6b9b9) *(Verdict: 0/75 malicious)*
  - [/tmp/eb4a32e1-808c-4e7e-aa24-6bd5438c3a4d/CADIME_ALGORITMO_TTO_OSTEOPOROSIS_POSTMENOPAUSICA.pdf (b2bf52362142...)](https://www.virustotal.com/gui/file/b2bf5236214251976afe82fca805dbd69c891d69988a4cf0a026092ed20d4ee9) *(Verdict: 0/75 malicious)*
  - [e3ea5f33531c (e3ea5f33531c...)](https://www.virustotal.com/gui/file/e3ea5f33531cd3bc99538bec87829bc62bba9af6bb4dea531b1e39309f3631cd) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [20.0.114.104](https://www.virustotal.com/gui/ip-address/20.0.114.104) *(Date: 2024-03-05)*
  - [193.195.78.74](https://www.virustotal.com/gui/ip-address/193.195.78.74) *(Date: 2019-12-13)*
- **Subdomains**:
  - [svn.sign.ac.uk](https://www.virustotal.com/gui/domain/svn.sign.ac.uk)
  - [wwww.sign.ac.uk](https://www.virustotal.com/gui/domain/wwww.sign.ac.uk)
  - [mbox.sign.ac.uk](https://www.virustotal.com/gui/domain/mbox.sign.ac.uk)
  - [mx3.sign.ac.uk](https://www.virustotal.com/gui/domain/mx3.sign.ac.uk)
  - [gateway.sign.ac.uk](https://www.virustotal.com/gui/domain/gateway.sign.ac.uk)
  - [ws.sign.ac.uk](https://www.virustotal.com/gui/domain/ws.sign.ac.uk)
  - [correo.sign.ac.uk](https://www.virustotal.com/gui/domain/correo.sign.ac.uk)
  - [mailapp.sign.ac.uk](https://www.virustotal.com/gui/domain/mailapp.sign.ac.uk)
  - [relay.sign.ac.uk](https://www.virustotal.com/gui/domain/relay.sign.ac.uk)
  - [mx1.sign.ac.uk](https://www.virustotal.com/gui/domain/mx1.sign.ac.uk)
  - [mail12.sign.ac.uk](https://www.virustotal.com/gui/domain/mail12.sign.ac.uk)
  - [secure.sign.ac.uk](https://www.virustotal.com/gui/domain/secure.sign.ac.uk)
  - [server.sign.ac.uk](https://www.virustotal.com/gui/domain/server.sign.ac.uk)
  - [remote.sign.ac.uk](https://www.virustotal.com/gui/domain/remote.sign.ac.uk)
  - [mx02.sign.ac.uk](https://www.virustotal.com/gui/domain/mx02.sign.ac.uk)
---