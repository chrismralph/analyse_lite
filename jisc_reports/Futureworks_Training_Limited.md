# GTI Analysis Report
Generated on: 2026-07-31 13:06:15


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for futureworks.ac.uk

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence analysis of the domain **[futureworks.ac.uk](https://www.virustotal.com/gui/domain/futureworks.ac.uk)** and its related digital infrastructure. As of July 31, 2026, automated intelligence gathering and multi-engine security vendor analysis indicate an overall threat assessment verdict of **UNDETECTED**, with a severity score of **NONE** (0 out of 91 security vendors flagged the target domain as malicious).

A total analysis of associated endpoints—including 15 communicated/associated URLs, 9 historical IP resolutions, and 15 subdomains—revealed no active malicious indicators, malware delivery networks, command-and-control (C2) channels, or active phishing campaigns. However, the evaluation highlights potential exposure risks associated with operational infrastructure, specifically exposed development and administration subdomains such as **[dev.futureworks.ac.uk](https://www.virustotal.com/gui/domain/dev.futureworks.ac.uk)**, **[staging.futureworks.ac.uk](https://www.virustotal.com/gui/domain/staging.futureworks.ac.uk)**, and **[control.futureworks.ac.uk](https://www.virustotal.com/gui/domain/control.futureworks.ac.uk)**. These non-production environments require strict access control and security oversight to prevent future exploitation.

---

## II. Threat Actors and Campaigns

Based on current VirusTotal and Google Threat Intelligence (GTI) data:
* **Identified Threat Actors**: **None** observed.
* **Associated Threat Campaigns**: **None** observed.

The infrastructure associated with **[futureworks.ac.uk](https://www.virustotal.com/gui/domain/futureworks.ac.uk)** shows no telemetry links, code overlaps, or infrastructure reuse associated with known Advanced Persistent Threat (APT) groups, ransomware operators, or broad cybercrime campaigns. Threat landscape monitoring will continue to ensure early detection should spoofing or typosquatting campaigns emerge targeting this educational entity.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Attack Surface Management & Subdomain Hardening**:
   * Restrict public access to staging and development servers such as **[staging.futureworks.ac.uk](https://www.virustotal.com/gui/domain/staging.futureworks.ac.uk)** and **[dev.futureworks.ac.uk](https://www.virustotal.com/gui/domain/dev.futureworks.ac.uk)** via IP whitelisting or corporate VPNs.
   * Enforce strict authentication protocols on administrative and management interfaces like **[control.futureworks.ac.uk](https://www.virustotal.com/gui/domain/control.futureworks.ac.uk)** and **[server.futureworks.ac.uk](https://www.virustotal.com/gui/domain/server.futureworks.ac.uk)**.

2. **Mail and Gateway Security Enforcements**:
   * Secure email communications routed through **[mailgw.futureworks.ac.uk](https://www.virustotal.com/gui/domain/mailgw.futureworks.ac.uk)**, **[pop.futureworks.ac.uk](https://www.virustotal.com/gui/domain/pop.futureworks.ac.uk)**, and **[imap.futureworks.ac.uk](https://www.virustotal.com/gui/domain/imap.futureworks.ac.uk)** by strictly enforcing SPF, DKIM, and DMARC policies (`p=reject`) to prevent domain spoofing.

3. **Proactive File Integrity & Hunting Rules**:
   * Although no malicious payloads were identified in the data, proactive YARA rules should be implemented across endpoint and perimeter security controls to scan hosted or inbound documents (such as hosted PDFs like **[https://futureworks.ac.uk/pdfs/FutureworksTrainingLtd_APP_2019-20_V1_10022087.pdf](https://www.virustotal.com/gui/url/e68a99151e2a2b0595f7dc053409d6693570668741a5a9934bbb2596b993ae69)**) for hidden malicious scripts.

### Threat Hunting YARA Rule Syntax

The following YARA rule is provided for proactive detection of malicious PDF structures or embedded scripts across hosted assets:

```yara
rule Proactive_PDF_Malicious_Script_Detection {
    meta:
        description = "Detects PDF documents containing suspicious embedded JavaScript or launch commands"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        target_domain = "futureworks.ac.uk"
    strings:
        $pdf_header = "%PDF-" ascii
        $js1 = "/JavaScript" ascii wide nocase
        $js2 = "/JS" ascii wide nocase
        $launch = "/Launch" ascii wide nocase
        $open_action = "/OpenAction" ascii wide nocase
    condition:
        $pdf_header at 0 and (any of ($js1, $js2) or ($launch and $open_action))
}
```

### Network Blocklist Candidates

Currently, **no active malicious IPs or domains** require blocking based on vendor consensus. However, network logging and SIEM systems should monitor telemetry involving these core resolving IP addresses for anomalous traffic spikes:
* **[141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10)**
* **[141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11)**
* **[172.67.68.183](https://www.virustotal.com/gui/ip-address/172.67.68.183)**
* **[104.26.5.176](https://www.virustotal.com/gui/ip-address/104.26.5.176)**
* **[104.26.4.176](https://www.virustotal.com/gui/ip-address/104.26.4.176)**
* **[172.67.220.40](https://www.virustotal.com/gui/ip-address/172.67.220.40)**
* **[104.21.94.56](https://www.virustotal.com/gui/ip-address/104.21.94.56)**
* **[79.170.40.168](https://www.virustotal.com/gui/ip-address/79.170.40.168)**
* **[212.67.219.142](https://www.virustotal.com/gui/ip-address/212.67.219.142)**

---

## IV. Key Threats Identified

A granular categorization of analyzed assets by threat level confirms that **no high-risk or malicious files/indicators exist in the dataset**:

* **Critical Risk**: None identified.
* **High Risk**: None identified.
* **Medium Risk**: None identified.
* **Low Risk**: None identified.

All analyzed assets associated with **[futureworks.ac.uk](https://www.virustotal.com/gui/domain/futureworks.ac.uk)** maintain a clean threat posture with 0 vendor detections across all categories.

---

## V. Undetected/Benign Observations

Analysis of benign communications and infrastructure endpoints confirms standard operational activity:

### Communicating URLs & Endpoints
The following associated URLs were scanned across 91 to 95 security engines and confirmed benign (0 malicious detections):
* Main portal & marketing links: **[https://futureworks.ac.uk/](https://www.virustotal.com/gui/url/8a2c966ccc23f4b255a042700b429accd654ab90698c087f4bb382ef08d75d1c)**, **[https://futureworks.ac.uk/courses/?utm_source=Spotify+Paid&utm_medium=Audio&utm_campaign=Clearing+2026](https://www.virustotal.com/gui/url/ebb5e0d2b208a5ff71fba7323bb4a1d2a7e14576744dd6d6e9f29f61c365aa92)**, **[https://emails.uk.futureworks.ac.uk/](https://www.virustotal.com/gui/url/7a3dfb445a974ba61700e4bbdcf8e88e627370d9a2690ca1df667309cc473e69)**.
* Hosted documents: **[https://futureworks.ac.uk/pdfs/FutureworksTrainingLtd_APP_2019-20_V1_10022087.pdf](https://www.virustotal.com/gui/url/e68a99151e2a2b0595f7dc053409d6693570668741a5a9934bbb2596b993ae69)**.
* Operational policy parameters:
  * **[https://futureworks.ac.uk/privacy-policy/?_obid=a07b45d3-901e-40ba-a0b5-c27979bd7747](https://www.virustotal.com/gui/url/acffc496b87a18709c5eb0ea1874f112e7a13c138962b9a73c9991d44e2d7c03)**
  * **[http://futureworks.ac.uk/?_obid=a07b45d3-901e-40ba-a0b5-c27979bd7747](https://www.virustotal.com/gui/url/bf1d8c47cc1eeeebe85bc20ef72f3b3ecf57970d62afb7eda7ecdd2ec37634ce)**
  * **[http://futureworks.ac.uk/?_obid=29ac6e9d-40bf-4a98-b225-0012ab392fc8](https://www.virustotal.com/gui/url/abfd8695bee0871e1683c9112de4e2b3267d6c309e0a5af4cc15f829117687dd)**
  * **[https://futureworks.ac.uk/policies/privacy-policy/?_obid=29ac6e9d-40bf-4a98-b225-0012ab392fc8](https://www.virustotal.com/gui/url/1429ada6b5b75186d3c8e681b39482708e6b7cb56b9e1a01c2116a24294fd326)**
  * **[https://futureworks.ac.uk/policies/privacy-policy/?_obid=1dcd29c6-957d-43b7-afe9-3073079f061d](https://www.virustotal.com/gui/url/3cfc33a3653c4453b76632f44e0fe9373ed31968574a4428c14849d43a141816)**
  * **[https://futureworks.ac.uk/policies/privacy-policy/?_obid=ca875f05-fbcd-4714-9ce7-2a2b61868b78](https://www.virustotal.com/gui/url/f669dbbda48ecdea2d0a4a5cf1a59ffeb30bf807b577f172d2377c30f7733bfc)**
  * **[http://futureworks.ac.uk/?_obid=1dcd29c6-957d-43b7-afe9-3073079f061d](https://www.virustotal.com/gui/url/ebf5c7a78b336b68168d9385e85208271e4521503468f7363166229c8282d454)**
  * **[http://futureworks.ac.uk/?_obid=ca875f05-fbcd-4714-9ce7-2a2b61868b78](https://www.virustotal.com/gui/url/74ec255cdc730bc652907077b27f03cefe377f03f9355476d2d2f0fe0476e040)**
  * **[https://futureworks.ac.uk/policies/privacy-policy/?_obid=643add49-a430-4667-bc2a-5f0b22164471](https://www.virustotal.com/gui/url/3ceb07b3f3f0caabe337c5daaae18e3a147a2c4d9081fae4f63c04f4ffd15a8a)**
  * **[https://futureworks.ac.uk/policies/privacy-policy/?_obid=f0f400fa-a4b5-43db-b75e-e65f49e5095a](https://www.virustotal.com/gui/url/45285c0e51ce4b71b206f3db8e9883b72a0af19fbb2e40cfae134c43068a517e)**
  * **[http://futureworks.ac.uk/?_obid=f0f400fa-a4b5-43db-b75e-e65f49e5095a](https://www.virustotal.com/gui/url/3cad4ec1f249bf981d59e8c9f7c616903bcdecc3f143003d1e3b90c8bf5ca9ef)**

### Subdomain Mapping
The domain infrastructure includes various subdomains designated for operational, administrative, and development purposes:
* **Development & Staging**: **[dev.futureworks.ac.uk](https://www.virustotal.com/gui/domain/dev.futureworks.ac.uk)**, **[staging.futureworks.ac.uk](https://www.virustotal.com/gui/domain/staging.futureworks.ac.uk)**
* **Media & Gallery**: **[media.futureworks.ac.uk](https://www.virustotal.com/gui/domain/media.futureworks.ac.uk)**, **[gallery.futureworks.ac.uk](https://www.virustotal.com/gui/domain/gallery.futureworks.ac.uk)**, **[r2.futureworks.ac.uk](https://www.virustotal.com/gui/domain/r2.futureworks.ac.uk)**
* **Administration & System**: **[control.futureworks.ac.uk](https://www.virustotal.com/gui/domain/control.futureworks.ac.uk)**, **[server.futureworks.ac.uk](https://www.virustotal.com/gui/domain/server.futureworks.ac.uk)**, **[ftp.futureworks.ac.uk](https://www.virustotal.com/gui/domain/ftp.futureworks.ac.uk)**
* **Mail & Core Infrastructure**: **[mailgw.futureworks.ac.uk](https://www.virustotal.com/gui/domain/mailgw.futureworks.ac.uk)**, **[pop.futureworks.ac.uk](https://www.virustotal.com/gui/domain/pop.futureworks.ac.uk)**, **[imap.futureworks.ac.uk](https://www.virustotal.com/gui/domain/imap.futureworks.ac.uk)**, **[ns1.futureworks.ac.uk](https://www.virustotal.com/gui/domain/ns1.futureworks.ac.uk)**
* **Internal Application Nodes**: **[mc.futureworks.ac.uk](https://www.virustotal.com/gui/domain/mc.futureworks.ac.uk)**, **[riv.futureworks.ac.uk](https://www.virustotal.com/gui/domain/riv.futureworks.ac.uk)**, **[futureworks.ac.uk](https://www.virustotal.com/gui/domain/futureworks.ac.uk)**

**Conclusion**: The domain **[futureworks.ac.uk](https://www.virustotal.com/gui/domain/futureworks.ac.uk)** exhibits a clean threat baseline. Ongoing routine monitoring and attack surface reduction (specifically restricting non-production subdomains) are recommended to maintain standard security posture.

---

## Target (DOMAIN): [futureworks.ac.uk](https://www.virustotal.com/gui/domain/futureworks.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://futureworks.ac.uk/courses/?utm_source=Spotify+Paid&utm_medium=Audio&utm_campaign=Clearing+2026](https://www.virustotal.com/gui/url/ebb5e0d2b208a5ff71fba7323bb4a1d2a7e14576744dd6d6e9f29f61c365aa92) *(Verdict: 0/92 malicious)*
  - [https://futureworks.ac.uk/pdfs/FutureworksTrainingLtd_APP_2019-20_V1_10022087.pdf](https://www.virustotal.com/gui/url/e68a99151e2a2b0595f7dc053409d6693570668741a5a9934bbb2596b993ae69) *(Verdict: 0/92 malicious)*
  - [https://futureworks.ac.uk/privacy-policy/?_obid=a07b45d3-901e-40ba-a0b5-c27979bd7747](https://www.virustotal.com/gui/url/acffc496b87a18709c5eb0ea1874f112e7a13c138962b9a73c9991d44e2d7c03) *(Verdict: 0/92 malicious)*
  - [http://futureworks.ac.uk/?_obid=a07b45d3-901e-40ba-a0b5-c27979bd7747](https://www.virustotal.com/gui/url/bf1d8c47cc1eeeebe85bc20ef72f3b3ecf57970d62afb7eda7ecdd2ec37634ce) *(Verdict: 0/92 malicious)*
  - [https://futureworks.ac.uk/](https://www.virustotal.com/gui/url/8a2c966ccc23f4b255a042700b429accd654ab90698c087f4bb382ef08d75d1c) *(Verdict: 0/92 malicious)*
  - [http://futureworks.ac.uk/?_obid=29ac6e9d-40bf-4a98-b225-0012ab392fc8](https://www.virustotal.com/gui/url/abfd8695bee0871e1683c9112de4e2b3267d6c309e0a5af4cc15f829117687dd) *(Verdict: 0/92 malicious)*
  - [https://futureworks.ac.uk/policies/privacy-policy/?_obid=29ac6e9d-40bf-4a98-b225-0012ab392fc8](https://www.virustotal.com/gui/url/1429ada6b5b75186d3c8e681b39482708e6b7cb56b9e1a01c2116a24294fd326) *(Verdict: 0/92 malicious)*
  - [https://emails.uk.futureworks.ac.uk/](https://www.virustotal.com/gui/url/7a3dfb445a974ba61700e4bbdcf8e88e627370d9a2690ca1df667309cc473e69) *(Verdict: 0/91 malicious)*
  - [https://futureworks.ac.uk/policies/privacy-policy/?_obid=1dcd29c6-957d-43b7-afe9-3073079f061d](https://www.virustotal.com/gui/url/3cfc33a3653c4453b76632f44e0fe9373ed31968574a4428c14849d43a141816) *(Verdict: 0/91 malicious)*
  - [https://futureworks.ac.uk/policies/privacy-policy/?_obid=ca875f05-fbcd-4714-9ce7-2a2b61868b78](https://www.virustotal.com/gui/url/f669dbbda48ecdea2d0a4a5cf1a59ffeb30bf807b577f172d2377c30f7733bfc) *(Verdict: 0/91 malicious)*
  - [http://futureworks.ac.uk/?_obid=1dcd29c6-957d-43b7-afe9-3073079f061d](https://www.virustotal.com/gui/url/ebf5c7a78b336b68168d9385e85208271e4521503468f7363166229c8282d454) *(Verdict: 0/91 malicious)*
  - [http://futureworks.ac.uk/?_obid=ca875f05-fbcd-4714-9ce7-2a2b61868b78](https://www.virustotal.com/gui/url/74ec255cdc730bc652907077b27f03cefe377f03f9355476d2d2f0fe0476e040) *(Verdict: 0/91 malicious)*
  - [https://futureworks.ac.uk/policies/privacy-policy/?_obid=643add49-a430-4667-bc2a-5f0b22164471](https://www.virustotal.com/gui/url/3ceb07b3f3f0caabe337c5daaae18e3a147a2c4d9081fae4f63c04f4ffd15a8a) *(Verdict: 0/95 malicious)*
  - [https://futureworks.ac.uk/policies/privacy-policy/?_obid=f0f400fa-a4b5-43db-b75e-e65f49e5095a](https://www.virustotal.com/gui/url/45285c0e51ce4b71b206f3db8e9883b72a0af19fbb2e40cfae134c43068a517e) *(Verdict: 0/95 malicious)*
  - [http://futureworks.ac.uk/?_obid=f0f400fa-a4b5-43db-b75e-e65f49e5095a](https://www.virustotal.com/gui/url/3cad4ec1f249bf981d59e8c9f7c616903bcdecc3f143003d1e3b90c8bf5ca9ef) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2025-11-01)*
  - [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) *(Date: 2025-11-01)*
  - [172.67.68.183](https://www.virustotal.com/gui/ip-address/172.67.68.183) *(Date: 2023-04-09)*
  - [104.26.5.176](https://www.virustotal.com/gui/ip-address/104.26.5.176) *(Date: 2023-04-09)*
  - [104.26.4.176](https://www.virustotal.com/gui/ip-address/104.26.4.176) *(Date: 2023-04-09)*
  - [172.67.220.40](https://www.virustotal.com/gui/ip-address/172.67.220.40) *(Date: 2022-12-12)*
  - [104.21.94.56](https://www.virustotal.com/gui/ip-address/104.21.94.56) *(Date: 2022-12-11)*
  - [79.170.40.168](https://www.virustotal.com/gui/ip-address/79.170.40.168) *(Date: 2019-08-15)*
  - [212.67.219.142](https://www.virustotal.com/gui/ip-address/212.67.219.142) *(Date: 2018-07-13)*
- **Subdomains**:
  - [staging.futureworks.ac.uk](https://www.virustotal.com/gui/domain/staging.futureworks.ac.uk)
  - [dev.futureworks.ac.uk](https://www.virustotal.com/gui/domain/dev.futureworks.ac.uk)
  - [media.futureworks.ac.uk](https://www.virustotal.com/gui/domain/media.futureworks.ac.uk)
  - [r2.futureworks.ac.uk](https://www.virustotal.com/gui/domain/r2.futureworks.ac.uk)
  - [gallery.futureworks.ac.uk](https://www.virustotal.com/gui/domain/gallery.futureworks.ac.uk)
  - [mc.futureworks.ac.uk](https://www.virustotal.com/gui/domain/mc.futureworks.ac.uk)
  - [riv.futureworks.ac.uk](https://www.virustotal.com/gui/domain/riv.futureworks.ac.uk)
  - [futureworks.ac.uk](https://www.virustotal.com/gui/domain/futureworks.ac.uk)
  - [control.futureworks.ac.uk](https://www.virustotal.com/gui/domain/control.futureworks.ac.uk)
  - [ftp.futureworks.ac.uk](https://www.virustotal.com/gui/domain/ftp.futureworks.ac.uk)
  - [pop.futureworks.ac.uk](https://www.virustotal.com/gui/domain/pop.futureworks.ac.uk)
  - [imap.futureworks.ac.uk](https://www.virustotal.com/gui/domain/imap.futureworks.ac.uk)
  - [server.futureworks.ac.uk](https://www.virustotal.com/gui/domain/server.futureworks.ac.uk)
  - [ns1.futureworks.ac.uk](https://www.virustotal.com/gui/domain/ns1.futureworks.ac.uk)
  - [mailgw.futureworks.ac.uk](https://www.virustotal.com/gui/domain/mailgw.futureworks.ac.uk)
---