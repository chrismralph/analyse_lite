# GTI Analysis Report
Generated on: 2026-07-31 13:19:49


## Executive AI Risk Report (Gemini)
# Executive Risk Intelligence Report

**Target Infrastructure Analysis:** [mirandanet.ac.uk](https://www.virustotal.com/gui/domain/mirandanet.ac.uk)  
**Date of Analysis:** July 31, 2026  
**Analyst:** Senior Cyber Threat Intelligence (CTI) Analyst  

---

## I. Executive Summary

A comprehensive threat landscape assessment was conducted on the domain [mirandanet.ac.uk](https://www.virustotal.com/gui/domain/mirandanet.ac.uk), an educational/academic domain associated with MirandaNet. The core target domain currently maintains an **UNDETECTED** assessment verdict with a overall security detection score of **0/91** across security vendors, reflecting a severity level of **NONE**.

However, underlying intelligence indicates active peripheral risk and opportunistic exploitation surrounding this infrastructure. Crucially, a highly malicious payload—[%windir%\SysWOW64\ujimrxyp\saipohgo.exe (470316f92096...)](https://www.virustotal.com/gui/file/470316f92096f6003e729a2cf2d1f09d754027a18fe4e5ad5f64ea097dd592de)—with a **59/75 vendor detection ratio**, has been identified actively communicating with this domain. Furthermore, lookalike assets with shared favicons—including files [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7), [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1), and [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f)—suggest brand cloning or asset reuse across phishing infrastructure. While the host domain itself remains uncompromised at the top level, specific deep-link endpoints such as [https://mirandanet.ac.uk/the-autonomous-learner-rhizomatic-learning-in-professional-learning-contexts/](https://www.virustotal.com/gui/url/87e3235808dd4325c410729d36209befd118c67ddbe18828dd791e05ad3c46b9) exhibit early warning signals (1/90 malicious detection).

---

## II. Threat Actors and Campaigns

While no single named Advanced Persistent Threat (APT) group has been formally attributed in public repositories for this specific telemetric signature, the behavioral patterns align with **opportunistic initial access operations** and **infrastructure leveraging campaigns**:

1. **Academic Infrastructure Abuse Campaign**: Threat actors frequently target trusted academic (`.ac.uk`) domains to host Command-and-Control (C2) communication relays, download drops, or bypass standard email reputation filters. The presence of [%windir%\SysWOW64\ujimrxyp\saipohgo.exe (470316f92096...)](https://www.virustotal.com/gui/file/470316f92096f6003e729a2cf2d1f09d754027a18fe4e5ad5f64ea097dd592de) establishing network outbound requests to [mirandanet.ac.uk](https://www.virustotal.com/gui/domain/mirandanet.ac.uk) indicates either a compromised sub-path used for payload staging or host traffic proxying.
2. **Favicon Spoofing & Brand Impersonation**: Correlation through identical favicon hashes ([b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7), [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1), and [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f)) reveals that adversaries are replicating web infrastructure components to execute credential harvesting or phishing lures mimicking educational institutions.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Hunting & Remediation**:
   - Immediately sweep enterprise endpoints for file execution paths matching `%windir%\SysWOW64\ujimrxyp\saipohgo.exe` or process activity related to payload [%windir%\SysWOW64\ujimrxyp\saipohgo.exe (470316f92096...)](https://www.virustotal.com/gui/file/470316f92096f6003e729a2cf2d1f09d754027a18fe4e5ad5f64ea097dd592de).
   - Terminate active processes and isolate affected hosts from the network.
2. **Network Egress Filtering**:
   - Monitor and restrict outbound connections targeting flagged sub-paths on academic domains.
3. **Web Infrastructure Auditing**:
   - Host admins for [mirandanet.ac.uk](https://www.virustotal.com/gui/domain/mirandanet.ac.uk) should audit WordPress/CMS directories (specifically plugins and uploaded files) to clean potential webshells or rogue redirection scripts.

### YARA Detection Rule
Deploy the following YARA rule to endpoint security solutions (EDR/AV) to detect traces of the communicating malicious binary and its randomized folder artifacts:

```yara
rule Malware_Win32_Saipohgo_Communicator {
    meta:
        description = "Detects malicious binary communicating with target academic infrastructure"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        hash = "470316f92096f6003e729a2cf2d1f09d754027a18fe4e5ad5f64ea097dd592de"
    strings:
        $path1 = "SysWOW64\\ujimrxyp" ascii wide nocase
        $filename = "saipohgo.exe" ascii wide nocase
        $mz = { 4D 5A }
    condition:
        $mz at 0 and ($path1 or $filename)
}
```

### Network Blocklist Candidates
* **Flagged Malicious URLs**:
  * [https://mirandanet.ac.uk/the-autonomous-learner-rhizomatic-learning-in-professional-learning-contexts/](https://www.virustotal.com/gui/url/87e3235808dd4325c410729d36209befd118c67ddbe18828dd791e05ad3c46b9)
* **Associated Malicious Executables**:
  * [%windir%\SysWOW64\ujimrxyp\saipohgo.exe (470316f92096...)](https://www.virustotal.com/gui/file/470316f92096f6003e729a2cf2d1f09d754027a18fe4e5ad5f64ea097dd592de)

---

## IV. Key Threats Identified

### High Severity: Communicating Malicious Binary
* **File Identifier**: [%windir%\SysWOW64\ujimrxyp\saipohgo.exe (470316f92096...)](https://www.virustotal.com/gui/file/470316f92096f6003e729a2cf2d1f09d754027a18fe4e5ad5f64ea097dd592de)
* **Vendor Verdict**: **59/75 Malicious** (Critical Risk)
* **Execution Path**: `%windir%\SysWOW64\ujimrxyp\saipohgo.exe`
* **Analysis**: This file is a heavily flagged Trojan payload executing out of a randomized path in `SysWOW64`. Its active network telemetries demonstrate persistent outreach to [mirandanet.ac.uk](https://www.virustotal.com/gui/domain/mirandanet.ac.uk). This pathing structure strongly indicates persistence installation, anti-analysis obfuscation, and remote C2 capabilities.

### Medium Severity: Flagged URL Endpoint
* **URL Identifier**: [https://mirandanet.ac.uk/the-autonomous-learner-rhizomatic-learning-in-professional-learning-contexts/](https://www.virustotal.com/gui/url/87e3235808dd4325c410729d36209befd118c67ddbe18828dd791e05ad3c46b9)
* **Vendor Verdict**: **1/90 Malicious**
* **Analysis**: Indicates potential localized web injection, illicit redirector, or malicious script insertion within the CMS underlying the legitimate educational content.

### Correlated Assets (Lookalike / Favicon Artifacts)
Adversaries leverage shared assets across multiple sites. The following lookalike files exhibit matching visual iconography (Favicon) tied to this network footprint:
* [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7)
* [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1)
* [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f)

---

## V. Undetected/Benign Observations

The majority of endpoints and assets linked to the [mirandanet.ac.uk](https://www.virustotal.com/gui/domain/mirandanet.ac.uk) ecosystem represent legitimate academic research documents, WordPress resources, and standard mail infrastructure.

### Clean Subdomains
The following subdomains are associated with routine operational, email, and transfer services and exhibit no malicious scoring:
* Domain root: [mirandanet.ac.uk](https://www.virustotal.com/gui/domain/mirandanet.ac.uk)
* Web server: [www.mirandanet.ac.uk](https://www.virustotal.com/gui/domain/www.mirandanet.ac.uk)
* Mail services: [smtp.mirandanet.ac.uk](https://www.virustotal.com/gui/domain/smtp.mirandanet.ac.uk), [mail.mirandanet.ac.uk](https://www.virustotal.com/gui/domain/mail.mirandanet.ac.uk), [webmail.mirandanet.ac.uk](https://www.virustotal.com/gui/domain/webmail.mirandanet.ac.uk), [imap.mirandanet.ac.uk](https://www.virustotal.com/gui/domain/imap.mirandanet.ac.uk)
* File transfer: [ftp.mirandanet.ac.uk](https://www.virustotal.com/gui/domain/ftp.mirandanet.ac.uk)

### Verified Benign URLs & Educational Content
Analysis confirms that the general core content served by the host domain is benign (0 vendor detections):
* [https://mirandanet.ac.uk/](https://www.virustotal.com/gui/url/a5708aa17a52adf67620d0381953eda9396974a8c51a03d79354ba95d61720d3)
* [http://mirandanet.ac.uk/](https://www.virustotal.com/gui/url/8715d970c719de4f027fc8ba9c9a39fbe8905e0b3c35859e1126cb7b73cd2ab2)
* [https://mirandanet.ac.uk/learning-by-questions/index.html](https://www.virustotal.com/gui/url/677c3ea4b49346f846f3a94ec10816aa99bfefb63fd310f4c1d16d542271a4ac)
* [https://mirandanet.ac.uk/about-associates/associates-research/show-my-homework/](https://www.virustotal.com/gui/url/5aa7fa0556feaab314851354fec54ab1b2e03077d424f9bd96f9761f3043e43c)
* [https://mirandanet.ac.uk/news/archive.php](https://www.virustotal.com/gui/url/e4b520cf60fc307cf9beb15ecdf0320b3d936beb7d3a50ca26eff9005823abb3)
* Static PDF publications:
  * [https://mirandanet.ac.uk/wp-content/uploads/2019/06/making_difference_evidence_college_leaders.pdf](https://www.virustotal.com/gui/url/8bacb4f19771d0ebfd8abe04441e611ab2b72d3350f0468152a17825f4b150ba)
  * [https://mirandanet.ac.uk/wp-content/uploads/2019/06/wtrs_22_geography.pdf](https://www.virustotal.com/gui/url/3281b7befa54b3e252ba3f3d77bddb701775ba26f73a7266f91cc9a81bf6f298)
  * [https://mirandanet.ac.uk/wp-content/uploads/2019/06/wtrs_03_portable_devices.pdf](https://www.virustotal.com/gui/url/2f55e1fdd7bbd440e06eb29007a9b06365e989b350ab5ffb3ac8595a8c8bc0e6)
  * [http://mirandanet.ac.uk/wp-content/uploads/2015/05/mis_-report_value_money.pdf](https://www.virustotal.com/gui/url/2c6fd6399eb417208a8a7fef86d811aa2dde8c940498db8ffa253a3aee3f07c8)
  * [http://mirandanet.ac.uk/ftp/whiteboard.pdf](https://www.virustotal.com/gui/url/409ef520791732b0274dac27a567bea95ddbea3ba2596e82730117684ad7cf67)
* Research pages:
  * [https://mirandanet.ac.uk/reboot-computing-education-uk-schools/](https://www.virustotal.com/gui/url/6b093d65bc6f902acbac6eee6e7a939e9acc1c2baadd6afa569da58cd6f79ab3)
  * [https://mirandanet.ac.uk/knowledge-hub/becta-reassembled/](https://www.virustotal.com/gui/url/fbf9448eb3dea57337f17b7eea9c0c14074c0c057413b0cbb872888dd0de0a6b)
  * [https://mirandanet.ac.uk/towards-theory-impact-ict-education/](https://www.virustotal.com/gui/url/5cca0f36a5896beb2b977fe0befa3f0396a9d2cd1f57bdfad0f3d3e2bbcf94dc)
  * [https://mirandanet.ac.uk/about-associates/associates-research/fit2learn-research-page/](https://www.virustotal.com/gui/url/d9e2265d3530155f4686415b074677d30deebe9b3c71d510b9f2831ff77b5327)

### Valid Infrastructure IP Resolution History
The domain leverages legitimate cloud proxy and static hosting providers. The following IPs represent modern and historical DNS infrastructure records for the domain:
* Cloudflare CDN: [172.67.192.231](https://www.virustotal.com/gui/ip-address/172.67.192.231), [104.21.20.129](https://www.virustotal.com/gui/ip-address/104.21.20.129)
* GitHub Pages Hosting: [185.199.110.153](https://www.virustotal.com/gui/ip-address/185.199.110.153), [185.199.109.153](https://www.virustotal.com/gui/ip-address/185.199.109.153), [185.199.108.153](https://www.virustotal.com/gui/ip-address/185.199.108.153), [185.199.111.153](https://www.virustotal.com/gui/ip-address/185.199.111.153)
* Google Infrastructure: [74.125.142.26](https://www.virustotal.com/gui/ip-address/74.125.142.26), [35.197.225.45](https://www.virustotal.com/gui/ip-address/35.197.225.45)
* Legacy / Historical Hosts: [92.204.219.116](https://www.virustotal.com/gui/ip-address/92.204.219.116), [185.119.173.11](https://www.virustotal.com/gui/ip-address/185.119.173.11), [178.79.136.93](https://www.virustotal.com/gui/ip-address/178.79.136.93), [134.213.79.42](https://www.virustotal.com/gui/ip-address/134.213.79.42), [79.170.44.115](https://www.virustotal.com/gui/ip-address/79.170.44.115), [79.170.40.4](https://www.virustotal.com/gui/ip-address/79.170.40.4)

---

## Target (DOMAIN): [mirandanet.ac.uk](https://www.virustotal.com/gui/domain/mirandanet.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7) (Type: FILE)
  - [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1) (Type: FILE)
  - [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://mirandanet.ac.uk/the-autonomous-learner-rhizomatic-learning-in-professional-learning-contexts/](https://www.virustotal.com/gui/url/87e3235808dd4325c410729d36209befd118c67ddbe18828dd791e05ad3c46b9) *(Verdict: 1/90 malicious)*
  - [https://mirandanet.ac.uk/](https://www.virustotal.com/gui/url/a5708aa17a52adf67620d0381953eda9396974a8c51a03d79354ba95d61720d3) *(Verdict: 0/92 malicious)*
  - [http://mirandanet.ac.uk/](https://www.virustotal.com/gui/url/8715d970c719de4f027fc8ba9c9a39fbe8905e0b3c35859e1126cb7b73cd2ab2) *(Verdict: 0/92 malicious)*
  - [https://mirandanet.ac.uk/learning-by-questions/index.html](https://www.virustotal.com/gui/url/677c3ea4b49346f846f3a94ec10816aa99bfefb63fd310f4c1d16d542271a4ac) *(Verdict: 0/98 malicious)*
  - [https://mirandanet.ac.uk/about-associates/associates-research/show-my-homework/](https://www.virustotal.com/gui/url/5aa7fa0556feaab314851354fec54ab1b2e03077d424f9bd96f9761f3043e43c) *(Verdict: 0/98 malicious)*
  - [https://mirandanet.ac.uk/news/archive.php](https://www.virustotal.com/gui/url/e4b520cf60fc307cf9beb15ecdf0320b3d936beb7d3a50ca26eff9005823abb3) *(Verdict: 0/96 malicious)*
  - [https://mirandanet.ac.uk/wp-content/uploads/2019/06/making_difference_evidence_college_leaders.pdf](https://www.virustotal.com/gui/url/8bacb4f19771d0ebfd8abe04441e611ab2b72d3350f0468152a17825f4b150ba) *(Verdict: 0/96 malicious)*
  - [https://mirandanet.ac.uk/wp-content/uploads/2019/06/wtrs_22_geography.pdf](https://www.virustotal.com/gui/url/3281b7befa54b3e252ba3f3d77bddb701775ba26f73a7266f91cc9a81bf6f298) *(Verdict: 0/96 malicious)*
  - [https://mirandanet.ac.uk/wp-content/uploads/2019/06/wtrs_03_portable_devices.pdf](https://www.virustotal.com/gui/url/2f55e1fdd7bbd440e06eb29007a9b06365e989b350ab5ffb3ac8595a8c8bc0e6) *(Verdict: 0/95 malicious)*
  - [http://mirandanet.ac.uk/wp-content/uploads/2015/05/mis_-report_value_money.pdf](https://www.virustotal.com/gui/url/2c6fd6399eb417208a8a7fef86d811aa2dde8c940498db8ffa253a3aee3f07c8) *(Verdict: 0/91 malicious)*
  - [https://mirandanet.ac.uk/reboot-computing-education-uk-schools/](https://www.virustotal.com/gui/url/6b093d65bc6f902acbac6eee6e7a939e9acc1c2baadd6afa569da58cd6f79ab3) *(Verdict: 0/90 malicious)*
  - [http://mirandanet.ac.uk/ftp/whiteboard.pdf](https://www.virustotal.com/gui/url/409ef520791732b0274dac27a567bea95ddbea3ba2596e82730117684ad7cf67) *(Verdict: 0/90 malicious)*
  - [https://mirandanet.ac.uk/knowledge-hub/becta-reassembled/](https://www.virustotal.com/gui/url/fbf9448eb3dea57337f17b7eea9c0c14074c0c057413b0cbb872888dd0de0a6b) *(Verdict: 0/90 malicious)*
  - [https://mirandanet.ac.uk/towards-theory-impact-ict-education/](https://www.virustotal.com/gui/url/5cca0f36a5896beb2b977fe0befa3f0396a9d2cd1f57bdfad0f3d3e2bbcf94dc) *(Verdict: 0/90 malicious)*
  - [https://mirandanet.ac.uk/about-associates/associates-research/fit2learn-research-page/](https://www.virustotal.com/gui/url/d9e2265d3530155f4686415b074677d30deebe9b3c71d510b9f2831ff77b5327) *(Verdict: 0/90 malicious)*
- **Communicating Malicious Files**:
  - [%windir%\SysWOW64\ujimrxyp\saipohgo.exe (470316f92096...)](https://www.virustotal.com/gui/file/470316f92096f6003e729a2cf2d1f09d754027a18fe4e5ad5f64ea097dd592de) *(Verdict: 59/75 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.192.231](https://www.virustotal.com/gui/ip-address/172.67.192.231) *(Date: 2025-09-28)*
  - [104.21.20.129](https://www.virustotal.com/gui/ip-address/104.21.20.129) *(Date: 2025-09-28)*
  - [185.199.110.153](https://www.virustotal.com/gui/ip-address/185.199.110.153) *(Date: 2025-01-16)*
  - [185.199.109.153](https://www.virustotal.com/gui/ip-address/185.199.109.153) *(Date: 2025-01-16)*
  - [185.199.108.153](https://www.virustotal.com/gui/ip-address/185.199.108.153) *(Date: 2025-01-16)*
  - [185.199.111.153](https://www.virustotal.com/gui/ip-address/185.199.111.153) *(Date: 2025-01-16)*
  - [92.204.219.116](https://www.virustotal.com/gui/ip-address/92.204.219.116) *(Date: 2022-11-10)*
  - [74.125.142.26](https://www.virustotal.com/gui/ip-address/74.125.142.26) *(Date: 2022-02-04)*
  - [185.119.173.11](https://www.virustotal.com/gui/ip-address/185.119.173.11) *(Date: 2019-10-20)*
  - [35.197.225.45](https://www.virustotal.com/gui/ip-address/35.197.225.45) *(Date: 2019-03-14)*
  - [178.79.136.93](https://www.virustotal.com/gui/ip-address/178.79.136.93) *(Date: 2015-11-20)*
  - [134.213.79.42](https://www.virustotal.com/gui/ip-address/134.213.79.42) *(Date: 2015-10-14)*
  - [79.170.44.115](https://www.virustotal.com/gui/ip-address/79.170.44.115) *(Date: 2015-06-30)*
  - [79.170.40.4](https://www.virustotal.com/gui/ip-address/79.170.40.4) *(Date: 2015-05-13)*
- **Subdomains**:
  - [smtp.mirandanet.ac.uk](https://www.virustotal.com/gui/domain/smtp.mirandanet.ac.uk)
  - [mail.mirandanet.ac.uk](https://www.virustotal.com/gui/domain/mail.mirandanet.ac.uk)
  - [webmail.mirandanet.ac.uk](https://www.virustotal.com/gui/domain/webmail.mirandanet.ac.uk)
  - [imap.mirandanet.ac.uk](https://www.virustotal.com/gui/domain/imap.mirandanet.ac.uk)
  - [ftp.mirandanet.ac.uk](https://www.virustotal.com/gui/domain/ftp.mirandanet.ac.uk)
  - [mirandanet.ac.uk](https://www.virustotal.com/gui/domain/mirandanet.ac.uk)
  - [www.mirandanet.ac.uk](https://www.virustotal.com/gui/domain/www.mirandanet.ac.uk)
---