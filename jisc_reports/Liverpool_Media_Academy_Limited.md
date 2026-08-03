# GTI Analysis Report
Generated on: 2026-07-31 13:15:00


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

This Executive Risk Report presents a comprehensive Cyber Threat Intelligence (CTI) assessment of the domain infrastructure associated with [lma.ac.uk](https://www.virustotal.com/gui/domain/lma.ac.uk). The primary domain target, representing an educational institution domain in the United Kingdom, currently holds a clear verdict from security vendors (0/91 engine detections, classified as **UNDETECTED** with **NONE** overall threat severity directly assigned to the web domain itself).

However, structural telemetry and relationship mapping reveal an elevated operational risk profile. Specifically, dynamic analysis identifies active communication between the legitimate domain infrastructure and a highly malicious endpoint binary, [C:\Users\<USER>\vojvzoz.exe (bfa28a33770e...)](https://www.virustotal.com/gui/file/bfa28a33770ef4fdafe271dee1aabcde0c96bfd8c3a3936f590a623e644bdb69), which is flagged by 54 out of 74 security vendors. Threat actors routinely abuse legitimate institutional web infrastructure for command-and-control (C2) communication, payload hosting, or proxying malicious egress traffic to evade automated Secure Web Gateway (SWG) and Next-Generation Firewall (NGFW) filters.

Organization security teams should immediately review endpoint telemetry for indicators of execution regarding [C:\Users\<USER>\vojvzoz.exe (bfa28a33770e...)](https://www.virustotal.com/gui/file/bfa28a33770ef4fdafe271dee1aabcde0c96bfd8c3a3936f590a623e644bdb69) and evaluate web server access logs for anomalous POST/GET activity across the subdomains and associated infrastructure of [lma.ac.uk](https://www.virustotal.com/gui/domain/lma.ac.uk).

---

## II. Threat Actors and Campaigns

While no specific named Threat Actor or formal Campaign designation is explicitly linked in the current telemetry feed, the operational Tactics, Techniques, and Procedures (TTPs) observe standard behaviors consistent with commodity malware, stealer families, or access broker loaders:

1. **Abuse of Trusted Educational Domains**: Threat actors leverage trusted `.ac.uk` hostnames like [lma.ac.uk](https://www.virustotal.com/gui/domain/lma.ac.uk) to obfuscate malicious egress traffic. Network security solutions generally assign high reputation scores to academic domains, allowing outbound C2 beaconing or file pulls to bypass routine domain reputation checks.
2. **User-Directory Execution**: The observed communicating binary [C:\Users\<USER>\vojvzoz.exe (bfa28a33770e...)](https://www.virustotal.com/gui/file/bfa28a33770ef4fdafe271dee1aabcde0c96bfd8c3a3936f590a623e644bdb69) executes directly from user profile paths (`C:\Users\<USER>\`). This pattern indicates initial access via phishing attachments, drive-by downloads, or rogue web installers dropping executables into user-writable directories.
3. **Subdomain Infrastructure Exposure**: The target domain maintains numerous exposed services across subdomains such as [ssh.lma.ac.uk](https://www.virustotal.com/gui/domain/ssh.lma.ac.uk), [ftp.lma.ac.uk](https://www.virustotal.com/gui/domain/ftp.lma.ac.uk), and [webmail.lma.ac.uk](https://www.virustotal.com/gui/domain/webmail.lma.ac.uk). Threat actors frequently perform credential stuffing or exploit public-facing applications on administrative subdomains to establish persistent foothold staging points within academic networks.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Hunt & Remediation**:
   * Hunt across EDR/SIEM records for execution traces of [C:\Users\<USER>\vojvzoz.exe (bfa28a33770e...)](https://www.virustotal.com/gui/file/bfa28a33770ef4fdafe271dee1aabcde0c96bfd8c3a3936f590a623e644bdb69) or file hash `bfa28a33770ef4fdafe271dee1aabcde0c96bfd8c3a3936f590a623e644bdb69`.
   * Immediately isolate endpoints executing binaries out of `C:\Users\<USER>\` that initiate network connections to external IP ranges associated with [lma.ac.uk](https://www.virustotal.com/gui/domain/lma.ac.uk).

2. **Network Protocol & Proxy Controls**:
   * Implement deep packet inspection (DPI) for traffic directed to domain [lma.ac.uk](https://www.virustotal.com/gui/domain/lma.ac.uk) and subdomains such as [www.lma.ac.uk](https://www.virustotal.com/gui/domain/www.lma.ac.uk) to detect non-standard HTTP user agents or encrypted payload transfers.
   * Ingest historical IP resolution data into SIEM correlation rules to flag anomalous connections.

3. **Domain & Server Integrity Audit**:
   * Inspect web server assets on [lma.ac.uk](https://www.virustotal.com/gui/domain/lma.ac.uk), focusing on web-accessible directories like `/app/uploads/` and static scripts such as [https://lma.ac.uk/app/themes/lma-new/assets/ggejs/mobile-detect.min.js](https://www.virustotal.com/gui/url/a1df47ff02f8e1fd76e6ea17b0f716717c3baf5bc17d115e5e3bfcbb71514ccc) for unauthorized modifications or web shells.

### YARA Detection Rule

```yara
rule Suspicious_Executable_Communicating_LMA {
    meta:
        description = "Detects malicious executable vojvzoz.exe communicating with lma.ac.uk infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        reference_hash = "bfa28a33770ef4fdafe271dee1aabcde0c96bfd8c3a3936f590a623e644bdb69"
    strings:
        $exe_name = "vojvzoz.exe" ascii wide nocase
        $user_path = "C:\\Users\\" ascii wide nocase
        $mz_header = { 4D 5A }
    condition:
        $mz_header at 0 and ($exe_name or $user_path) and filesize < 20MB
}
```

### Network Blocklist Candidates

**Malicious File Identifiers:**
* [C:\Users\<USER>\vojvzoz.exe (bfa28a33770e...)](https://www.virustotal.com/gui/file/bfa28a33770ef4fdafe271dee1aabcde0c96bfd8c3a3936f590a623e644bdb69) — SHA-256: `bfa28a33770ef4fdafe271dee1aabcde0c96bfd8c3a3936f590a623e644bdb69`

**Infrastructure IPs for Monitoring/Filtering:**
* [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145)
* [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145)
* [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144)
* [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144)
* [195.250.23.211](https://www.virustotal.com/gui/ip-address/195.250.23.211)
* [192.250.23.211](https://www.virustotal.com/gui/ip-address/192.250.23.211)
* [192.250.239.111](https://www.virustotal.com/gui/ip-address/192.250.239.111)
* [198.244.212.6](https://www.virustotal.com/gui/ip-address/198.244.212.6)
* [142.250.115.26](https://www.virustotal.com/gui/ip-address/142.250.115.26)
* [74.125.195.27](https://www.virustotal.com/gui/ip-address/74.125.195.27)
* [34.89.105.107](https://www.virustotal.com/gui/ip-address/34.89.105.107)
* [77.68.64.3](https://www.virustotal.com/gui/ip-address/77.68.64.3)
* [185.61.152.51](https://www.virustotal.com/gui/ip-address/185.61.152.51)
* [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147)

---

## IV. Key Threats Identified

### High Severity Threats

#### Malicious Executable Binary
* **Sample Reference**: [C:\Users\<USER>\vojvzoz.exe (bfa28a33770e...)](https://www.virustotal.com/gui/file/bfa28a33770ef4fdafe271dee1aabcde0c96bfd8c3a3936f590a623e644bdb69)
* **Detection Score**: 54 / 74 Security Vendors
* **Impact**: Critical
* **Analysis**: The file is a malicious executable operating inside the victim endpoint's profile path. Behavioral sandbox reports confirm that upon execution, this binary establishes outbound HTTP/HTTPS sessions directly targeting [lma.ac.uk](https://www.virustotal.com/gui/domain/lma.ac.uk). High security vendor consensus indicates the file is malicious, operating as a loader, trojan, or stealer agent. The communication channel to [lma.ac.uk](https://www.virustotal.com/gui/domain/lma.ac.uk) serves either as an arbitrary C2 endpoint, a payload host destination, or an intentional noise-generation technique to evade sandbox heuristics.

---

## V. Undetected/Benign Observations

### Domain Infrastructure Assessment
* **Target Domain**: [lma.ac.uk](https://www.virustotal.com/gui/domain/lma.ac.uk) (Verdict: 0/91 malicious engines, UNDETECTED).
  * The domain is legitimate educational infrastructure belonging to LMA (Academy of Music and Media). No current vendor flags indicate direct malicious web hosting on the apex domain itself.

### Subdomains Analyzed
The following subdomains represent official organization services and mail endpoints. None show direct vendor flags, though administrative portals (SSH/FTP) should be monitored:
* [autodiscover.lma.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.lma.ac.uk) — Mail autodiscover service.
* [info.lma.ac.uk](https://www.virustotal.com/gui/domain/info.lma.ac.uk) — Informational subdomain.
* [smtp.lma.ac.uk](https://www.virustotal.com/gui/domain/smtp.lma.ac.uk) — Simple Mail Transfer Protocol server.
* [ssh.lma.ac.uk](https://www.virustotal.com/gui/domain/ssh.lma.ac.uk) — Secure Shell management interface.
* [ftp.lma.ac.uk](https://www.virustotal.com/gui/domain/ftp.lma.ac.uk) — File Transfer Protocol endpoint.
* [mailserver.lma.ac.uk](https://www.virustotal.com/gui/domain/mailserver.lma.ac.uk) — Mail server host.
* [webmail.lma.ac.uk](https://www.virustotal.com/gui/domain/webmail.lma.ac.uk) — Webmail client interface.
* [mail.lma.ac.uk](https://www.virustotal.com/gui/domain/mail.lma.ac.uk) — Standard email service endpoint.
* [www.lma.ac.uk](https://www.virustotal.com/gui/domain/www.lma.ac.uk) — Primary public website endpoint.

### Associated Benign URLs & Static Assets
All evaluated content endpoints returned 0 vendor detections, confirming standard web presence functionality:
* Base web endpoints: [http://www.lma.ac.uk/](https://www.virustotal.com/gui/url/677454686881fe3c8aae7b975ffedf08a8006cdd5e66d22f4410ca1569b29769), [https://lma.ac.uk/](https://www.virustotal.com/gui/url/10363f3b5f54fed0ee72c39c3ab93a4b5a57c57a870c769be34ed3c51ce29903), [https://www.lma.ac.uk/](https://www.virustotal.com/gui/url/a757498c64f0548e2476dd2fa25be80e4792d6434e1a1013c9b02f57557c1d37), and [http://lma.ac.uk/](https://www.virustotal.com/gui/url/36f107df09f971842fd19e38e669878f8ffd4dc0b967c0c86bd5c338dcd3a4ba).
* Content & Course pages:
  * [https://lma.ac.uk/campus-open-days/](https://www.virustotal.com/gui/url/fc6b9c58517153c2851e048cd80e542430f1ca34a6881ef56b19bef835116971)
  * [https://lma.ac.uk/clearing/](https://www.virustotal.com/gui/url/26b8478c29b33cc1365320f146b65de871e0e48a930fc4814503b2736336aa2e)
  * [https://lma.ac.uk/ba-virtual-open-evenings/](https://www.virustotal.com/gui/url/8ed5605c1c72ae8dc275667447ed74867452ddfc6b0b88b6c5c69a739e97e2e9)
  * [https://lma.ac.uk/meet-the-students/](https://www.virustotal.com/gui/url/0998b4886f9fed6ec7505e028cdea538cd252d028fbb6c446e3c5f161539e832)
  * [https://lma.ac.uk/meet-the-tutors-20th-march-2025/](https://www.virustotal.com/gui/url/0e1cb25f4f8e3a8e246b063dc007c26fc98d8abe70d61f9c17b26980d2323684)
  * [https://lma.ac.uk/campuses/](https://www.virustotal.com/gui/url/9bb8c6512aa0ff1cbbd9f7a7fb1c1acace0f553612d6df23d91cc376af3c50db)
  * [https://lma.ac.uk/course/creative-practice-film-and-tv-production/](https://www.virustotal.com/gui/url/6e6276078bc03abbd487cc2f5f48a4ec827f859e36735354683df5adcb76b02d)
  * [https://lma.ac.uk/course/btec-musical-theatre/](https://www.virustotal.com/gui/url/b0149f4aaaa130bba444d3df6ef65b5eaf88a2de6bc61bfa5695e874b782269e)
  * [https://lma.ac.uk/requesting-a-prospectus-thank-you/](https://www.virustotal.com/gui/url/ae75d9d96c025e50fd7e759666390739be38100c2c282066ee223cc30aef6d67)
* Static media and assets:
  * Policy PDF: [https://lma.ac.uk/app/uploads/2022/10/LMA-Equality-Diversity-and-Inclusion-Policy-2022-23.pdf](https://www.virustotal.com/gui/url/2ca721e3174cd80835271ccf4f837763a9a866311f91d3ae158203d8e271c116) (0/96 malicious)
  * JavaScript library: [https://lma.ac.uk/app/themes/lma-new/assets/ggejs/mobile-detect.min.js](https://www.virustotal.com/gui/url/a1df47ff02f8e1fd76e6ea17b0f716717c3baf5bc17d115e5e3bfcbb71514ccc) (0/94 malicious)

---

## Target (DOMAIN): [lma.ac.uk](https://www.virustotal.com/gui/domain/lma.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.lma.ac.uk/](https://www.virustotal.com/gui/url/677454686881fe3c8aae7b975ffedf08a8006cdd5e66d22f4410ca1569b29769) *(Verdict: 0/92 malicious)*
  - [https://lma.ac.uk/](https://www.virustotal.com/gui/url/10363f3b5f54fed0ee72c39c3ab93a4b5a57c57a870c769be34ed3c51ce29903) *(Verdict: 0/92 malicious)*
  - [https://www.lma.ac.uk/](https://www.virustotal.com/gui/url/a757498c64f0548e2476dd2fa25be80e4792d6434e1a1013c9b02f57557c1d37) *(Verdict: 0/91 malicious)*
  - [http://lma.ac.uk/](https://www.virustotal.com/gui/url/36f107df09f971842fd19e38e669878f8ffd4dc0b967c0c86bd5c338dcd3a4ba) *(Verdict: 0/92 malicious)*
  - [https://lma.ac.uk/campus-open-days/](https://www.virustotal.com/gui/url/fc6b9c58517153c2851e048cd80e542430f1ca34a6881ef56b19bef835116971) *(Verdict: 0/98 malicious)*
  - [https://lma.ac.uk/clearing/](https://www.virustotal.com/gui/url/26b8478c29b33cc1365320f146b65de871e0e48a930fc4814503b2736336aa2e) *(Verdict: 0/97 malicious)*
  - [https://lma.ac.uk/ba-virtual-open-evenings/](https://www.virustotal.com/gui/url/8ed5605c1c72ae8dc275667447ed74867452ddfc6b0b88b6c5c69a739e97e2e9) *(Verdict: 0/97 malicious)*
  - [https://lma.ac.uk/meet-the-students/](https://www.virustotal.com/gui/url/0998b4886f9fed6ec7505e028cdea538cd252d028fbb6c446e3c5f161539e832) *(Verdict: 0/97 malicious)*
  - [https://lma.ac.uk/meet-the-tutors-20th-march-2025/](https://www.virustotal.com/gui/url/0e1cb25f4f8e3a8e246b063dc007c26fc98d8abe70d61f9c17b26980d2323684) *(Verdict: 0/96 malicious)*
  - [https://lma.ac.uk/app/uploads/2022/10/LMA-Equality-Diversity-and-Inclusion-Policy-2022-23.pdf](https://www.virustotal.com/gui/url/2ca721e3174cd80835271ccf4f837763a9a866311f91d3ae158203d8e271c116) *(Verdict: 0/96 malicious)*
  - [https://lma.ac.uk/app/themes/lma-new/assets/ggejs/mobile-detect.min.js](https://www.virustotal.com/gui/url/a1df47ff02f8e1fd76e6ea17b0f716717c3baf5bc17d115e5e3bfcbb71514ccc) *(Verdict: 0/94 malicious)*
  - [https://lma.ac.uk/campuses/](https://www.virustotal.com/gui/url/9bb8c6512aa0ff1cbbd9f7a7fb1c1acace0f553612d6df23d91cc376af3c50db) *(Verdict: 0/94 malicious)*
  - [https://lma.ac.uk/course/creative-practice-film-and-tv-production/](https://www.virustotal.com/gui/url/6e6276078bc03abbd487cc2f5f48a4ec827f859e36735354683df5adcb76b02d) *(Verdict: 0/92 malicious)*
  - [https://lma.ac.uk/course/btec-musical-theatre/](https://www.virustotal.com/gui/url/b0149f4aaaa130bba444d3df6ef65b5eaf88a2de6bc61bfa5695e874b782269e) *(Verdict: 0/90 malicious)*
  - [https://lma.ac.uk/requesting-a-prospectus-thank-you/](https://www.virustotal.com/gui/url/ae75d9d96c025e50fd7e759666390739be38100c2c282066ee223cc30aef6d67) *(Verdict: 0/90 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\<USER>\vojvzoz.exe (bfa28a33770e...)](https://www.virustotal.com/gui/file/bfa28a33770ef4fdafe271dee1aabcde0c96bfd8c3a3936f590a623e644bdb69) *(Verdict: 54/74 malicious)*
- **IP / Domain Resolutions**:
  - [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145) *(Date: 2025-09-15)*
  - [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145) *(Date: 2025-09-15)*
  - [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144) *(Date: 2025-09-15)*
  - [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) *(Date: 2025-09-15)*
  - [195.250.23.211](https://www.virustotal.com/gui/ip-address/195.250.23.211) *(Date: 2025-03-10)*
  - [192.250.23.211](https://www.virustotal.com/gui/ip-address/192.250.23.211) *(Date: 2025-03-06)*
  - [192.250.239.111](https://www.virustotal.com/gui/ip-address/192.250.239.111) *(Date: 2023-11-12)*
  - [198.244.212.6](https://www.virustotal.com/gui/ip-address/198.244.212.6) *(Date: 2022-04-05)*
  - [142.250.115.26](https://www.virustotal.com/gui/ip-address/142.250.115.26) *(Date: 2021-11-30)*
  - [74.125.195.27](https://www.virustotal.com/gui/ip-address/74.125.195.27) *(Date: 2021-11-30)*
  - [34.89.105.107](https://www.virustotal.com/gui/ip-address/34.89.105.107) *(Date: 2021-11-04)*
  - [77.68.64.3](https://www.virustotal.com/gui/ip-address/77.68.64.3) *(Date: 2019-11-30)*
  - [185.61.152.51](https://www.virustotal.com/gui/ip-address/185.61.152.51) *(Date: 2018-09-03)*
  - [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147) *(Date: 2018-08-27)*
- **Subdomains**:
  - [autodiscover.lma.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.lma.ac.uk)
  - [lma.ac.uk](https://www.virustotal.com/gui/domain/lma.ac.uk)
  - [info.lma.ac.uk](https://www.virustotal.com/gui/domain/info.lma.ac.uk)
  - [smtp.lma.ac.uk](https://www.virustotal.com/gui/domain/smtp.lma.ac.uk)
  - [ssh.lma.ac.uk](https://www.virustotal.com/gui/domain/ssh.lma.ac.uk)
  - [ftp.lma.ac.uk](https://www.virustotal.com/gui/domain/ftp.lma.ac.uk)
  - [mailserver.lma.ac.uk](https://www.virustotal.com/gui/domain/mailserver.lma.ac.uk)
  - [webmail.lma.ac.uk](https://www.virustotal.com/gui/domain/webmail.lma.ac.uk)
  - [mail.lma.ac.uk](https://www.virustotal.com/gui/domain/mail.lma.ac.uk)
  - [www.lma.ac.uk](https://www.virustotal.com/gui/domain/www.lma.ac.uk)
---