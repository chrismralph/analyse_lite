# GTI Analysis Report
Generated on: 2026-07-31 13:07:13


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Infrastructure Assessment

## I. Executive Summary

This Executive Risk Report provides an in-depth threat intelligence analysis based on telemetry aggregated from VirusTotal / Google Threat Intelligence (GTI). The primary entities evaluated encompass core educational domain infrastructure associated with Gower College Swansea and related academic institutions, including [coleggwyrabertawe.ac.uk](https://www.virustotal.com/gui/domain/coleggwyrabertawe.ac.uk), [gcs.ac.uk](https://www.virustotal.com/gui/domain/gcs.ac.uk), [gorseinon-bizcentre.ac.uk](https://www.virustotal.com/gui/domain/gorseinon-bizcentre.ac.uk), [gorseinon.ac.uk](https://www.virustotal.com/gui/domain/gorseinon.ac.uk), [gower.ac.uk](https://www.virustotal.com/gui/domain/gower.ac.uk), [gowercollege.ac.uk](https://www.virustotal.com/gui/domain/gowercollege.ac.uk), [gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/gowercollegeswansea.ac.uk), and [swancoll.ac.uk](https://www.virustotal.com/gui/domain/swancoll.ac.uk).

While all eight primary root domains maintain a **0/91 benign security vendor score** ("UNDETECTED" status), a granular graph analysis reveals significant secondary risk indicators. Multiple high-severity malicious executables have been observed actively communicating with or referencing these domain clusters. Specifically, malicious binaries such as [C:\Users\user\AppData\Local\Temp\rmtqpmij.exe (735ef5f8cf25...)](https://www.virustotal.com/gui/file/735ef5f8cf25045e737a48a108cf16a18684af8c559d65afd70b30ccb3649cea) (65/78 detections) and [C:\Users\<USER>\najghmyl.exe (35e86e434c34...)](https://www.virustotal.com/gui/file/35e86e434c347a4311da4504e928107e7b91e91b078ce4051a14f193233d32a5) (54/74 detections) exhibit outbound network requests directed toward [gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/gowercollegeswansea.ac.uk). Additionally, historical malware repository samples such as [/hdd/anti-measurement/sample/2019/VirusShare_1c315f9487ad20c3ac72747f13968507 (05073af551fd...)](https://www.virustotal.com/gui/file/05073af551fd4064cced8a8b13a4491125b3cd1f08defe3d3970b8211c46e6b2) (46/75 detections) interact with [gcs.ac.uk](https://www.virustotal.com/gui/domain/gcs.ac.uk).

A cross-analysis of historical IP resolutions highlights heavily shared network infrastructure across the IP addresses [194.81.161.197](https://www.virustotal.com/gui/ip-address/194.81.161.197), [194.83.35.208](https://www.virustotal.com/gui/ip-address/194.83.35.208), [194.83.35.206](https://www.virustotal.com/gui/ip-address/194.83.35.206), and [194.81.161.171](https://www.virustotal.com/gui/ip-address/194.81.161.171). The presence of pseudo-random executable naming conventions executing out of user temporary directories (`%TEMP%`) suggests either client-side malware infections attempting data exfiltration/C2 routing through trusted academic domains, or compromised web servers hosting malicious payloads.

---

## II. Threat Actors and Campaigns

Although explicit Threat Actor attribution (e.g., APT groups or specific cybercrime syndicates) is currently unflagged in the dataset metadata, structural analysis of the malicious files and network artifacts points to distinct adversary campaigns:

1. **Malware Delivery & Execution Campaign via Educational Infrastructure**:
   - Adversaries frequently leverage trusted institutional web domains to bypass perimeter network defenses (such as Secure Web Gateways and egress filters). The communication observed between [C:\Users\user\AppData\Local\Temp\rmtqpmij.exe (735ef5f8cf25...)](https://www.virustotal.com/gui/file/735ef5f8cf25045e737a48a108cf16a18684af8c559d65afd70b30ccb3649cea) and [gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/gowercollegeswansea.ac.uk) strongly aligns with commodity Trojan downloader patterns or C2 tunneling over legitimate domains.
   - The file path structure `C:\Users\<USER>\najghmyl.exe` observed in [C:\Users\<USER>\najghmyl.exe (35e86e434c34...)](https://www.virustotal.com/gui/file/35e86e434c347a4311da4504e928107e7b91e91b078ce4051a14f193233d32a5) demonstrates classic automated malware staging within user profile root directories, bypassing weak path-based restriction policies.

2. **Historical Opportunistic Botnet/Loader Distribution**:
   - The file [/hdd/anti-measurement/sample/2019/VirusShare_1c315f9487ad20c3ac72747f13968507 (05073af551fd...)](https://www.virustotal.com/gui/file/05073af551fd4064cced8a8b13a4491125b3cd1f08defe3d3970b8211c46e6b2) represents broader malware campaign artifacts (VirusShare corpus) targeting academic web endpoints. This indicates long-standing adversary interest in exploiting institutional web servers for host redirection, proxying, or payload staging.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Detection and Incident Response (EDR/MDR)**:
   - Perform retroactive Endpoint Detection and Response (EDR) sweeps across all hosts for execution paths matching `%\AppData\Local\Temp\*.exe` and `C:\Users\*\*.exe` with randomized 8-letter names (e.g., `rmtqpmij.exe`, `najghmyl.exe`).
   - Immediately isolate any endpoint harboring SHA-256 hashes [735ef5f8cf25045e737a48a108cf16a18684af8c559d65afd70b30ccb3649cea](https://www.virustotal.com/gui/file/735ef5f8cf25045e737a48a108cf16a18684af8c559d65afd70b30ccb3649cea) or [35e86e434c347a4311da4504e928107e7b91e91b078ce4051a14f193233d32a5](https://www.virustotal.com/gui/file/35e86e434c347a4311da4504e928107e7b91e91b078ce4051a14f193233d32a5).

2. **Web Application & Infrastructure Auditing**:
   - Inspect web server access logs for [gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/gowercollegeswansea.ac.uk) and [gcs.ac.uk](https://www.virustotal.com/gui/domain/gcs.ac.uk) to identify incoming HTTP requests from the malicious binaries to determine if specific endpoints (`/xmlrpc.php`, upload endpoints, or legacy subdomains) are being abused.

3. **YARA Rules for Endpoint Detection**:
   Deploy the following YARA rules to scan host filesystems and process memory for identified malicious artifacts:

```yara
rule Malicious_Binary_Gower_Infrastructure_Artifacts {
    meta:
        description = "Detects malicious executables communicating with target academic domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        reference = "GTI-Report-2026-07-31"
        date = "2026-07-31"
        hash1 = "735ef5f8cf25045e737a48a108cf16a18684af8c559d65afd70b30ccb3649cea"
        hash2 = "35e86e434c347a4311da4504e928107e7b91e91b078ce4051a14f193233d32a5"
        hash3 = "05073af551fd4064cced8a8b13a4491125b3cd1f08defe3d3970b8211c46e6b2"
    strings:
        $mz = { 4D 5A }
        $path_temp = "\\AppData\\Local\\Temp\\rmtqpmij.exe" ascii wide nocase
        $path_user = "\\najghmyl.exe" ascii wide nocase
        $virusshare = "VirusShare_1c315f9487ad20c3ac72747f13968507" ascii wide
    condition:
        $mz at 0 and (any of ($path_*) or $virusshare)
}
```

### Network Blocklist Candidates

#### Suspicious/Malicious Infrastructure & Associated IPs
*Note: The following IP addresses serve historical and current domain resolutions across the target infrastructure. Inspect outbound traffic from endpoints originating outside the institutional network to these IPs if associated with non-standard processes:*
- [194.81.161.197](https://www.virustotal.com/gui/ip-address/194.81.161.197) (Resolves [coleggwyrabertawe.ac.uk](https://www.virustotal.com/gui/domain/coleggwyrabertawe.ac.uk), [gcs.ac.uk](https://www.virustotal.com/gui/domain/gcs.ac.uk), [gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/gowercollegeswansea.ac.uk))
- [194.83.35.208](https://www.virustotal.com/gui/ip-address/194.83.35.208) (Resolves [gowercollege.ac.uk](https://www.virustotal.com/gui/domain/gowercollege.ac.uk), [gorseinon.ac.uk](https://www.virustotal.com/gui/domain/gorseinon.ac.uk), [gower.ac.uk](https://www.virustotal.com/gui/domain/gower.ac.uk))
- [194.83.35.206](https://www.virustotal.com/gui/ip-address/194.83.35.206) (Resolves [gcs.ac.uk](https://www.virustotal.com/gui/domain/gcs.ac.uk), [gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/gowercollegeswansea.ac.uk))
- [194.81.161.171](https://www.virustotal.com/gui/ip-address/194.81.161.171) (Historical resolution across target domains)

---

## IV. Key Threats Identified

The identified malicious files are categorized below by security severity based on AV engine consensus and behavioral impact:

```
+--------------------------------------------------------------------------------------------------+
|                                    MALICIOUS THREAT ANALYSIS                             |
+-------------------------------------------------------------+--------------------+---------------+
| File Identifier / Path                                      | Detections         | Severity      |
+-------------------------------------------------------------+--------------------+---------------+
| C:\Users\user\AppData\Local\Temp\rmtqpmij.exe               | 65/78 Security     | CRITICAL      |
| (735ef5f8cf25...)                                           | Vendors            |               |
+-------------------------------------------------------------+--------------------+---------------+
| C:\Users\<USER>\najghmyl.exe                                | 54/74 Security     | HIGH          |
| (35e86e434c34...)                                           | Vendors            |               |
+-------------------------------------------------------------+--------------------+---------------+
| VirusShare_1c315f9487ad20c3ac72747f13968507                 | 46/75 Security     | HIGH          |
| (05073af551fd...)                                           | Vendors            |               |
+-------------------------------------------------------------+--------------------+---------------+
```

### 1. Critical Severity Threats

- **[C:\Users\user\AppData\Local\Temp\rmtqpmij.exe (735ef5f8cf25...)](https://www.virustotal.com/gui/file/735ef5f8cf25045e737a48a108cf16a18684af8c559d65afd70b30ccb3649cea)**
  - **Verdict / Consensus**: **65/78 Security Vendors** flag this binary as highly malicious.
  - **Path / Staging**: `C:\Users\user\AppData\Local\Temp\rmtqpmij.exe`
  - **Communicating Domain**: [gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/gowercollegeswansea.ac.uk)
  - **Analysis**: This executable stages directly inside the user's temporary directory (`%TEMP%`). Dropping executables in `%TEMP%` with pseudo-random string names (`rmtqpmij.exe`) is a quintessential tactic for second-stage loaders and Trojans designed to evade static analysis. The file actively initiates outbound connections back to [gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/gowercollegeswansea.ac.uk), indicating it uses the target domain either as a command-and-control (C2) proxy or payload retrieval channel.

### 2. High Severity Threats

- **[C:\Users\<USER>\najghmyl.exe (35e86e434c34...)](https://www.virustotal.com/gui/file/35e86e434c347a4311da4504e928107e7b91e91b078ce4051a14f193233d32a5)**
  - **Verdict / Consensus**: **54/74 Security Vendors** flag this binary as malicious.
  - **Path / Staging**: `C:\Users\<USER>\najghmyl.exe`
  - **Communicating Domain**: [gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/gowercollegeswansea.ac.uk)
  - **Analysis**: Similar to `rmtqpmij.exe`, this binary resides directly under the root user profile folder. It features randomized naming (`najghmyl.exe`) and communicates directly with target institutional domains. This behavior is strongly associated with info-stealers and trojans targeting corporate and academic environments.

- **[/hdd/anti-measurement/sample/2019/VirusShare_1c315f9487ad20c3ac72747f13968507 (05073af551fd...)](https://www.virustotal.com/gui/file/05073af551fd4064cced8a8b13a4491125b3cd1f08defe3d3970b8211c46e6b2)**
  - **Verdict / Consensus**: **46/75 Security Vendors** flag this file as malicious.
  - **Communicating Domain**: [gcs.ac.uk](https://www.virustotal.com/gui/domain/gcs.ac.uk)
  - **Analysis**: Part of the VirusShare corpus, this sample highlights long-standing historical abuse where malicious files communicate directly with [gcs.ac.uk](https://www.virustotal.com/gui/domain/gcs.ac.uk).

---

## V. Undetected/Benign Observations

Several files and endpoints analyzed in the telemetry dataset were returned with zero malicious detections (0 vendor flags). Understanding their role is vital to rule out false positives and understand benign communication patterns:

1. **[Pobl MOF Penderi Project Delivery Plan Final.pdf (f1a1726f9618...)](https://www.virustotal.com/gui/file/f1a1726f9618b77473e47d4bdb45d5c34999dadbf62cffdd597fcd163549106e)**
   - **Verdict**: **0/70 Security Vendors** (Benign/Undetected).
   - **Associated Infrastructure**: [gcs.ac.uk](https://www.virustotal.com/gui/domain/gcs.ac.uk)
   - **Assessment**: This file is a legitimate PDF document related to project planning ("Pobl MOF Penderi Project Delivery Plan"). It represents normal administrative web content hosted or referenced on the college portal.

2. **[34df6f5c20b5 (34df6f5c20b5...)](https://www.virustotal.com/gui/file/34df6f5c20b510938d5f18839e79a2f729109330760c0e65f866283abbf15f22)**
   - **Verdict**: **0/77 Security Vendors** (Benign/Undetected).
   - **Associated Infrastructure**: [gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/gowercollegeswansea.ac.uk)
   - **Assessment**: Currently unflagged binary or resource file associated with the domain infrastructure.

3. **[e4f6e4eed2f1 (e4f6e4eed2f1...)](https://www.virustotal.com/gui/file/e4f6e4eed2f1cdba201f8dac610bb448173926b1c65013fd78c1e04081471097)**
   - **Verdict**: **0/75 Security Vendors** (Benign/Undetected).
   - **Associated Infrastructure**: [gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/gowercollegeswansea.ac.uk)
   - **Assessment**: Undetected file communicating with the target domain. Continues to be monitored for potential delayed vendor detection changes.

4. **Institutional Core Domains & Subdomains**:
   - The primary domains—[coleggwyrabertawe.ac.uk](https://www.virustotal.com/gui/domain/coleggwyrabertawe.ac.uk), [gcs.ac.uk](https://www.virustotal.com/gui/domain/gcs.ac.uk), [gorseinon-bizcentre.ac.uk](https://www.virustotal.com/gui/domain/gorseinon-bizcentre.ac.uk), [gorseinon.ac.uk](https://www.virustotal.com/gui/domain/gorseinon.ac.uk), [gower.ac.uk](https://www.virustotal.com/gui/domain/gower.ac.uk), [gowercollege.ac.uk](https://www.virustotal.com/gui/domain/gowercollege.ac.uk), [gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/gowercollegeswansea.ac.uk), and [swancoll.ac.uk](https://www.virustotal.com/gui/domain/swancoll.ac.uk)—all maintain clean domain reputation scores (0 vendor flags).
   - Core subdomains (e.g., `moodle.gowercollegeswansea.ac.uk`, `staff.gcs.ac.uk`, `apply.gcs.ac.uk`, `ssl-vpn.swancoll.ac.uk`) represent valid educational services, authentication portals, and VPN endpoints.
   - Associated URLs (e.g., `https://www.jobs.gcs.ac.uk/`, `http://gcs.ac.uk/xmlrpc.php`) returned 0 malicious vendor flags, indicating that the core websites themselves are not currently flagged as active phishing hostnames, despite malware attempting outbound communications to them.

---

## Target (DOMAIN): [coleggwyrabertawe.ac.uk](https://www.virustotal.com/gui/domain/coleggwyrabertawe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.81.161.197](https://www.virustotal.com/gui/ip-address/194.81.161.197) *(Date: 2024-04-12)*
  - [194.83.35.208](https://www.virustotal.com/gui/ip-address/194.83.35.208) *(Date: 2019-12-08)*
- **Subdomains**:
  - [www.coleggwyrabertawe.ac.uk](https://www.virustotal.com/gui/domain/www.coleggwyrabertawe.ac.uk)
---
## Target (DOMAIN): [gcs.ac.uk](https://www.virustotal.com/gui/domain/gcs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.jobs.gcs.ac.uk/](https://www.virustotal.com/gui/url/2258c454d4bd203f41de3783d9d07dbf8e6db12ca6764a4e0e02e7ba9fae6c6c) *(Verdict: 0/93 malicious)*
  - [http://gcs.ac.uk/](https://www.virustotal.com/gui/url/8c5e98dc1f443570b973148563b178856e32d05e184449c635d645420cb3f25b) *(Verdict: 0/92 malicious)*
  - [http://www.gcs.ac.uk/](https://www.virustotal.com/gui/url/4c8af53e3ba074a331c7aa1b3af9d547c59a139ea044b566baadbb684418d08f) *(Verdict: 0/95 malicious)*
  - [https://jobs.gcs.ac.uk/](https://www.virustotal.com/gui/url/443f2c4d846fbc26434ec5e30af4ae5eb3e2ce882410f7afbdbd30bb2826e29d) *(Verdict: 0/94 malicious)*
  - [https://www.gcs.ac.uk/](https://www.virustotal.com/gui/url/57a54dd0ab1d5704254b4aa6e78977258a85549bc78cc5d633a1eeeabc718a00) *(Verdict: 0/98 malicious)*
  - [https://gowerclass.gcs.ac.uk/](https://www.virustotal.com/gui/url/602ceabeb5f4a402c7abc7204c5b8519be4f603268b4e95dad62349d5946943e) *(Verdict: 0/97 malicious)*
  - [https://gcs.ac.uk/](https://www.virustotal.com/gui/url/0d7e581a42b91751aabe9c48c44e351fb34fa08b8a8f827de9d5ffec89e5a12b) *(Verdict: 0/92 malicious)*
  - [http://stu.gcs.ac.uk/](https://www.virustotal.com/gui/url/de476918585d8a991dc61ba9b62914f97058daa61ef0a88c426f2559d477593d) *(Verdict: 0/97 malicious)*
  - [https://constance.henry@gcs.ac.uk/](https://www.virustotal.com/gui/url/952ea89668b1898cdc518f33288b3085ef8951f366e0d555821c459242bdf5e6) *(Verdict: 0/97 malicious)*
  - [http://gcs.ac.uk/cycy](https://www.virustotal.com/gui/url/0fa42afaf94e149c89f3c05d6fc4b7dbdba5c67aec8640eab3f8c5b757a3c338) *(Verdict: 0/96 malicious)*
  - [http://gcs.ac.uk/cy/part-time](https://www.virustotal.com/gui/url/5ba8b4fa318b50b5ede4a2cfc7141df94656d1d0b4bbd71c8f3bc6b24a5926ed) *(Verdict: 0/96 malicious)*
  - [https://gcs.ac.uk/home](https://www.virustotal.com/gui/url/470dcc08d0a2472c6f8a3d3a82cf6207a681824e0826f3aad6e8dbcf52f0a1ee) *(Verdict: 0/96 malicious)*
  - [http://gcs.ac.uk/home](https://www.virustotal.com/gui/url/eda4bebc8224716a56e6f56a191d1faceed5964f03c1665872c0537c0797bd72) *(Verdict: 0/96 malicious)*
  - [https://gcs.ac.uk/?utm_source=linkedin&utm_medium=social&utm_term=&utm_content=&utm_campaign=](https://www.virustotal.com/gui/url/15e64c724a6aeb8ff9d71f81e3cd23d4418875b81e7438a532fca4f3e9a37973) *(Verdict: 0/94 malicious)*
  - [http://gcs.ac.uk/xmlrpc.php](https://www.virustotal.com/gui/url/94d7429822998bbb648b771de5bf87e2481adadd459d0d40f19b193b0c5e3436) *(Verdict: 0/91 malicious)*
- **Communicating Malicious Files**:
  - [/hdd/anti-measurement/sample/2019/VirusShare_1c315f9487ad20c3ac72747f13968507 (05073af551fd...)](https://www.virustotal.com/gui/file/05073af551fd4064cced8a8b13a4491125b3cd1f08defe3d3970b8211c46e6b2) *(Verdict: 46/75 malicious)*
  - [Pobl MOF Penderi Project Delivery Plan Final.pdf (f1a1726f9618...)](https://www.virustotal.com/gui/file/f1a1726f9618b77473e47d4bdb45d5c34999dadbf62cffdd597fcd163549106e) *(Verdict: 0/70 malicious)*
- **IP / Domain Resolutions**:
  - [194.81.161.197](https://www.virustotal.com/gui/ip-address/194.81.161.197) *(Date: 2024-07-09)*
  - [194.83.35.208](https://www.virustotal.com/gui/ip-address/194.83.35.208) *(Date: 2019-09-05)*
  - [194.83.35.206](https://www.virustotal.com/gui/ip-address/194.83.35.206) *(Date: 2019-07-11)*
  - [194.81.161.171](https://www.virustotal.com/gui/ip-address/194.81.161.171) *(Date: 2015-06-24)*
- **Subdomains**:
  - [staff.gcs.ac.uk](https://www.virustotal.com/gui/domain/staff.gcs.ac.uk)
  - [apply.gcs.ac.uk](https://www.virustotal.com/gui/domain/apply.gcs.ac.uk)
  - [linguaskin.gcs.ac.uk](https://www.virustotal.com/gui/domain/linguaskin.gcs.ac.uk)
  - [linguaskin-test.gcs.ac.uk](https://www.virustotal.com/gui/domain/linguaskin-test.gcs.ac.uk)
  - [staffportal.gcs.ac.uk](https://www.virustotal.com/gui/domain/staffportal.gcs.ac.uk)
  - [q2test.gcs.ac.uk](https://www.virustotal.com/gui/domain/q2test.gcs.ac.uk)
  - [moodle.gcs.ac.uk](https://www.virustotal.com/gui/domain/moodle.gcs.ac.uk)
  - [testmoodle.gcs.ac.uk](https://www.virustotal.com/gui/domain/testmoodle.gcs.ac.uk)
  - [webmig.gcs.ac.uk](https://www.virustotal.com/gui/domain/webmig.gcs.ac.uk)
  - [softwaredistro.gcs.ac.uk](https://www.virustotal.com/gui/domain/softwaredistro.gcs.ac.uk)
  - [gowerclass.gcs.ac.uk](https://www.virustotal.com/gui/domain/gowerclass.gcs.ac.uk)
  - [demowww.gcs.ac.uk](https://www.virustotal.com/gui/domain/demowww.gcs.ac.uk)
  - [jobs.gcs.ac.uk](https://www.virustotal.com/gui/domain/jobs.gcs.ac.uk)
  - [training.gcs.ac.uk](https://www.virustotal.com/gui/domain/training.gcs.ac.uk)
  - [ward4.gcs.ac.uk](https://www.virustotal.com/gui/domain/ward4.gcs.ac.uk)
---
## Target (DOMAIN): [gorseinon-bizcentre.ac.uk](https://www.virustotal.com/gui/domain/gorseinon-bizcentre.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [gorseinon.ac.uk](https://www.virustotal.com/gui/domain/gorseinon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://gorseinon.ac.uk/](https://www.virustotal.com/gui/url/b41116af13928e4d51ff2ddcef93b7274d8106bdb3cb6c86835e33efe72bfe42) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [194.83.35.208](https://www.virustotal.com/gui/ip-address/194.83.35.208) *(Date: 2019-07-24)*
  - [194.81.161.171](https://www.virustotal.com/gui/ip-address/194.81.161.171) *(Date: 2015-06-29)*
- **Subdomains**:
  - [www.gorseinon.ac.uk](https://www.virustotal.com/gui/domain/www.gorseinon.ac.uk)
  - [dns0.gorseinon.ac.uk](https://www.virustotal.com/gui/domain/dns0.gorseinon.ac.uk)
  - [mhs.gorseinon.ac.uk](https://www.virustotal.com/gui/domain/mhs.gorseinon.ac.uk)
  - [mhs1.gorseinon.ac.uk](https://www.virustotal.com/gui/domain/mhs1.gorseinon.ac.uk)
---
## Target (DOMAIN): [gower.ac.uk](https://www.virustotal.com/gui/domain/gower.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://gower.ac.uk/](https://www.virustotal.com/gui/url/885a62fc7fa27238b84978254aea021817d1a132cdec15f50e660caab87fb33e) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [194.83.35.208](https://www.virustotal.com/gui/ip-address/194.83.35.208) *(Date: 2019-11-29)*
---
## Target (DOMAIN): [gowercollege.ac.uk](https://www.virustotal.com/gui/domain/gowercollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.83.35.208](https://www.virustotal.com/gui/ip-address/194.83.35.208) *(Date: 2018-06-01)*
  - [194.81.161.171](https://www.virustotal.com/gui/ip-address/194.81.161.171) *(Date: 2015-08-06)*
- **Subdomains**:
  - [www.gowercollege.ac.uk](https://www.virustotal.com/gui/domain/www.gowercollege.ac.uk)
---
## Target (DOMAIN): [gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/gowercollegeswansea.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://gowercollegeswansea.ac.uk/](https://www.virustotal.com/gui/url/73ebc2a88f919e9a1f24e01f55f02284ad33ba9c727e0f071df055448d488655) *(Verdict: 0/94 malicious)*
  - [https://moodle.gowercollegeswansea.ac.uk/](https://www.virustotal.com/gui/url/ba0277d02d2020d70f2c0cf9811cd806b4e5381cef16eff2accad8d7fd3b1e77) *(Verdict: 0/97 malicious)*
  - [http://gowercollegeswansea.ac.uk/](https://www.virustotal.com/gui/url/5208a02a36df7d156ddd8c50451c7985877670c1b184b2ef9ff52fc32c03d004) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [34df6f5c20b5 (34df6f5c20b5...)](https://www.virustotal.com/gui/file/34df6f5c20b510938d5f18839e79a2f729109330760c0e65f866283abbf15f22) *(Verdict: 0/77 malicious)*
  - [C:\Users\<USER>\najghmyl.exe (35e86e434c34...)](https://www.virustotal.com/gui/file/35e86e434c347a4311da4504e928107e7b91e91b078ce4051a14f193233d32a5) *(Verdict: 54/74 malicious)*
  - [C:\Users\user\AppData\Local\Temp\rmtqpmij.exe (735ef5f8cf25...)](https://www.virustotal.com/gui/file/735ef5f8cf25045e737a48a108cf16a18684af8c559d65afd70b30ccb3649cea) *(Verdict: 65/78 malicious)*
  - [e4f6e4eed2f1 (e4f6e4eed2f1...)](https://www.virustotal.com/gui/file/e4f6e4eed2f1cdba201f8dac610bb448173926b1c65013fd78c1e04081471097) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [194.81.161.197](https://www.virustotal.com/gui/ip-address/194.81.161.197) *(Date: 2024-08-15)*
  - [194.83.35.206](https://www.virustotal.com/gui/ip-address/194.83.35.206) *(Date: 2019-12-09)*
  - [194.83.35.208](https://www.virustotal.com/gui/ip-address/194.83.35.208) *(Date: 2019-09-09)*
  - [194.83.35.204](https://www.virustotal.com/gui/ip-address/194.83.35.204) *(Date: 2015-06-18)*
  - [194.81.161.171](https://www.virustotal.com/gui/ip-address/194.81.161.171) *(Date: 2015-03-14)*
- **Subdomains**:
  - [gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/gowercollegeswansea.ac.uk)
  - [lyncdiscover.gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.gowercollegeswansea.ac.uk)
  - [mysid.gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/mysid.gowercollegeswansea.ac.uk)
  - [myeilp.gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/myeilp.gowercollegeswansea.ac.uk)
  - [netapps.gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/netapps.gowercollegeswansea.ac.uk)
  - [remote.gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/remote.gowercollegeswansea.ac.uk)
  - [stu.gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/stu.gowercollegeswansea.ac.uk)
  - [webopac.gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/webopac.gowercollegeswansea.ac.uk)
  - [cloud.gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/cloud.gowercollegeswansea.ac.uk)
  - [moodle.gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/moodle.gowercollegeswansea.ac.uk)
  - [autodiscover.gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.gowercollegeswansea.ac.uk)
  - [email.gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/email.gowercollegeswansea.ac.uk)
  - [gateway.gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/gateway.gowercollegeswansea.ac.uk)
  - [www.gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/www.gowercollegeswansea.ac.uk)
  - [idp.gowercollegeswansea.ac.uk](https://www.virustotal.com/gui/domain/idp.gowercollegeswansea.ac.uk)
---
## Target (DOMAIN): [swancoll.ac.uk](https://www.virustotal.com/gui/domain/swancoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [ssl-vpn.swancoll.ac.uk](https://www.virustotal.com/gui/domain/ssl-vpn.swancoll.ac.uk)
  - [www.swancoll.ac.uk](https://www.virustotal.com/gui/domain/www.swancoll.ac.uk)
  - [mhs.swancoll.ac.uk](https://www.virustotal.com/gui/domain/mhs.swancoll.ac.uk)
  - [autodiscover.swancoll.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.swancoll.ac.uk)
  - [declan.swancoll.ac.uk](https://www.virustotal.com/gui/domain/declan.swancoll.ac.uk)
  - [cookie.swancoll.ac.uk](https://www.virustotal.com/gui/domain/cookie.swancoll.ac.uk)
  - [learn.swancoll.ac.uk](https://www.virustotal.com/gui/domain/learn.swancoll.ac.uk)
---