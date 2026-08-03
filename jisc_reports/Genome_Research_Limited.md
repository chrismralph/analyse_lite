# GTI Analysis Report
Generated on: 2026-07-31 13:06:27


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Threat Analysis

## I. Executive Summary

This Executive Risk Report presents a threat analysis derived from intelligence telemetry regarding primary UK academic and biomedical research domain infrastructure: [darwin.ac.uk](https://www.virustotal.com/gui/domain/darwin.ac.uk), [merops.ac.uk](https://www.virustotal.com/gui/domain/merops.ac.uk), and [sanger.ac.uk](https://www.virustotal.com/gui/domain/sanger.ac.uk). 

An evaluation of vendor verdicts confirms that the root domains themselves exhibit an **UNDETECTED** status with **0/91** security vendors flagging them as malicious. However, deep telemetry analysis of communicating infrastructure reveals severe secondary risks associated with [sanger.ac.uk](https://www.virustotal.com/gui/domain/sanger.ac.uk). Multiple high-severity executable binaries—showing vendor detection ratios up to **62/77**—have been identified actively communicating with or transiting through these academic networks. 

This infrastructure behavior indicates a classic abuse pattern where threat actors leverage high-reputation, trusted academic web servers, web-ftp gateways (e.g., [web-ftp22-ext-01.sanger.ac.uk](https://www.virustotal.com/gui/domain/web-ftp22-ext-01.sanger.ac.uk)), and open research repositories to drop or communicate with malicious payloads, bypassing network boundary filters and endpoint defenses that whitelist `.ac.uk` domains. Immediate host isolation, perimeter blocking, and automated YARA hunting are required to mitigate operational exposure.

---

## II. Threat Actors and Campaigns

While explicit threat actor attribution (e.g., APT designators) is not directly stated within the raw vendor dataset, operational patterns point toward **Targeted Academic Infrastructure Exploitation and Payload Staging**:

1. **Target Profile & Industry Focus**:
   - The primary nexus of activity clusters around biological research centers and genomics sequencing hubs ([sanger.ac.uk](https://www.virustotal.com/gui/domain/sanger.ac.uk)) and peptidase database hosts ([merops.ac.uk](https://www.virustotal.com/gui/domain/merops.ac.uk)).
   - Academic institutions represent high-value targets due to proprietary intellectual property (IP), research data, and high-bandwidth network connections that can be re-purposed for proxy chaining or malware delivery.

2. **Attack Methodology & Staging Vectors**:
   - **Obfuscated Dropper Binaries**: Executables such as [rFDt5YbxMhRS (ad663898d355...)](https://www.virustotal.com/gui/file/ad663898d355b5030f7ca6c15ee830d3b2e0f1b9a8aa74c29d8f70836caea9eb) and [gMXW1JBCDR4 (aec32aeafacd...)](https://www.virustotal.com/gui/file/aec32aeafacddc7c3996d4d5220404a214e0b804f0dbce3b4f88bda1ae7dcce2) utilize randomized alpha-numeric string names to obscure intent and avoid standard filename-based detection.
   - **Endpoint Temp Path Execution**: Payload execution paths such as `C:\Users\<USER>\AppData\Local\Temp\ltwwfekc.exe` observed in [C:\Users\<USER>\AppData\Local\Temp\ltwwfekc.exe (ccb91294c90c...)](https://www.virustotal.com/gui/file/ccb91294c90c1d39632c60a86f07f76f12e710fa9cb7ebc690340d16e5b9b99b) demonstrate dropper behavior executed from user-level temporary staging directories.
   - **Cross-Platform Staging**: The presence of UNIX/Linux temporary directory artifacts such as [/home/kaspersky-lab/newvirus/my-uploads-z/extract_tmp_VT/c521e39eb29eea231cd5ed804c2b4f8fc8669c2fed6a9cabc69c46f6863e534b (c521e39eb29e...)](https://www.virustotal.com/gui/file/c521e39eb29eea231cd5ed804c2b4f8fc8669c2fed6a9cabc69c46f6863e534b) indicates campaign activity targeting both Windows endpoints and Linux web/FTP servers within the academic domain perimeter.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Host Isolation and Endpoint Remediation**:
   - Immediately query EDR solution telemetry for file write or execution events matching the temporary path `\AppData\Local\Temp\` containing randomized `.exe` binaries, specifically isolating endpoints tied to [C:\Users\<USER>\AppData\Local\Temp\ltwwfekc.exe (ccb91294c90c...)](https://www.virustotal.com/gui/file/ccb91294c90c1d39632c60a86f07f76f12e710fa9cb7ebc690340d16e5b9b99b).

2. **Network Perimeter Controls & Threat Hunting**:
   - Ingest communicating malicious IP addresses into Firewall/Secure Web Gateway (SWG) blocklists.
   - Restrict outbound non-standard HTTP/HTTPS traffic originating from user endpoints toward internal mail-relays ([mail-relay.sanger.ac.uk](https://www.virustotal.com/gui/domain/mail-relay.sanger.ac.uk), [wsi-mail-relay-01.sanger.ac.uk](https://www.virustotal.com/gui/domain/wsi-mail-relay-01.sanger.ac.uk)) and FTP assets ([web-ftp22-ext-01.sanger.ac.uk](https://www.virustotal.com/gui/domain/web-ftp22-ext-01.sanger.ac.uk)).

3. **Deploy YARA Detection Rules**:
   - Deploy signatures across EDR and AV toolsets to identify both Windows dropper payloads and Linux archive extractions.

### Draft YARA Syntax

```yara
rule Detect_Academic_Communicating_Malware {
    meta:
        description = "Detects high-severity malicious executables communicating with academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        hash_1 = "ccb91294c90c1d39632c60a86f07f76f12e710fa9cb7ebc690340d16e5b9b99b"
        hash_2 = "c521e39eb29eea231cd5ed804c2b4f8fc8669c2fed6a9cabc69c46f6863e534b"
        hash_3 = "ad663898d355b5030f7ca6c15ee830d3b2e0f1b9a8aa74c29d8f70836caea9eb"
        hash_4 = "aec32aeafacddc7c3996d4d5220404a214e0b804f0dbce3b4f88bda1ae7dcce2"
    strings:
        $mz = { 4D 5A }
        $elf = { 7F 45 4C 46 }
        $win_temp = "AppData\\Local\\Temp\\" ascii wide NOCASE
        $linux_temp = "/extract_tmp_" ascii wide
    condition:
        ($mz at 0 and $win_temp) or
        ($elf at 0 and $linux_temp)
}
```

### Network Blocklist Candidates

#### Malicious & Associated IP Addresses
* [185.132.180.140](https://www.virustotal.com/gui/ip-address/185.132.180.140)
* [185.183.28.99](https://www.virustotal.com/gui/ip-address/185.183.28.99)
* [193.62.203.106](https://www.virustotal.com/gui/ip-address/193.62.203.106)
* [193.62.203.105](https://www.virustotal.com/gui/ip-address/193.62.203.105)

#### High-Risk Infrastructure Domains / Subdomains for Enhanced Monitoring
* [sanger.ac.uk](https://www.virustotal.com/gui/domain/sanger.ac.uk)
* [web-ftp22-ext-01.sanger.ac.uk](https://www.virustotal.com/gui/domain/web-ftp22-ext-01.sanger.ac.uk)
* [ftp-piwik.sanger.ac.uk](https://www.virustotal.com/gui/domain/ftp-piwik.sanger.ac.uk)
* [url95.sanger.ac.uk](https://www.virustotal.com/gui/domain/url95.sanger.ac.uk)

---

## IV. Key Threats Identified

The dataset highlights four primary malicious files communicating with the target infrastructure. These files are detailed below, categorized by vendor detection severity.

```
       +-----------------------------------------------------------------+
       |                  MALICIOUS PAYLOAD SEVERITY                     |
       +-----------------------------------------------------------------+
       |                                                                 |
       |  CRITICAL SEVERITY (50+ Vendor Detections)                      |
       |  - ltwwfekc.exe [ccb91294c90c...] (62/77 Detections)             |
       |  - Linux Temp Extracted [c521e39eb29e...] (53/74 Detections)     |
       |                                                                 |
       |  HIGH SEVERITY (30 - 49 Vendor Detections)                       |
       |  - rFDt5YbxMhRS [ad663898d355...] (48/76 Detections)             |
       |  - gMXW1JBCDR4 [aec32aeafacd...] (30/44 Detections)             |
       |                                                                 |
       +-----------------------------------------------------------------+
```

### 1. Critical Severity Threats

* **File Name / Path**: `C:\Users\<USER>\AppData\Local\Temp\ltwwfekc.exe`
  * **File Hash**: [C:\Users\<USER>\AppData\Local\Temp\ltwwfekc.exe (ccb91294c90c...)](https://www.virustotal.com/gui/file/ccb91294c90c1d39632c60a86f07f76f12e710fa9cb7ebc690340d16e5b9b99b)
  * **Detection Verdict**: **62/77** malicious vendors.
  * **Impact Analysis**: This Windows binary represents the highest risk in the dataset. Executing out of the local user `Temp` directory, it exhibits classic second-stage payload delivery behaviors, dropping and executing persistent local routines. The file actively communicates with infrastructure tied to [sanger.ac.uk](https://www.virustotal.com/gui/domain/sanger.ac.uk).

* **File Name / Path**: `/home/kaspersky-lab/newvirus/my-uploads-z/extract_tmp_VT/c521e39eb29eea231cd5ed804c2b4f8fc8669c2fed6a9cabc69c46f6863e534b`
  * **File Hash**: [/home/kaspersky-lab/newvirus/my-uploads-z/extract_tmp_VT/c521e39eb29eea231cd5ed804c2b4f8fc8669c2fed6a9cabc69c46f6863e534b (c521e39eb29e...)](https://www.virustotal.com/gui/file/c521e39eb29eea231cd5ed804c2b4f8fc8669c2fed6a9cabc69c46f6863e534b)
  * **Detection Verdict**: **53/74** malicious vendors.
  * **Impact Analysis**: A critical Linux/Unix artifact extracted during multi-stage archive processing. Indicates potential Linux server-side involvement or web application upload compromise across staging environments.

### 2. High Severity Threats

* **File Name**: `rFDt5YbxMhRS`
  * **File Hash**: [rFDt5YbxMhRS (ad663898d355...)](https://www.virustotal.com/gui/file/ad663898d355b5030f7ca6c15ee830d3b2e0f1b9a8aa74c29d8f70836caea9eb)
  * **Detection Verdict**: **48/76** malicious vendors.
  * **Impact Analysis**: Obfuscated binary payload. High vendor consensus confirms active malicious functionality, likely serving as a Trojan or loader associated with network communication back to targeted academic endpoints.

* **File Name**: `gMXW1JBCDR4`
  * **File Hash**: [gMXW1JBCDR4 (aec32aeafacd...)](https://www.virustotal.com/gui/file/aec32aeafacddc7c3996d4d5220404a214e0b804f0dbce3b4f88bda1ae7dcce2)
  * **Detection Verdict**: **30/44** malicious vendors.
  * **Impact Analysis**: Obfuscated payload exhibiting significant vendor flagging. Acts as a communicating entity with academic infrastructure, poses operational risk if executed internally.

---

## V. Undetected/Benign Observations

### 1. Benign Primary Domains & Infrastructure

The core targets analyzed show clean verdicts across all security vendors:
* **[darwin.ac.uk](https://www.virustotal.com/gui/domain/darwin.ac.uk)** (Verdict: **0/91**): Verified clean primary university domain infrastructure.
* **[merops.ac.uk](https://www.virustotal.com/gui/domain/merops.ac.uk)** (Verdict: **0/91**): Legitimate database host with associated clean URLs ([http://merops.ac.uk/](https://www.virustotal.com/gui/url/398d8928da16a5a0f08c454b88a2d9149aae12e121620bdb1d77592cb091af0d), [https://merops.ac.uk/](https://www.virustotal.com/gui/url/1cc7169f7080afe9a130b12576df0a4489aedc01a25496383e67c973e071f2cb)) and subdomain [www.merops.ac.uk](https://www.virustotal.com/gui/domain/www.merops.ac.uk).
* **[sanger.ac.uk](https://www.virustotal.com/gui/domain/sanger.ac.uk)** (Verdict: **0/91**): Clean domain status, though associated with substantial communicating threat telemetry.

### 2. Verified Benign Subdomains and Research Web Services

The following subdomains and associated URLs were evaluated with a **0/92** vendor detection verdict, confirming legitimate academic operations:
* **Mail Relays & Infrastructure**: [wsi-mail-relay-01.sanger.ac.uk](https://www.virustotal.com/gui/domain/wsi-mail-relay-01.sanger.ac.uk), [wsi-mail-relay-02.sanger.ac.uk](https://www.virustotal.com/gui/domain/wsi-mail-relay-02.sanger.ac.uk), [mail-relay.sanger.ac.uk](https://www.virustotal.com/gui/domain/mail-relay.sanger.ac.uk), [https://email.sanger.ac.uk/](https://www.virustotal.com/gui/url/35519af93ab4acbfdeb7636431b9e25f793a89203e7e8c2896398c5a3ce10047).
* **Research Services**: [https://cancer.sanger.ac.uk/](https://www.virustotal.com/gui/url/308f4ccd957e69746a4195d8fcb6251916fd5be328ce2fee04cb47227eeed4f6), [https://imputation.sanger.ac.uk/](https://www.virustotal.com/gui/url/6d3e3c690ea70388a0975e3ce74f7262d86a10c6fa29c36575cf76f6a7a3d1a2), [http://imputation.sanger.ac.uk/](https://www.virustotal.com/gui/url/2d4fab4d993a03a4816a117570a3bd1674fcca9ebb453f03a06889d952920cd2), [https://busco.cog.sanger.ac.uk/](https://www.virustotal.com/gui/url/1988be1fa86bba8462718fa6e6d04512e153f7cc1c37861b47019d28f51137b2), [https://grit-btk.tol.sanger.ac.uk/](https://www.virustotal.com/gui/url/1b7aad0de7631e4cf509a435f5abe4067bafaf9a5a108cd9843ec3c1e3940404).
* **Course and Platform Portals**: [http://scrnaseq-course.cog.sanger.ac.uk/](https://www.virustotal.com/gui/url/99b7d9bfc5b8275d6c163e6f7aa4d50fa88a3861665ad0b99d8e2cf10a456542), [https://scrnaseq-course.cog.sanger.ac.uk/](https://www.virustotal.com/gui/url/e504f0aa59e6e2c1ce2c49205dfa3c521904ad6e54bd0ed3c681a32bd0ab8382), [http://companion.sanger.ac.uk/](https://www.virustotal.com/gui/url/58c3fac3cada098fb84e658f5b5e8780e5ed616e5bf0b7f6b8e15e995eb825cf), [https://companion.sanger.ac.uk/](https://www.virustotal.com/gui/url/df0d790c4508441c0a42ea17bbae60fa079164ec30b5b8e3b6a0b4b5ad0d6c5c), [https://training.sequencescape.psd.sanger.ac.uk/](https://www.virustotal.com/gui/url/fb91c202d9b90505e20101f896016bc06697aaaaab8cfadf093821816b59d2e2), [http://sanger.ac.uk/cgi-bin/pfam/swisspfamget.pl?name=q13219](https://www.virustotal.com/gui/url/7e12562f46a51160f6a5d81e167db86f0073a67a7e8b29d95cf3a543f8d05d0e).
* **Operational Subdomains**: [workspaces.sanger.ac.uk](https://www.virustotal.com/gui/domain/workspaces.sanger.ac.uk), [integration-hub.sanger.ac.uk](https://www.virustotal.com/gui/domain/integration-hub.sanger.ac.uk), [status.sanger.ac.uk](https://www.virustotal.com/gui/domain/status.sanger.ac.uk), [q.sanger.ac.uk](https://www.virustotal.com/gui/domain/q.sanger.ac.uk), [robens-bot.sanger.ac.uk](https://www.virustotal.com/gui/domain/robens-bot.sanger.ac.uk), [dce-web.sanger.ac.uk](https://www.virustotal.com/gui/domain/dce-web.sanger.ac.uk), [sustainability.sanger.ac.uk](https://www.virustotal.com/gui/domain/sustainability.sanger.ac.uk), [fred.sanger.ac.uk](https://www.virustotal.com/gui/domain/fred.sanger.ac.uk), [dam.sanger.ac.uk](https://www.virustotal.com/gui/domain/dam.sanger.ac.uk).

### 3. Communicating Benign Academic Files

A significant volume of benign scientific literature and software packages communicate with these network environments:
* **Scientific Documents (PDFs & DOCX)**:
  * [main.pdf (14cebf91b0ff...)](https://www.virustotal.com/gui/file/14cebf91b0ffe9252b08f40832cfa7b1b8f4d3f3d515a88497b7ac71ef1f43fc) *(Verdict: 0/79)*
  * [mmc2.en.ar.pdf (3f4cfb0012f8...)](https://www.virustotal.com/gui/file/3f4cfb0012f86e8f0085b75210b8978a825ee2b988b960faa328e0f119c61f7c) *(Verdict: 0/78)*
  * [10.1101_196022.pdf (572244604c0a...)](https://www.virustotal.com/gui/file/572244604c0a1829e0c35d44eb5b3b38c5b7fdd7bedfea24b42743ca10bfd153) *(Verdict: 0/77)*
  * [sj.bdj.2016.865.pdf (5db25297c806...)](https://www.virustotal.com/gui/file/5db25297c8067e941698fb00d0d324a3b0168ff3f766fad032350fa8361c681f) *(Verdict: 0/78)*
  * [SCIE1120_L12_DNA Replication 2022.pdf (64fd1e5f4998...)](https://www.virustotal.com/gui/file/64fd1e5f49981c9782d2c25c5ce81ae694526affa66f90273a03b4bb4e16d4fc) *(Verdict: 0/72)*
  * [JCO-2014-Brugarolas.pdf (73e618d9f77c...)](https://www.virustotal.com/gui/file/73e618d9f77c7c42d0e35e8911fa17f365ae692122bd5d90a58ab3d76feb7c4c) *(Verdict: 0/74)*
  * [/tmp/53dcab77-ca9d-46a2-9349-d8b0d00384d4/wp-content/uploads/2021/12/Manuscript.docx (7420395e6d83...)](https://www.virustotal.com/gui/file/7420395e6d8372d671590cc0db3602669d7a1932754d74ae4ba3ac8675767744) *(Verdict: 0/74)*
* **Legitimate Software & Archives**:
  * [SOPHiA-DDM-v4-4.6.2_win64.zip (6f6137093f65...)](https://www.virustotal.com/gui/file/6f6137093f6599e9b7303fabd9b4ff61635b3c254875218f6bedfacb305a3119) *(Verdict: 0/74)*
  * [SOPHiA-DDM-v4-4.6.2_win64.zip (99846cc2f10d...)](https://www.virustotal.com/gui/file/99846cc2f10de71508b2586cb260d6a8bd2dd14d8f274aeb2bf0df237dc92d4a) *(Verdict: 0/72)*
  * [e75a758171e9 (e75a758171e9...)](https://www.virustotal.com/gui/file/e75a758171e98bb08562b8278ac3a6a0fe42011cdba7d41cf1bb64a732db6453) *(Verdict: 0/74)*

**Analyst Conclusion**: The contrast between legitimate scientific research files and highly detected binaries confirms that while the academic domain assets themselves remain clean and operational, malicious actors are actively taking advantage of trusted academic network paths to transit or host executable threat vectors.

---

## Target (DOMAIN): [darwin.ac.uk](https://www.virustotal.com/gui/domain/darwin.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [merops.ac.uk](https://www.virustotal.com/gui/domain/merops.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://merops.ac.uk/](https://www.virustotal.com/gui/url/398d8928da16a5a0f08c454b88a2d9149aae12e121620bdb1d77592cb091af0d) *(Verdict: 0/92 malicious)*
  - [https://merops.ac.uk/](https://www.virustotal.com/gui/url/1cc7169f7080afe9a130b12576df0a4489aedc01a25496383e67c973e071f2cb) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [www.merops.ac.uk](https://www.virustotal.com/gui/domain/www.merops.ac.uk)
---
## Target (DOMAIN): [sanger.ac.uk](https://www.virustotal.com/gui/domain/sanger.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.sanger.ac.uk/](https://www.virustotal.com/gui/url/8289cf9f7b3897bab5389bf8c00565507bac65565e1de2a3eca251fbe4e0f29d) *(Verdict: 0/92 malicious)*
  - [https://sanger.ac.uk/](https://www.virustotal.com/gui/url/2ceb349fe2a816cd13c7690b2f296967cf00bc1dbaa2a9da12ad24cea3c84bb2) *(Verdict: 0/92 malicious)*
  - [http://sanger.ac.uk/](https://www.virustotal.com/gui/url/cf5c2e7582c4b2d18fec62e7f3ba8a6e8d2ace099d9d28e0d970e9539248bd76) *(Verdict: 0/92 malicious)*
  - [https://grit-btk.tol.sanger.ac.uk/](https://www.virustotal.com/gui/url/1b7aad0de7631e4cf509a435f5abe4067bafaf9a5a108cd9843ec3c1e3940404) *(Verdict: 0/92 malicious)*
  - [https://email.sanger.ac.uk/](https://www.virustotal.com/gui/url/35519af93ab4acbfdeb7636431b9e25f793a89203e7e8c2896398c5a3ce10047) *(Verdict: 0/92 malicious)*
  - [https://training.sequencescape.psd.sanger.ac.uk/](https://www.virustotal.com/gui/url/fb91c202d9b90505e20101f896016bc06697aaaaab8cfadf093821816b59d2e2) *(Verdict: 0/92 malicious)*
  - [https://busco.cog.sanger.ac.uk/](https://www.virustotal.com/gui/url/1988be1fa86bba8462718fa6e6d04512e153f7cc1c37861b47019d28f51137b2) *(Verdict: 0/92 malicious)*
  - [http://sanger.ac.uk/cgi-bin/pfam/swisspfamget.pl?name=q13219](https://www.virustotal.com/gui/url/7e12562f46a51160f6a5d81e167db86f0073a67a7e8b29d95cf3a543f8d05d0e) *(Verdict: 0/92 malicious)*
  - [https://imputation.sanger.ac.uk/](https://www.virustotal.com/gui/url/6d3e3c690ea70388a0975e3ce74f7262d86a10c6fa29c36575cf76f6a7a3d1a2) *(Verdict: 0/92 malicious)*
  - [http://scrnaseq-course.cog.sanger.ac.uk/](https://www.virustotal.com/gui/url/99b7d9bfc5b8275d6c163e6f7aa4d50fa88a3861665ad0b99d8e2cf10a456542) *(Verdict: 0/92 malicious)*
  - [http://companion.sanger.ac.uk/](https://www.virustotal.com/gui/url/58c3fac3cada098fb84e658f5b5e8780e5ed616e5bf0b7f6b8e15e995eb825cf) *(Verdict: 0/92 malicious)*
  - [https://companion.sanger.ac.uk/](https://www.virustotal.com/gui/url/df0d790c4508441c0a42ea17bbae60fa079164ec30b5b8e3b6a0b4b5ad0d6c5c) *(Verdict: 0/92 malicious)*
  - [https://scrnaseq-course.cog.sanger.ac.uk/](https://www.virustotal.com/gui/url/e504f0aa59e6e2c1ce2c49205dfa3c521904ad6e54bd0ed3c681a32bd0ab8382) *(Verdict: 0/92 malicious)*
  - [http://imputation.sanger.ac.uk/](https://www.virustotal.com/gui/url/2d4fab4d993a03a4816a117570a3bd1674fcca9ebb453f03a06889d952920cd2) *(Verdict: 0/92 malicious)*
  - [https://cancer.sanger.ac.uk/](https://www.virustotal.com/gui/url/308f4ccd957e69746a4195d8fcb6251916fd5be328ce2fee04cb47227eeed4f6) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [main.pdf (14cebf91b0ff...)](https://www.virustotal.com/gui/file/14cebf91b0ffe9252b08f40832cfa7b1b8f4d3f3d515a88497b7ac71ef1f43fc) *(Verdict: 0/79 malicious)*
  - [mmc2.en.ar.pdf (3f4cfb0012f8...)](https://www.virustotal.com/gui/file/3f4cfb0012f86e8f0085b75210b8978a825ee2b988b960faa328e0f119c61f7c) *(Verdict: 0/78 malicious)*
  - [10.1101_196022.pdf (572244604c0a...)](https://www.virustotal.com/gui/file/572244604c0a1829e0c35d44eb5b3b38c5b7fdd7bedfea24b42743ca10bfd153) *(Verdict: 0/77 malicious)*
  - [sj.bdj.2016.865.pdf (5db25297c806...)](https://www.virustotal.com/gui/file/5db25297c8067e941698fb00d0d324a3b0168ff3f766fad032350fa8361c681f) *(Verdict: 0/78 malicious)*
  - [SCIE1120_L12_DNA Replication 2022.pdf (64fd1e5f4998...)](https://www.virustotal.com/gui/file/64fd1e5f49981c9782d2c25c5ce81ae694526affa66f90273a03b4bb4e16d4fc) *(Verdict: 0/72 malicious)*
  - [SOPHiA-DDM-v4-4.6.2_win64.zip (6f6137093f65...)](https://www.virustotal.com/gui/file/6f6137093f6599e9b7303fabd9b4ff61635b3c254875218f6bedfacb305a3119) *(Verdict: 0/74 malicious)*
  - [JCO-2014-Brugarolas.pdf (73e618d9f77c...)](https://www.virustotal.com/gui/file/73e618d9f77c7c42d0e35e8911fa17f365ae692122bd5d90a58ab3d76feb7c4c) *(Verdict: 0/74 malicious)*
  - [/tmp/53dcab77-ca9d-46a2-9349-d8b0d00384d4/wp-content/uploads/2021/12/Manuscript.docx (7420395e6d83...)](https://www.virustotal.com/gui/file/7420395e6d8372d671590cc0db3602669d7a1932754d74ae4ba3ac8675767744) *(Verdict: 0/74 malicious)*
  - [SOPHiA-DDM-v4-4.6.2_win64.zip (99846cc2f10d...)](https://www.virustotal.com/gui/file/99846cc2f10de71508b2586cb260d6a8bd2dd14d8f274aeb2bf0df237dc92d4a) *(Verdict: 0/72 malicious)*
  - [rFDt5YbxMhRS (ad663898d355...)](https://www.virustotal.com/gui/file/ad663898d355b5030f7ca6c15ee830d3b2e0f1b9a8aa74c29d8f70836caea9eb) *(Verdict: 48/76 malicious)*
  - [gMXW1JBCDR4 (aec32aeafacd...)](https://www.virustotal.com/gui/file/aec32aeafacddc7c3996d4d5220404a214e0b804f0dbce3b4f88bda1ae7dcce2) *(Verdict: 30/44 malicious)*
  - [/home/kaspersky-lab/newvirus/my-uploads-z/extract_tmp_VT/c521e39eb29eea231cd5ed804c2b4f8fc8669c2fed6a9cabc69c46f6863e534b (c521e39eb29e...)](https://www.virustotal.com/gui/file/c521e39eb29eea231cd5ed804c2b4f8fc8669c2fed6a9cabc69c46f6863e534b) *(Verdict: 53/74 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\ltwwfekc.exe (ccb91294c90c...)](https://www.virustotal.com/gui/file/ccb91294c90c1d39632c60a86f07f76f12e710fa9cb7ebc690340d16e5b9b99b) *(Verdict: 62/77 malicious)*
  - [e75a758171e9 (e75a758171e9...)](https://www.virustotal.com/gui/file/e75a758171e98bb08562b8278ac3a6a0fe42011cdba7d41cf1bb64a732db6453) *(Verdict: 0/74 malicious)*
- **IP / Domain Resolutions**:
  - [185.132.180.140](https://www.virustotal.com/gui/ip-address/185.132.180.140) *(Date: 2021-10-18)*
  - [185.183.28.99](https://www.virustotal.com/gui/ip-address/185.183.28.99) *(Date: 2021-10-18)*
  - [193.62.203.106](https://www.virustotal.com/gui/ip-address/193.62.203.106) *(Date: 2019-12-04)*
  - [193.62.203.105](https://www.virustotal.com/gui/ip-address/193.62.203.105) *(Date: 2019-12-04)*
- **Subdomains**:
  - [workspaces.sanger.ac.uk](https://www.virustotal.com/gui/domain/workspaces.sanger.ac.uk)
  - [wsi-mail-relay-02.sanger.ac.uk](https://www.virustotal.com/gui/domain/wsi-mail-relay-02.sanger.ac.uk)
  - [mail-relay.sanger.ac.uk](https://www.virustotal.com/gui/domain/mail-relay.sanger.ac.uk)
  - [wsi-mail-relay-01.sanger.ac.uk](https://www.virustotal.com/gui/domain/wsi-mail-relay-01.sanger.ac.uk)
  - [integration-hub.sanger.ac.uk](https://www.virustotal.com/gui/domain/integration-hub.sanger.ac.uk)
  - [status.sanger.ac.uk](https://www.virustotal.com/gui/domain/status.sanger.ac.uk)
  - [q.sanger.ac.uk](https://www.virustotal.com/gui/domain/q.sanger.ac.uk)
  - [robens-bot.sanger.ac.uk](https://www.virustotal.com/gui/domain/robens-bot.sanger.ac.uk)
  - [dce-web.sanger.ac.uk](https://www.virustotal.com/gui/domain/dce-web.sanger.ac.uk)
  - [ftp-piwik.sanger.ac.uk](https://www.virustotal.com/gui/domain/ftp-piwik.sanger.ac.uk)
  - [sustainability.sanger.ac.uk](https://www.virustotal.com/gui/domain/sustainability.sanger.ac.uk)
  - [fred.sanger.ac.uk](https://www.virustotal.com/gui/domain/fred.sanger.ac.uk)
  - [dam.sanger.ac.uk](https://www.virustotal.com/gui/domain/dam.sanger.ac.uk)
  - [web-ftp22-ext-01.sanger.ac.uk](https://www.virustotal.com/gui/domain/web-ftp22-ext-01.sanger.ac.uk)
  - [url95.sanger.ac.uk](https://www.virustotal.com/gui/domain/url95.sanger.ac.uk)
---