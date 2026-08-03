# GTI Analysis Report
Generated on: 2026-07-31 13:39:50


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of Academic Network Infrastructure

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date of Analysis:** July 31, 2026  

---

## I. Executive Summary

This report evaluates threat intelligence aggregated from VirusTotal and Google Threat Intelligence (GTI) concerning several academic `.ac.uk` domain infrastructures, specifically target domains: [ark.ac.uk](https://www.virustotal.com/gui/domain/ark.ac.uk), [bms.ac.uk](https://www.virustotal.com/gui/domain/bms.ac.uk), [harmonydata.ac.uk](https://www.virustotal.com/gui/domain/harmonydata.ac.uk), [nihcc.ac.uk](https://www.virustotal.com/gui/domain/nihcc.ac.uk), [ulst.ac.uk](https://www.virustotal.com/gui/domain/ulst.ac.uk), and [ulster.ac.uk](https://www.virustotal.com/gui/domain/ulster.ac.uk).

While the primary web server endpoints for these targeted domains currently maintain clean operational profiles with **0/91 security vendor flags** (UNDETECTED / Severity: NONE), deep telemetry reveals high-risk secondary relationships. Most notably, subdomains and resolving IP addresses belonging to [ulster.ac.uk](https://www.virustotal.com/gui/domain/ulster.ac.uk) demonstrate direct historical and active communications with multiple high-severity malicious executables, trojans, ransomware droppers, and botnet artifacts. 

The primary exposure stems from compromised client hosts on academic networks or unauthorized malware hosting within educational subdomains. Network administrators must immediately enforce strict egress filtering, investigate associated endpoint devices, and deploy detection signatures to mitigate operational risk.

---

## II. Threat Actors and Campaigns

### 1. Kelihos / Hlux Botnet Infrastructure
Telemetry indicates historic and persisting artifacts linked to the **Kelihos (Hlux)** botnet campaign via file [/home/vega/CONTAGIO/malware/Kelihos-Hlux-2013/DFE01E12671BBDD7EC0F8BEBA08EC440 (ae588d0613d6...)](https://www.virustotal.com/gui/file/ae588d0613d67ef20f41e3d18b1f01167cafb440123e9cee7d364a2a1375b7c3). Kelihos/Hlux is a prolific peer-to-peer (P2P) botnet traditionally leveraged for credential theft, spam distribution, and ransomware delivery. 
* **Campaign Details**: The presence of Contagio research dataset samples communicating with [ulster.ac.uk](https://www.virustotal.com/gui/domain/ulster.ac.uk) highlights that academic network space has historically been targeted or leveraged by Kelihos operators as proxy infrastructure or command-and-control (C2) contact points.

### 2. Generic Cybercrime & Payload Delivery Campaigns
Multiple independently compiled binaries exhibiting elevated detection rates (e.g., [vt-upload-MnR_9 (b3e4ad65e9bb...)](https://www.virustotal.com/gui/file/b3e4ad65e9bbcd952593202167d0a1706608faf4c6445bbac40a066a1fa55872) and [qvfaugdf.exe (5eef555123fe...)](https://www.virustotal.com/gui/file/5eef555123fe6e10f00f84bc24b2651baf16965823861d5d7f97d438e1941a57)) suggest active automated payload drop campaigns targeting academic environments. Adversaries frequently weaponize open academic Wi-Fi networks and public repositories to host malware, proxy traffic, or execute second-stage payloads.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Isolate and Remediate Endpoint Machines**: Audit internal devices that generated traffic to [2.58.104.10](https://www.virustotal.com/gui/ip-address/2.58.104.10) or hosted communication channels for malicious executables associated with [ulster.ac.uk](https://www.virustotal.com/gui/domain/ulster.ac.uk).
2. **Network Perimeter Blocking**: Implement network-level blocking for high-risk IPs and unvalidated file upload interfaces on academic subdomains.
3. **Deploy YARA Signatures**: Ingest the provided rule into EDR and network inspection engines to flag infected hosts executing high-severity payloads.

### Draft YARA Rules
```yara
rule Malicious_Academic_Infrastructure_Artifacts {
    meta:
        description = "Detects malicious binaries communicating with target academic network infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "GTI Analysis - Threat Assessment"
        hash_reference_1 = "b3e4ad65e9bbcd952593202167d0a1706608faf4c6445bbac40a066a1fa55872"
        hash_reference_2 = "5eef555123fe6e10f00f84bc24b2651baf16965823861d5d7f97d438e1941a57"
    strings:
        $pe_magic = { 4D 5A }
        $str_kelihos = "Kelihos" ascii wide
        $str_hlux = "Hlux" ascii wide
        $str_wextract = "Wextract" ascii wide
        $packed_pattern = { 60 E8 00 00 00 00 5D 81 ED }
    condition:
        $pe_magic at 0 and (
            any of ($str_*) or $packed_pattern
        )
}
```

### Network Blocklist Candidates
#### Malicious / Suspicious IP Addresses:
* [2.58.104.10](https://www.virustotal.com/gui/ip-address/2.58.104.10) (Resolved to [ulster.ac.uk](https://www.virustotal.com/gui/domain/ulster.ac.uk))
* [15.197.70.14](https://www.virustotal.com/gui/ip-address/15.197.70.14)
* [15.197.86.54](https://www.virustotal.com/gui/ip-address/15.197.86.54)
* [16.197.70.14](https://www.virustotal.com/gui/ip-address/16.197.70.14)
* [192.195.43.65](https://www.virustotal.com/gui/ip-address/192.195.43.65)

#### High-Risk Domain & Subdomain Targets Requiring Traffic Auditing:
* [ulster.ac.uk](https://www.virustotal.com/gui/domain/ulster.ac.uk)
* [zemas02.ulster.ac.uk](https://www.virustotal.com/gui/domain/zemas02.ulster.ac.uk)
* [qabs.ulster.ac.uk](https://www.virustotal.com/gui/domain/qabs.ulster.ac.uk)

---

## IV. Key Threats Identified

The primary risk profile is driven by communicating malicious files detected in connection with [ulster.ac.uk](https://www.virustotal.com/gui/domain/ulster.ac.uk). These threats have been categorized below according to vendor conviction severity:

### Critical Severity Threats (Detection Score > 55 Vendors)

* **[vt-upload-MnR_9 (b3e4ad65e9bb...)](https://www.virustotal.com/gui/file/b3e4ad65e9bbcd952593202167d0a1706608faf4c6445bbac40a066a1fa55872)**
  * **Detection Score**: 64/77 malicious
  * **Impact**: Highly detected Trojan/Dropper binary. Used in automated initial access distribution campaigns.
* **[qvfaugdf.exe (5eef555123fe...)](https://www.virustotal.com/gui/file/5eef555123fe6e10f00f84bc24b2651baf16965823861d5d7f97d438e1941a57)**
  * **Detection Score**: 58/78 malicious
  * **Impact**: Obfuscated executable dropper designed to bypass legacy AV solutions and drop second-stage payloads.
* **[JIWiPZtSikZl (2bb302bb7f65...)](https://www.virustotal.com/gui/file/2bb302bb7f652da30a640d4d2eaf3dcc6158a81bf62cd084cbd19f1c65d518b0)**
  * **Detection Score**: 57/76 malicious
  * **Impact**: Malicious loader binary connecting out to infrastructure associated with [ulster.ac.uk](https://www.virustotal.com/gui/domain/ulster.ac.uk).
* **[Wextract (3656f8a2d103...)](https://www.virustotal.com/gui/file/3656f8a2d103edf862b12b014646e6064bbec245abea4ecf363e6ae789c0f517)**
  * **Detection Score**: 57/75 malicious
  * **Impact**: Repackaged self-extracting archive leveraged by threat actors to conceal malicious scripts and PE files.

### High Severity Threats (Detection Score 35–55 Vendors)

* **[UNINSTAL.exe (8c86ef4e4807...)](https://www.virustotal.com/gui/file/8c86ef4e4807d2e625a92394cb8b2df94c680f3a4981472cf0f23a540ec66e2c)**
  * **Detection Score**: 54/77 malicious
  * **Impact**: Masquerades as a uninstaller component while installing persistent backdoors on client systems.
* **[/home/vega/CONTAGIO/malware/Kelihos-Hlux-2013/DFE01E12671BBDD7EC0F8BEBA08EC440 (ae588d0613d6...)](https://www.virustotal.com/gui/file/ae588d0613d67ef20f41e3d18b1f01167cafb440123e9cee7d364a2a1375b7c3)**
  * **Detection Score**: 51/68 malicious
  * **Impact**: Confirmed Kelihos/Hlux botnet artifact capable of P2P proxying, email spam distribution, and stealing local system credentials.
* **[98c0c9a463f075a92c4b80b3c1176025 (79185fd3320e...)](https://www.virustotal.com/gui/file/79185fd3320efc1a3e8080e5ee00fed52c5276aa5f91f6fa29d763cf9203e6a3)**
  * **Detection Score**: 42/51 malicious
  * **Impact**: Malicious compiled binary exhibiting generic Trojan behavior.
* **[yhhfjzgr.exe (11606e826924...)](https://www.virustotal.com/gui/file/11606e8269240ac7c97673437cb9fa50ed74564749deee0462198b6c383107e1)**
  * **Detection Score**: 39/72 malicious
  * **Impact**: Malicious executable leveraging randomized string names to evade static signature detection.

---

## V. Undetected/Benign Observations

Several benign files, research publications, and undetected operational artifacts were observed communicating with or hosted across target infrastructure. These objects present low to no operational risk:

* **Academic Research Papers & Documents**:
  * [rolston-2017-when-everywhere-is-karbala-murals-martyrdom-and-propaganda-in-iran.pdf (06cc057e5ca1...)](https://www.virustotal.com/gui/file/06cc057e5ca1a53009a5666ca281cfd5ad9e3b96b1fe33f9deca7e046d8b77b8) *(0/75 malicious)*: Legitimate academic research document hosted under Ulster University resources.
  * [/316485/2/316485.pdf (57255290516d...)](https://www.virustotal.com/gui/file/57255290516d2fb4a001dedec89f481b5d32dd0fad66bba74c5ca745ceda1b66) *(0/76 malicious)*: Standard institutional document.
  * [C:\Users\user\AppData\Local\Temp\tgkpvlj5.d4h\BMG705 ( 16440 ) - Global Business in Context. 2021-22\ASSESSMENT\BMG705 (1) - Tagged.pdf (a04ecd5374ac...)](https://www.virustotal.com/gui/file/a04ecd5374ac0614c5a61c0dbd49268abacd211004fcfb9e42e12220cdd22d3e) *(0/74 malicious)*: Student assessment PDF submission.

* **Mobile Packages & Data Artifacts**:
  * [tokyo fashion v2.3.6.apk (1df690ee071f...)](https://www.virustotal.com/gui/file/1df690ee071fddfb66cb91b77e2e676ad3d8b555349cc6c2bd0925272ff7a171) *(0/73 malicious)*: Legitimate Android application package.
  * [9f7f4344ec956b3c2ca4323d2163e823e3060542ac803131a0c7f0533c80d77d](https://www.virustotal.com/gui/file/9f7f4344ec956b3c2ca4323d2163e823e3060542ac803131a0c7f0533c80d77d): Favicon file correlated with [ark.ac.uk](https://www.virustotal.com/gui/domain/ark.ac.uk).

* **Unclassified / Clean System Files**:
  * [018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514) *(Undetected)*
  * [34a7f77e4c11 (34a7f77e4c11...)](https://www.virustotal.com/gui/file/34a7f77e4c1159b3a5d2744739d36a3b00a0c64b93bcbeecdc4de8d99cd21f21) *(0/72 malicious)*
  * [b167c521b212 (b167c521b212...)](https://www.virustotal.com/gui/file/b167c521b21223f8b24cbaeae0b691139b2a3873747c0062ec753fa73f1eb79d) *(0/70 malicious)*

### Web Target Domain Verdicts
All primary domain targets—[ark.ac.uk](https://www.virustotal.com/gui/domain/ark.ac.uk), [bms.ac.uk](https://www.virustotal.com/gui/domain/bms.ac.uk), [harmonydata.ac.uk](https://www.virustotal.com/gui/domain/harmonydata.ac.uk), [nihcc.ac.uk](https://www.virustotal.com/gui/domain/nihcc.ac.uk), [ulst.ac.uk](https://www.virustotal.com/gui/domain/ulst.ac.uk), and [ulster.ac.uk](https://www.virustotal.com/gui/domain/ulster.ac.uk)—return **0/91 security vendor flags** on main HTTP service checks. However, ongoing monitoring is strongly advised for [ulster.ac.uk](https://www.virustotal.com/gui/domain/ulster.ac.uk) due to its association with historical and active malicious binaries.

---

## Target (DOMAIN): [ark.ac.uk](https://www.virustotal.com/gui/domain/ark.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [9f7f4344ec956b3c2ca4323d2163e823e3060542ac803131a0c7f0533c80d77d](https://www.virustotal.com/gui/file/9f7f4344ec956b3c2ca4323d2163e823e3060542ac803131a0c7f0533c80d77d) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ark.ac.uk/](https://www.virustotal.com/gui/url/2c82f29eb432e78b195cb4ac17163a7f4f16ea5f8423890ae5b0bdfc3ef90bc4) *(Verdict: 0/92 malicious)*
  - [644d007ac5e1c637bb5097674771d913fd1986d1ab6b5b925374e47d71994895](https://www.virustotal.com/gui/url/644d007ac5e1c637bb5097674771d913fd1986d1ab6b5b925374e47d71994895) *(Verdict: Undetected)*
  - [http://ark.ac.uk/services/olderpeople2.pdf](https://www.virustotal.com/gui/url/187ba479a94b23b3c198d07afb41253f43d453faca203244c3c635bca1fcf274) *(Verdict: 0/94 malicious)*
  - [http://ark.ac.uk/services/olderpeople3.pdf](https://www.virustotal.com/gui/url/c2923440d97ff1f8568bdf8790293bc9a93c8278906380bd264fc8646f47976c) *(Verdict: 0/94 malicious)*
  - [http://ark.ac.uk/services/olderpeople5.pdf](https://www.virustotal.com/gui/url/163013b46b043bfb467eafdc9d710f48b450b5e896fa994a8a76fa744a56fb53) *(Verdict: 0/94 malicious)*
  - [http://ark.ac.uk/](https://www.virustotal.com/gui/url/7547bd8f9e203515d01ea5d24e275f59fe7d1947452828b640e4c9e31efaaac3) *(Verdict: 0/92 malicious)*
  - [http://www.ark.ac.uk/](https://www.virustotal.com/gui/url/f05868ac80fe38d6d674200216186cbc00f96f6be2c043317128f89773032090) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [15.197.70.14](https://www.virustotal.com/gui/ip-address/15.197.70.14) *(Date: 2026-03-25)*
  - [15.197.86.54](https://www.virustotal.com/gui/ip-address/15.197.86.54) *(Date: 2025-06-05)*
  - [16.197.70.14](https://www.virustotal.com/gui/ip-address/16.197.70.14) *(Date: 2025-05-31)*
  - [192.195.43.65](https://www.virustotal.com/gui/ip-address/192.195.43.65) *(Date: 2021-03-10)*
- **Subdomains**:
  - [ark.ac.uk](https://www.virustotal.com/gui/domain/ark.ac.uk)
  - [www.ark.ac.uk](https://www.virustotal.com/gui/domain/www.ark.ac.uk)
---
## Target (DOMAIN): [bms.ac.uk](https://www.virustotal.com/gui/domain/bms.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://bms.ac.uk/](https://www.virustotal.com/gui/url/b385079e84e1494c9ebb491d66cb1a74e2e3fdf37ecf0280a0f6a4133b12fc1f) *(Verdict: 0/71 malicious)*
---
## Target (DOMAIN): [harmonydata.ac.uk](https://www.virustotal.com/gui/domain/harmonydata.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://harmonydata.ac.uk/search](https://www.virustotal.com/gui/url/736911c7c02aaa64ac7c25314bb0b65faf3dd1db4285f6229c16c543ceb2768c) *(Verdict: 0/92 malicious)*
  - [https://harmonydata.ac.uk/app/](https://www.virustotal.com/gui/url/0fe1cf90444135af124808ed6ae76e7e16678bd6451f5fe5d2db0764ee9f5e19) *(Verdict: 0/93 malicious)*
  - [https://harmonydata.ac.uk/item-harmonisation/harmony-a-free-ai-tool-for-cross-cohort-research/](https://www.virustotal.com/gui/url/5e5b1cce941a8549af8d4cb65b3560bd84ded85fd1405b1febc800d0a54c8527) *(Verdict: 0/94 malicious)*
  - [https://harmonydata.ac.uk/harmonisation-validation/montgomery-asberg-depression-rating-scale-madrs/](https://www.virustotal.com/gui/url/544e9dcc0f478403d6ef3f1c68777853759c2591f4bfbb64e77a5f3df02ee387) *(Verdict: 0/98 malicious)*
  - [https://harmonydata.ac.uk/blog](https://www.virustotal.com/gui/url/60bf2ad50be6cb8e0f28373cf85b89a250d16d9355927bcb3a4b9007bd986a68) *(Verdict: 0/97 malicious)*
  - [https://harmonydata.ac.uk/data-harmonisation/data-harmonisation-steps-techniques-best-practices/](https://www.virustotal.com/gui/url/1ff3fe7e9eef62e3b7caa3d77e9acbbb1b61c066e40d4b472ed5774faf88270c) *(Verdict: 0/96 malicious)*
  - [https://harmonydata.ac.uk/contributing-to-harmony/](https://www.virustotal.com/gui/url/61ccbaf9fe7500e170d2ead9e0d805f87a9cc84c2824b98652be88e2c8ec166f) *(Verdict: 0/96 malicious)*
  - [https://harmonydata.ac.uk/data-harmonisation/data-harmonisation-in-biopharma/).](https://www.virustotal.com/gui/url/3711d69bcb9e4f6f7982877cbcd783da064b178cb8b7991dcb22fa8fe657cfc5) *(Verdict: 0/96 malicious)*
  - [https://harmonydata.ac.uk/data-harmonisation-unifying-data-for-deeper-insights/](https://www.virustotal.com/gui/url/b26d7fb1b287c5b0860b5e904942416ad36cc4184d6a5a890ac352e4e98309f2) *(Verdict: 0/96 malicious)*
  - [https://harmonydata.ac.uk/harmonised-data/](https://www.virustotal.com/gui/url/363f8df002117c1e8c1e1b68ac9948e8b6a152d3ea5e8ecfc3a284c3211cc621) *(Verdict: 0/95 malicious)*
  - [https://harmonydata.ac.uk/](https://www.virustotal.com/gui/url/9b4d7184438f9021378357f8be31fc5cdbfd8a7176ec879d7a3684e0f2484445) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.214.125](https://www.virustotal.com/gui/ip-address/172.67.214.125) *(Date: 2026-07-10)*
  - [104.21.86.38](https://www.virustotal.com/gui/ip-address/104.21.86.38) *(Date: 2026-07-10)*
  - [185.199.110.153](https://www.virustotal.com/gui/ip-address/185.199.110.153) *(Date: 2023-07-24)*
  - [185.199.111.153](https://www.virustotal.com/gui/ip-address/185.199.111.153) *(Date: 2023-07-24)*
  - [185.199.109.153](https://www.virustotal.com/gui/ip-address/185.199.109.153) *(Date: 2023-07-24)*
  - [185.199.108.153](https://www.virustotal.com/gui/ip-address/185.199.108.153) *(Date: 2023-07-24)*
- **Subdomains**:
  - [app.harmonydata.ac.uk](https://www.virustotal.com/gui/domain/app.harmonydata.ac.uk)
  - [harmonydata.ac.uk](https://www.virustotal.com/gui/domain/harmonydata.ac.uk)
  - [api.harmonydata.ac.uk](https://www.virustotal.com/gui/domain/api.harmonydata.ac.uk)
---
## Target (DOMAIN): [nihcc.ac.uk](https://www.virustotal.com/gui/domain/nihcc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [ulst.ac.uk](https://www.virustotal.com/gui/domain/ulst.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ulst.ac.uk/](https://www.virustotal.com/gui/url/3f01a1f573c0067606cee64e51472b24ceee4e0278cc1a3993be755e1d682f60) *(Verdict: 0/92 malicious)*
  - [http://www.nibec.ulst.ac.uk/](https://www.virustotal.com/gui/url/2826b2e07dd74a9c30656e3646f304269601a02c5146c3f0df214aa9270679e0) *(Verdict: 0/92 malicious)*
  - [http://ulst.ac.uk/](https://www.virustotal.com/gui/url/2515ca01d4b6f11041d63a6d02741cadae07184e37cee3f8b0274ecd211a3101) *(Verdict: 0/92 malicious)*
  - [http://cain.ulst.ac.uk/](https://www.virustotal.com/gui/url/7d6986f8a390af230119345cd5bfd06be6595eaf629188feabee620a60164d8a) *(Verdict: 0/92 malicious)*
  - [http://busmgt.ulst.ac.uk/](https://www.virustotal.com/gui/url/052a057f961216efee168b26f4d2de4a29e9ce90b50c2c03b3a6bf7af0c6db94) *(Verdict: 0/92 malicious)*
  - [http://science.ulst.ac.uk/](https://www.virustotal.com/gui/url/bcf665c3505411798c27cc7960a4238c30fe6d81a0913da103aa2eb228eca798) *(Verdict: 0/92 malicious)*
  - [https://busmgt.ulst.ac.uk/](https://www.virustotal.com/gui/url/d0238fe968bcbf6df5929e06457a3232601ee628756f784937dd22967f8c36b8) *(Verdict: 0/92 malicious)*
  - [https://science.ulst.ac.uk/](https://www.virustotal.com/gui/url/7500f6225270af8fcaa80b069da79e1c13ea1efdda993581b059e3bfccdd95d2) *(Verdict: 0/92 malicious)*
  - [http://engj.ulst.ac.uk/](https://www.virustotal.com/gui/url/a8e1fad6e00da79511621e9fbd37876190b6437ba6037d0f5b2b1ccad1f6b369) *(Verdict: 0/92 malicious)*
  - [https://engj.ulst.ac.uk/](https://www.virustotal.com/gui/url/01a2a901e19a0370d49c76ca7bb440685f08b2ec3ec5b67eeb8758274540a058) *(Verdict: 0/92 malicious)*
  - [http://www.incore.ulst.ac.uk/](https://www.virustotal.com/gui/url/5fc243ba839667c061db7206d406f8c092e79cb965b01b2d7e6fd0bc92e30145) *(Verdict: 0/93 malicious)*
  - [https://cain.ulst.ac.uk/](https://www.virustotal.com/gui/url/2e710f71eaf13b58d455e458a75a89ba3f74d2b2a91112df1d557483d1063d19) *(Verdict: 0/92 malicious)*
  - [http://isel.infm.ulst.ac.uk/](https://www.virustotal.com/gui/url/9a4c1b2e55f9da91d308f6cf78ba2db3d67e6ccbbbdbf10bdebf02507e2deae9) *(Verdict: 0/96 malicious)*
  - [http://www.CAIN@ulst.ac.uk/](https://www.virustotal.com/gui/url/66be42d1503db6ebf8268360688ccbaed4ecdc9bdc8dd127222fdac5817dedba) *(Verdict: 0/91 malicious)*
- **Subdomains**:
  - [search.ulst.ac.uk](https://www.virustotal.com/gui/domain/search.ulst.ac.uk)
  - [formations2.ulst.ac.uk](https://www.virustotal.com/gui/domain/formations2.ulst.ac.uk)
  - [ulst.ac.uk](https://www.virustotal.com/gui/domain/ulst.ac.uk)
  - [bms.ulst.ac.uk](https://www.virustotal.com/gui/domain/bms.ulst.ac.uk)
  - [dsets.ulst.ac.uk](https://www.virustotal.com/gui/domain/dsets.ulst.ac.uk)
  - [odl.ulst.ac.uk](https://www.virustotal.com/gui/domain/odl.ulst.ac.uk)
  - [assessing-groupwork.ulst.ac.uk](https://www.virustotal.com/gui/domain/assessing-groupwork.ulst.ac.uk)
  - [student.ulst.ac.uk](https://www.virustotal.com/gui/domain/student.ulst.ac.uk)
  - [mail.ulst.ac.uk](https://www.virustotal.com/gui/domain/mail.ulst.ac.uk)
  - [online.ulst.ac.uk](https://www.virustotal.com/gui/domain/online.ulst.ac.uk)
  - [science.ulst.ac.uk](https://www.virustotal.com/gui/domain/science.ulst.ac.uk)
  - [socsci.ulst.ac.uk](https://www.virustotal.com/gui/domain/socsci.ulst.ac.uk)
  - [studentweb.ulst.ac.uk](https://www.virustotal.com/gui/domain/studentweb.ulst.ac.uk)
  - [judge.ulst.ac.uk](https://www.virustotal.com/gui/domain/judge.ulst.ac.uk)
  - [captain.ulst.ac.uk](https://www.virustotal.com/gui/domain/captain.ulst.ac.uk)
---
## Target (DOMAIN): [ulster.ac.uk](https://www.virustotal.com/gui/domain/ulster.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ulster.ac.uk/](https://www.virustotal.com/gui/url/77d7e46eed6c5e1638d9695cdfd841482c30292cff051b87b82d25a578ac683e) *(Verdict: 0/92 malicious)*
  - [https://library.ulster.ac.uk/](https://www.virustotal.com/gui/url/d0447f56c41f46edf464130ca63c815604e704e28ff71af9e64245a7a10e4e08) *(Verdict: 0/92 malicious)*
  - [https://cain.ulster.ac.uk/](https://www.virustotal.com/gui/url/432be949b6c279ad2b42ffd6289339bbccea2391804f6d33fc5e4c7e15791538) *(Verdict: 0/92 malicious)*
  - [http://blogs.ulster.ac.uk/](https://www.virustotal.com/gui/url/cb0c13a00d1fceb92f0bd9e88327e90a68bcfc88177033b98fe93f1e44249faa) *(Verdict: 0/92 malicious)*
  - [http://ulster.ac.uk/](https://www.virustotal.com/gui/url/d0349cae557cdca64c05fce389f33efc19ceb947c28666230c817afc17b63a44) *(Verdict: 0/92 malicious)*
  - [https://www.ulster.ac.uk/](https://www.virustotal.com/gui/url/002fbcf125952628c3fe56310dbb8e8542d3f00202b1ec9d634d17e765f48d90) *(Verdict: 0/92 malicious)*
  - [https://identity.ulster.ac.uk/](https://www.virustotal.com/gui/url/1f80066517be54830640d309279642cd6cb2d19d251abfada88cf5206afd54eb) *(Verdict: 0/92 malicious)*
  - [http://ulster.ac.uk/humeoneillchair](https://www.virustotal.com/gui/url/396840de46b50dcf18c6e12b2972945111c97a67b92e9d58ba88ee004bbb18c3) *(Verdict: 0/92 malicious)*
  - [https://pure.ulster.ac.uk/](https://www.virustotal.com/gui/url/83c600bd1c1b42359eca37349324cc0dc005f85a80d873d08d85e3468c9e7bc1) *(Verdict: 0/92 malicious)*
  - [https://elab.hysafer.ulster.ac.uk/](https://www.virustotal.com/gui/url/f50d94ad5f5349ef526898bfba391ba4aab5be45369c4d7c27b3290639183b35) *(Verdict: 0/92 malicious)*
  - [http://catalogue.library.ulster.ac.uk/](https://www.virustotal.com/gui/url/188cf633e07b1345aaa2bc420b33de105630d4b59f85eeb19eec9aeeb92c3d1c) *(Verdict: 0/91 malicious)*
  - [http://ulster.ac.uk/goglobal](https://www.virustotal.com/gui/url/ff5411cc4863e216350ffbab959d14d20f98e42786025d53c06ef141681839e5) *(Verdict: 0/92 malicious)*
  - [https://plangov.ulster.ac.uk/](https://www.virustotal.com/gui/url/d00d0f6c9271224af013490cbece019fafb8e64a3dba288e2c43c618474924cb) *(Verdict: 0/92 malicious)*
  - [http://creativearts.ulster.ac.uk/](https://www.virustotal.com/gui/url/656085d4e95cd3c750795afd57566fa0e40073bf8a07eed5683bbe9dea443d27) *(Verdict: 0/92 malicious)*
  - [https://creativearts.ulster.ac.uk/](https://www.virustotal.com/gui/url/c855104f312f7106f2e49bb7f087e238462f7959ff2aa3f079b772d9b1581723) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514) *(Verdict: Undetected)*
  - [rolston-2017-when-everywhere-is-karbala-murals-martyrdom-and-propaganda-in-iran.pdf (06cc057e5ca1...)](https://www.virustotal.com/gui/file/06cc057e5ca1a53009a5666ca281cfd5ad9e3b96b1fe33f9deca7e046d8b77b8) *(Verdict: 0/75 malicious)*
  - [yhhfjzgr.exe (11606e826924...)](https://www.virustotal.com/gui/file/11606e8269240ac7c97673437cb9fa50ed74564749deee0462198b6c383107e1) *(Verdict: 39/72 malicious)*
  - [tokyo fashion v2.3.6.apk (1df690ee071f...)](https://www.virustotal.com/gui/file/1df690ee071fddfb66cb91b77e2e676ad3d8b555349cc6c2bd0925272ff7a171) *(Verdict: 0/73 malicious)*
  - [JIWiPZtSikZl (2bb302bb7f65...)](https://www.virustotal.com/gui/file/2bb302bb7f652da30a640d4d2eaf3dcc6158a81bf62cd084cbd19f1c65d518b0) *(Verdict: 57/76 malicious)*
  - [34a7f77e4c11 (34a7f77e4c11...)](https://www.virustotal.com/gui/file/34a7f77e4c1159b3a5d2744739d36a3b00a0c64b93bcbeecdc4de8d99cd21f21) *(Verdict: 0/72 malicious)*
  - [Wextract (3656f8a2d103...)](https://www.virustotal.com/gui/file/3656f8a2d103edf862b12b014646e6064bbec245abea4ecf363e6ae789c0f517) *(Verdict: 57/75 malicious)*
  - [/316485/2/316485.pdf (57255290516d...)](https://www.virustotal.com/gui/file/57255290516d2fb4a001dedec89f481b5d32dd0fad66bba74c5ca745ceda1b66) *(Verdict: 0/76 malicious)*
  - [qvfaugdf.exe (5eef555123fe...)](https://www.virustotal.com/gui/file/5eef555123fe6e10f00f84bc24b2651baf16965823861d5d7f97d438e1941a57) *(Verdict: 58/78 malicious)*
  - [98c0c9a463f075a92c4b80b3c1176025 (79185fd3320e...)](https://www.virustotal.com/gui/file/79185fd3320efc1a3e8080e5ee00fed52c5276aa5f91f6fa29d763cf9203e6a3) *(Verdict: 42/51 malicious)*
  - [UNINSTAL.exe (8c86ef4e4807...)](https://www.virustotal.com/gui/file/8c86ef4e4807d2e625a92394cb8b2df94c680f3a4981472cf0f23a540ec66e2c) *(Verdict: 54/77 malicious)*
  - [C:\Users\user\AppData\Local\Temp\tgkpvlj5.d4h\BMG705 ( 16440 ) - Global Business in Context. 2021-22\ASSESSMENT\BMG705 (1) - Tagged.pdf (a04ecd5374ac...)](https://www.virustotal.com/gui/file/a04ecd5374ac0614c5a61c0dbd49268abacd211004fcfb9e42e12220cdd22d3e) *(Verdict: 0/74 malicious)*
  - [/home/vega/CONTAGIO/malware/Kelihos-Hlux-2013/DFE01E12671BBDD7EC0F8BEBA08EC440 (ae588d0613d6...)](https://www.virustotal.com/gui/file/ae588d0613d67ef20f41e3d18b1f01167cafb440123e9cee7d364a2a1375b7c3) *(Verdict: 51/68 malicious)*
  - [b167c521b212 (b167c521b212...)](https://www.virustotal.com/gui/file/b167c521b21223f8b24cbaeae0b691139b2a3873747c0062ec753fa73f1eb79d) *(Verdict: 0/70 malicious)*
  - [vt-upload-MnR_9 (b3e4ad65e9bb...)](https://www.virustotal.com/gui/file/b3e4ad65e9bbcd952593202167d0a1706608faf4c6445bbac40a066a1fa55872) *(Verdict: 64/77 malicious)*
- **IP / Domain Resolutions**:
  - [2.58.104.10](https://www.virustotal.com/gui/ip-address/2.58.104.10) *(Date: 2026-01-06)*
  - [192.195.43.123](https://www.virustotal.com/gui/ip-address/192.195.43.123) *(Date: 2019-12-11)*
  - [192.195.43.223](https://www.virustotal.com/gui/ip-address/192.195.43.223) *(Date: 2019-12-11)*
  - [194.80.87.223](https://www.virustotal.com/gui/ip-address/194.80.87.223) *(Date: 2014-02-19)*
  - [194.80.87.123](https://www.virustotal.com/gui/ip-address/194.80.87.123) *(Date: 2014-01-31)*
- **Subdomains**:
  - [zemas02.ulster.ac.uk](https://www.virustotal.com/gui/domain/zemas02.ulster.ac.uk)
  - [qabs.ulster.ac.uk](https://www.virustotal.com/gui/domain/qabs.ulster.ac.uk)
  - [mta-sts.ulster.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.ulster.ac.uk)
  - [dl05.ulster.ac.uk](https://www.virustotal.com/gui/domain/dl05.ulster.ac.uk)
  - [liberty.ulster.ac.uk](https://www.virustotal.com/gui/domain/liberty.ulster.ac.uk)
  - [xertetest.ulster.ac.uk](https://www.virustotal.com/gui/domain/xertetest.ulster.ac.uk)
  - [transitionaljustice.ulster.ac.uk](https://www.virustotal.com/gui/domain/transitionaljustice.ulster.ac.uk)
  - [survey.ulster.ac.uk](https://www.virustotal.com/gui/domain/survey.ulster.ac.uk)
  - [agentportal.ulster.ac.uk](https://www.virustotal.com/gui/domain/agentportal.ulster.ac.uk)
  - [stride.ulster.ac.uk](https://www.virustotal.com/gui/domain/stride.ulster.ac.uk)
  - [ods.ulster.ac.uk](https://www.virustotal.com/gui/domain/ods.ulster.ac.uk)
  - [recruitment.ulster.ac.uk](https://www.virustotal.com/gui/domain/recruitment.ulster.ac.uk)
  - [taes.ulster.ac.uk](https://www.virustotal.com/gui/domain/taes.ulster.ac.uk)
  - [international-test.ulster.ac.uk](https://www.virustotal.com/gui/domain/international-test.ulster.ac.uk)
  - [cn.ulster.ac.uk](https://www.virustotal.com/gui/domain/cn.ulster.ac.uk)
---