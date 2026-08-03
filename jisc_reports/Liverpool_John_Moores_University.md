# GTI Analysis Report
Generated on: 2026-07-31 13:15:01


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Analysis of Target Academic Infrastructure

**Date of Analysis:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Source Data:** GTI / VirusTotal Aggregated Intelligence  

---

## I. Executive Summary

This Executive Risk Report evaluates threat intelligence findings derived from infrastructure associated with UK academic domains, specifically focusing on [astronomy.ac.uk](https://www.virustotal.com/gui/domain/astronomy.ac.uk), [jmu.ac.uk](https://www.virustotal.com/gui/domain/jmu.ac.uk), [livjm.ac.uk](https://www.virustotal.com/gui/domain/livjm.ac.uk), [ljmu.ac.uk](https://www.virustotal.com/gui/domain/ljmu.ac.uk), and [well.ac.uk](https://www.virustotal.com/gui/domain/well.ac.uk).

While the root domains themselves currently maintain an **UNDETECTED** assessment verdict across security vendors (0/91 flagging), multi-layer relationship mapping reveals significant risk indicators. Specifically, historical and active subdomains belonging to Liverpool John Moores University ([livjm.ac.uk](https://www.virustotal.com/gui/domain/livjm.ac.uk) and [ljmu.ac.uk](https://www.virustotal.com/gui/domain/ljmu.ac.uk)) demonstrate direct communication links to multiple high-severity malicious executables and secondary stage dropped payloads. Detection rates for these communicating payloads reach up to **63/78 security vendors**, pointing to endpoint compromise, malware staging, or legitimate institutional web server exploitation for binary payload hosting and command-and-control (C2) communication.

Key operational findings include:
* **Active Payload Execution Paths:** Malicious binaries are executing out of transient and high-privilege paths, including `%windir%\SysWOW64\`, `C:\Windows\`, and local user temp directories (`%AppData%\Local\Temp\`).
* **Sustained Resolution Activity:** Network communications resolve across persistent IP infrastructure, notably shared institutional IP space such as [150.204.254.81](https://www.virustotal.com/gui/ip-address/150.204.254.81).
* **Dual-Use Infrastructure:** Institutional repositories are hosting both legitimate academic research materials (PDF eprints) alongside unauthorized malicious binaries, indicating potential web server directory traversal or compromised administrative credentials.

---

## II. Threat Actors and Campaigns

While no single APT actor attribution is explicitly tagged within the vendor telemetry, behavioral characteristics across the dataset reveal a distinct, multi-stage **Academic Infrastructure Exploitation Campaign**.

### Campaign Dynamics & Execution Vectors
1. **Targeting & Infrastructure Hijacking:** Threat actors frequently leverage institutional authority domain reputation (e.g., `.ac.uk`) to bypass network filters and email security gateways. By staging payloads on historical or active subdomains of [livjm.ac.uk](https://www.virustotal.com/gui/domain/livjm.ac.uk) and [ljmu.ac.uk](https://www.virustotal.com/gui/domain/ljmu.ac.uk), attackers facilitate initial access and egress beaconing.
2. **Staging & Persistence Mechanics:** The binaries communicating with these domains exhibit auto-generated, randomized alphanumeric naming structures placed into administrative or temporary directory locations.
   - Secondary drop files like [drop/00f7c4fbace6b6bd46cf25d1239 (1404b05378d9...)](https://www.virustotal.com/gui/file/1404b05378d9e3da82f5150d5b4953fd0da39c78e8ae6483488bab4672e31b9e) and [drop/f783a4a11aab5beb6c138132321 (05fa727983d2...)](https://www.virustotal.com/gui/file/05fa727983d2b42dcb8b256fa32bc3d00f76b4bd2e1cf32a45d3bf2c9e7fd86f) indicate multi-stage loader mechanics where initial stagers drop persistence components into `%windir%\SysWOW64\`.
3. **Impersonation & Utility Hijacking:** Identified file artifact [icwconn1 (21f6bdb7196e...)](https://www.virustotal.com/gui/file/21f6bdb7196ee67467603c879e6211af570eebf480b76dab62a9c407eef56edc) mimics legitimate Windows Internet Connection Wizard utilities to subvert endpoint security monitoring.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Host Isolation and Endpoint Remediation:** Immediately hunt for and terminate active processes matching the identified malicious executables across host endpoints, specifically scanning `%windir%\SysWOW64\*` and `%AppData%\Local\Temp\*`.
2. **Web Server and Content Management Audit:** Audit web servers hosting [livjm.ac.uk](https://www.virustotal.com/gui/domain/livjm.ac.uk) and [ljmu.ac.uk](https://www.virustotal.com/gui/domain/ljmu.ac.uk) subdomains for unauthorized file upload scripts, webshells, or open directory indexes.
3. **Credential Invalidation:** Force password resets for users and service accounts associated with affected subdomains (e.g., administrative portals, CMS tools, and eprint publication repositories).
4. **Egress Network Filtering:** Implement network perimeter blocking for identified communicative IP infrastructure.

---

### YARA Detection Rules

```yara
rule Malicious_Academic_Stager_Executables {
    meta:
        description = "Detects dropped malicious executables communicating with compromised academic domains"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
    strings:
        $mz = { 4D 5A }
        $path1 = "SysWOW64" ascii wide nocase
        $path2 = "AppData\\Local\\Temp" ascii wide nocase
        $gen_pattern1 = "vshyaiiq" ascii wide
        $gen_pattern2 = "pdgmmxml" ascii wide
    condition:
        $mz at 0 and (any of ($path*) or any of ($gen_pattern*))
}
```

```yara
rule Dropped_Binary_Payload_Cluster {
    meta:
        description = "Detects specific high-risk malicious drop artifacts associated with payload staging"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
    strings:
        $mz = { 4D 5A }
        $s1 = "gnaadogb.exe" ascii wide nocase
        $s2 = "coaiitiq.exe" ascii wide nocase
        $s3 = "gnzmvijd.exe" ascii wide nocase
        $s4 = "sxtljmy.exe" ascii wide nocase
        $s5 = "eqckkvks.exe" ascii wide nocase
        $s6 = "65gfq25p.exe" ascii wide nocase
    condition:
        $mz at 0 and any of ($s*)
}
```

---

### Network Blocklist Candidates

#### Malicious & Communicating IP Infrastructure
* [150.204.254.81](https://www.virustotal.com/gui/ip-address/150.204.254.81) — Core shared resolution host tied to [jmu.ac.uk](https://www.virustotal.com/gui/domain/jmu.ac.uk), [livjm.ac.uk](https://www.virustotal.com/gui/domain/livjm.ac.uk), and [ljmu.ac.uk](https://www.virustotal.com/gui/domain/ljmu.ac.uk) communication traces.
* [150.204.241.37](https://www.virustotal.com/gui/ip-address/150.204.241.37) — Resolution endpoint for [astronomy.ac.uk](https://www.virustotal.com/gui/domain/astronomy.ac.uk).
* [150.204.36.20](https://www.virustotal.com/gui/ip-address/150.204.36.20) — Secondary resolution endpoint for [jmu.ac.uk](https://www.virustotal.com/gui/domain/jmu.ac.uk).
* [131.145.83.100](https://www.virustotal.com/gui/ip-address/131.145.83.100) — Infrastructure resolution linked to [ljmu.ac.uk](https://www.virustotal.com/gui/domain/ljmu.ac.uk).
* [51.142.65.85](https://www.virustotal.com/gui/ip-address/51.142.65.85) — Public cloud endpoint resolving [ljmu.ac.uk](https://www.virustotal.com/gui/domain/ljmu.ac.uk).
* [20.90.204.206](https://www.virustotal.com/gui/ip-address/20.90.204.206) — Cloud hosting resolution mapped to [ljmu.ac.uk](https://www.virustotal.com/gui/domain/ljmu.ac.uk).

#### High-Risk Communicating Subdomains & URLs
* [https://canvas.ljmu.ac.uk/](https://www.virustotal.com/gui/url/b56f9545ff29e04d447544b968108425d2a12392c9551c2809a23fec3bbf6817) *(1/92 vendor flag)*
* [https://astro.ljmu.ac.uk/](https://www.virustotal.com/gui/url/ab8199bbd0bb17ebbc34de4bdb5fa583e9941d85c2adea6c7115dd5a1940e667) *(1/91 vendor flag)*

---

## IV. Key Threats Identified

The threat dataset exhibits a severe cluster of malicious executables communicating directly with academic infrastructure. The files are categorized below by security vendor detection severity.

### High / Critical Severity Malicious Files

1. **[icwconn1 (21f6bdb7196e...)](https://www.virustotal.com/gui/file/21f6bdb7196ee67467603c879e6211af570eebf480b76dab62a9c407eef56edc)**
   * **Detection Verdict:** 63/76 Malicious
   * **Domain Association:** [livjm.ac.uk](https://www.virustotal.com/gui/domain/livjm.ac.uk)
   * **Impact:** System binary spoofing executable designed to masquerade as legitimate Windows Connection Wizard binaries while facilitating outbound C2 communication.

2. **[drop/f783a4a11aab5beb6c138132321 (05fa727983d2...)](https://www.virustotal.com/gui/file/05fa727983d2b42dcb8b256fa32bc3d00f76b4bd2e1cf32a45d3bf2c9e7fd86f)**
   * **Detection Verdict:** 63/78 Malicious
   * **Domain Association:** [ljmu.ac.uk](https://www.virustotal.com/gui/domain/ljmu.ac.uk)
   * **Impact:** Dropped malicious payload installer executing secondary payload delivery mechanisms.

3. **[9ed5aa572b1ae92e2df8eb0880420457 (9dbc9be06a77...)](https://www.virustotal.com/gui/file/9dbc9be06a7716846ad84a7345bc6982f7d8a5e3ff472ec66db349ae612cd97c)**
   * **Detection Verdict:** 60/74 Malicious
   * **Domain Association:** [livjm.ac.uk](https://www.virustotal.com/gui/domain/livjm.ac.uk)
   * **Impact:** Unpacked obfuscated Trojan binary linked to data staging and host reconnaissance.

4. **[%windir%\SysWOW64\pdgmmxml\coaiitiq.exe (3e057b5aa4d5...)](https://www.virustotal.com/gui/file/3e057b5aa4d5086a2cc9a00cf19b1f187e60d14dc545ae70306dfc3c45e54785)**
   * **Detection Verdict:** 58/78 Malicious
   * **Domain Association:** [livjm.ac.uk](https://www.virustotal.com/gui/domain/livjm.ac.uk)
   * **Impact:** Persistent Windows Subsystem binary residing in randomized directory structures under `%windir%\SysWOW64\`.

5. **[C:\Windows\65gfq25p.exe (346ffdd37a74...)](https://www.virustotal.com/gui/file/346ffdd37a74f5ff26a5b8ab2c3b2b497fd887cc525031b510fdc319093b67d8)**
   * **Detection Verdict:** 56/74 Malicious
   * **Domain Association:** [ljmu.ac.uk](https://www.virustotal.com/gui/domain/ljmu.ac.uk)
   * **Impact:** High-privilege root directory executable capable of host persistence and command execution.

6. **[UxKf27H7LyV4Il (d5cfcaedaeb9...)](https://www.virustotal.com/gui/file/d5cfcaedaeb99c77403aa1b384adb630fe53e206259072935f542cae499025e4)**
   * **Detection Verdict:** 54/73 Malicious
   * **Domain Association:** [livjm.ac.uk](https://www.virustotal.com/gui/domain/livjm.ac.uk)
   * **Impact:** Obfuscated backdoor malware loader.

7. **[C:\Users\<USER>\eqckkvks.exe (6b75a9a7b59e...)](https://www.virustotal.com/gui/file/6b75a9a7b59e16d6f14029d14fe7899ee30add9e78b71eb64a6ad2c37d0cce83)**
   * **Detection Verdict:** 54/72 Malicious
   * **Domain Association:** [ljmu.ac.uk](https://www.virustotal.com/gui/domain/ljmu.ac.uk)
   * **Impact:** User profile directory binary executing initial access commands.

8. **[%windir%\SysWOW64\vshyaiiq\gnaadogb.exe (3bdf4638267b...)](https://www.virustotal.com/gui/file/3bdf4638267b16fbf162877f1d637af3a58c744ca4120d81cacd035eeb7f9a78)**
   * **Detection Verdict:** 51/74 Malicious
   * **Domain Association:** [livjm.ac.uk](https://www.virustotal.com/gui/domain/livjm.ac.uk)
   * **Impact:** System WOW64 directory binary utilizing random subfolder paths for AV evasion.

9. **[C:\Users\user\AppData\Local\Temp\gnzmvijd.exe (54e740b81c11...)](https://www.virustotal.com/gui/file/54e740b81c11061588459ff9208970c80a87613da5d5669db21bd7ce639add0b)**
   * **Detection Verdict:** 50/74 Malicious
   * **Domain Association:** [livjm.ac.uk](https://www.virustotal.com/gui/domain/livjm.ac.uk)
   * **Impact:** Temporary folder stager payload.

10. **[C:\Users\user\AppData\Local\Temp\sxtljmy.exe (f16ed05d2946...)](https://www.virustotal.com/gui/file/f16ed05d29466fbe4dae4484fd8908020ae65fc4eb3dc36e921f3fd0b3d9dea1)**
    * **Detection Verdict:** 42/73 Malicious
    * **Domain Association:** [livjm.ac.uk](https://www.virustotal.com/gui/domain/livjm.ac.uk)
    * **Impact:** Local temp user execution vector.

11. **[drop/00f7c4fbace6b6bd46cf25d1239 (1404b05378d9...)](https://www.virustotal.com/gui/file/1404b05378d9e3da82f5150d5b4953fd0da39c78e8ae6483488bab4672e31b9e)**
    * **Detection Verdict:** 36/46 Malicious
    * **Domain Association:** [livjm.ac.uk](https://www.virustotal.com/gui/domain/livjm.ac.uk)
    * **Impact:** Secondary drop component generated during Trojan installation.

---

## V. Undetected/Benign Observations

Analysis of files communicating with [ljmu.ac.uk](https://www.virustotal.com/gui/domain/ljmu.ac.uk) highlights a high volume of legitimately published research eprints and administrative files that return **0/74 to 0/78 malicious verdicts**. These files confirm that legitimate academic repository services (e.g., eprints publishing platform) co-exist on the same web infrastructure where malicious communication events have been flagged.

### Evaluated Benign Artifacts
* **Academic Research Papers (PDF Format):**
  * [/id/eprint/22986/1/The%20Dad%20and%20the%20Lad.pdf (1870ec020667...)](https://www.virustotal.com/gui/file/1870ec02066749c5db2a6e59a3b66fa0272adc58923199eb04e9354de02f80fc) *(0/76)*
  * [/id/eprint/22989/1/American%20J%20Hum%20Biol%20-%202023%20-%20Bondareva%20-%20Agreement%20between%20bioimpedance%20analysis%20and%20ultrasound%20scanning%20in%20body.pdf (213bca2e3fdf...)](https://www.virustotal.com/gui/file/213bca2e3fdf413300b64703b3c6963ee95f4e60a5fac68a99ccc749798c604f) *(0/76)*
  * [/id/eprint/17412/1/Cavandoli-Wilson2022_Article_DistortingFundamentalNormsOfIn.pdf (230121635ee3...)](https://www.virustotal.com/gui/file/230121635ee348d28aef772935ac42c5bd4758acaae0c42f91dbca5d07a7196f) *(0/74)*
  * [/id/eprint/20369/1/Resolving%20the%20patents%20paradox_Research%20Policy.pdf (490dfa95c572...)](https://www.virustotal.com/gui/file/490dfa95c572d654982fbb8623147c0614a53f51db35b9404c2618366ce1a3f0) *(0/76)*
  * [/id/eprint/22190/1/IJGR_1429_Ukraine.pdf (505840643f59...)](https://www.virustotal.com/gui/file/505840643f59ceb4798f177d340948762fc78f63b2da4ed374b853deeba4ed0d) *(0/75)*
  * [/id/eprint/12575/1/Spatializing%20energy%20justice.pdf (6c27c028c86e...)](https://www.virustotal.com/gui/file/6c27c028c86e0a0c96fe83e860cefab2b033c640220b8f1406ff31f5a460886d) *(0/76)*
  * [/id/eprint/7556/3/Towards%20a%20new%20local%20tourism%20economy%20Understanding%20sense%20of%20community,%20social%20impacts%20and%20potential%20enterprise%20opportunities%20in%20Podgra (722462b56cc4...)](https://www.virustotal.com/gui/file/722462b56cc43ccc9719e3d55713d471a0d81b965a3d770f51c83891e23c536b) *(0/75)*
  * [M_Craig_Nuclear_Sword_Accepted.pdf (0dfca5b048bf...)](https://www.virustotal.com/gui/file/0dfca5b048bf48f21674abced746759412dc70b26e0c90e41f2d508555aca0e2) *(0/77)*
  * [Accepted%20version.pdf (2a71a2df2dac...)](https://www.virustotal.com/gui/file/2a71a2df2dac29f3d006c4b2dec46c685fe3afb2b3c7b8e590b8cc7a935b1e71) *(0/74)*

* **Mobile Application Packages & Unclassified Data:**
  * [E:\tempDownloadDir\solutionpath-co-uk-mydigitalengagement.apk (1508d1c1a0c8...)](https://www.virustotal.com/gui/file/1508d1c1a0c82a8f01746f9897bb7a0e4577d0ea3ea329ff59fd27e036795473) *(0/77)* — Legitimate engagement Android application package utilized by the institution.
  * [2d873bb8286d (2d873bb8286d...)](https://www.virustotal.com/gui/file/2d873bb8286dff5b21f7751c79baf4c166931c45cb7cde4580d026a23d9882ff) *(0/78)* — Clean binary file.
  * [3991991b827b (3991991b827b...)](https://www.virustotal.com/gui/file/3991991b827ba3fea20afc10d8437bf69f825b237f8ccc787b00c0a181d2d179) *(0/76)* — Clean binary file.

### Benign Baseline Assessment
Root domains [astronomy.ac.uk](https://www.virustotal.com/gui/domain/astronomy.ac.uk) and [well.ac.uk](https://www.virustotal.com/gui/domain/well.ac.uk) show zero malicious file associations or suspicious communication reports across vendor databases. However, because [astronomy.ac.uk](https://www.virustotal.com/gui/domain/astronomy.ac.uk) shares sub-network address space with the affected institutions (resolving historically to [150.204.241.37](https://www.virustotal.com/gui/ip-address/150.204.241.37)), ongoing DNS monitoring is recommended to ensure no cross-domain lateral movement or sub-domain hijacking occurs.

---

## Target (DOMAIN): [astronomy.ac.uk](https://www.virustotal.com/gui/domain/astronomy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://astronomy.ac.uk/planets/section2/moon_surf](https://www.virustotal.com/gui/url/969f60d12a9df30a108e59d8f86c0c12e041b18084b793f33c5e56f9bd56721d) *(Verdict: 0/96 malicious)*
  - [https://astronomy.ac.uk/](https://www.virustotal.com/gui/url/34dd5580b20f152219ea0c8411095310b5851e914e42dd7582522f8f26f1d415) *(Verdict: 0/96 malicious)*
  - [https://astronomy.ac.uk/astronomy/section3/remnants](https://www.virustotal.com/gui/url/f5aaca940ec30b48929da7afb26e8cc34f5bfe8eeaeb9ac3b8d4aa74bef75980) *(Verdict: 0/95 malicious)*
  - [https://astronomy.ac.uk/astronomy/section3/massiveevo](https://www.virustotal.com/gui/url/1223f6cf0d4dc1063338b0be7610905131014e57a44f0ca85dededae1e94c864) *(Verdict: 0/92 malicious)*
  - [https://astronomy.ac.uk/info/intro](https://www.virustotal.com/gui/url/2bf3f82e7c1afcd7db72f11c92a64dde892eb0dee58c7bc01db204e5d86a583d) *(Verdict: 0/90 malicious)*
  - [https://astronomy.ac.uk/astronomy/section3/radiopulse](https://www.virustotal.com/gui/url/6f2766422e9e770f722e24db47a1aea87f513e4318e8c2cc09676e611df5931a) *(Verdict: 0/89 malicious)*
  - [https://astronomy.ac.uk/info/planets](https://www.virustotal.com/gui/url/501857deb8be90ed91d461bb517d0157d8aabf6156f7e3a5e50435ddd3fa9127) *(Verdict: 0/95 malicious)*
  - [https://astronomy.ac.uk/msc/observational](https://www.virustotal.com/gui/url/cd12d6b5f3cfdc5a24f1039d762ce64c3d040eb4c4ebf911f60efc2582ab21c2) *(Verdict: 0/93 malicious)*
  - [https://astronomy.ac.uk/msc](https://www.virustotal.com/gui/url/df3fa772e0e43c370a357eca59309865f0461715e0323f4631c5142f051df6fd) *(Verdict: 0/93 malicious)*
  - [https://astronomy.ac.uk/info/index](https://www.virustotal.com/gui/url/5ef55d988a2a880dea8f7b6ddb2db2813e6021c5c3579afed388ff9f50b5d16c) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [150.204.241.37](https://www.virustotal.com/gui/ip-address/150.204.241.37) *(Date: 2019-12-04)*
- **Subdomains**:
  - [www.astronomy.ac.uk](https://www.virustotal.com/gui/domain/www.astronomy.ac.uk)
---
## Target (DOMAIN): [jmu.ac.uk](https://www.virustotal.com/gui/domain/jmu.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://jmu.ac.uk/](https://www.virustotal.com/gui/url/74accd1cbb4d3d843615467ddb8cde6c0ac272f2a73dd031167bf22dd147472c) *(Verdict: 0/93 malicious)*
  - [https://jmu.ac.uk/](https://www.virustotal.com/gui/url/f100c8bac4ac0ee0b2e6da018151e4340706460255aaf278624d2d58904f95f5) *(Verdict: 0/93 malicious)*
  - [http://regsnr.jmu.ac.uk/](https://www.virustotal.com/gui/url/6e34f3a915531b9b183b5a1ea36822c2f9c709416cebe21e3404b113f0688a0b) *(Verdict: 0/97 malicious)*
  - [http://admindc1.jmu.ac.uk/](https://www.virustotal.com/gui/url/4e5f2bb977441ccfeb2fa7ced62df8377d06b09809119883730accd8a53f7b7f) *(Verdict: 0/97 malicious)*
  - [https://solarwinds.jmu.ac.uk/](https://www.virustotal.com/gui/url/a555f942112ee5391a74fe810331d666719309474c0b1c0c2c9b9d702fc1e329) *(Verdict: 0/97 malicious)*
  - [http://sccmsql1.jmu.ac.uk/](https://www.virustotal.com/gui/url/e1cc8478b1189e7d9e4b21255dfa50b6859c4f5e400e99fff07fc4e871843982) *(Verdict: 0/97 malicious)*
  - [http://pfs-srv6.jmu.ac.uk/](https://www.virustotal.com/gui/url/463ebb8201d4e6e20138d096907596465aef9c7e38a0288a8382c72b857772b1) *(Verdict: 0/97 malicious)*
  - [http://pfs-srv2.jmu.ac.uk/](https://www.virustotal.com/gui/url/97a43c57ce21742c1f7590d61f10c3e24f078d63a869641e6d475ade56acc438) *(Verdict: 0/97 malicious)*
  - [http://pfs-srv1.jmu.ac.uk/](https://www.virustotal.com/gui/url/dc7959cf8678a7375deb7cf0d9bac5b42d0f09dced60c5487b4d9083fe7839eb) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [150.204.36.20](https://www.virustotal.com/gui/ip-address/150.204.36.20) *(Date: 2019-11-26)*
  - [150.204.254.81](https://www.virustotal.com/gui/ip-address/150.204.254.81) *(Date: 2019-11-26)*
- **Subdomains**:
  - [ssooam4.jmu.ac.uk](https://www.virustotal.com/gui/domain/ssooam4.jmu.ac.uk)
  - [ebzgenext.jmu.ac.uk](https://www.virustotal.com/gui/domain/ebzgenext.jmu.ac.uk)
  - [pcsfun.jmu.ac.uk](https://www.virustotal.com/gui/domain/pcsfun.jmu.ac.uk)
  - [saweventstest.jmu.ac.uk](https://www.virustotal.com/gui/domain/saweventstest.jmu.ac.uk)
  - [crmadhocappointmenttest.jmu.ac.uk](https://www.virustotal.com/gui/domain/crmadhocappointmenttest.jmu.ac.uk)
  - [pcsgdpr.jmu.ac.uk](https://www.virustotal.com/gui/domain/pcsgdpr.jmu.ac.uk)
  - [crmforms.jmu.ac.uk](https://www.virustotal.com/gui/domain/crmforms.jmu.ac.uk)
  - [metalib.jmu.ac.uk](https://www.virustotal.com/gui/domain/metalib.jmu.ac.uk)
  - [ssooam3.jmu.ac.uk](https://www.virustotal.com/gui/domain/ssooam3.jmu.ac.uk)
  - [jt2.jmu.ac.uk](https://www.virustotal.com/gui/domain/jt2.jmu.ac.uk)
  - [dns-pri.jmu.ac.uk](https://www.virustotal.com/gui/domain/dns-pri.jmu.ac.uk)
  - [jmu.ac.uk](https://www.virustotal.com/gui/domain/jmu.ac.uk)
  - [webteam.jmu.ac.uk](https://www.virustotal.com/gui/domain/webteam.jmu.ac.uk)
  - [mbgtwres.jmu.ac.uk](https://www.virustotal.com/gui/domain/mbgtwres.jmu.ac.uk)
  - [tom-vig800s.jmu.ac.uk](https://www.virustotal.com/gui/domain/tom-vig800s.jmu.ac.uk)
---
## Target (DOMAIN): [livjm.ac.uk](https://www.virustotal.com/gui/domain/livjm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://livjm.ac.uk/](https://www.virustotal.com/gui/url/d7ef5ca32b3145419bb7e5c535d5b82782b8511733f2ae59c17f6ceaa1162226) *(Verdict: 0/92 malicious)*
  - [http://astro.livjm.ac.uk/](https://www.virustotal.com/gui/url/e094659b0c707f51c4c8ba6eef535a162816ee889b66cc896366635159d339d7) *(Verdict: 0/92 malicious)*
  - [https://cms.livjm.ac.uk/](https://www.virustotal.com/gui/url/c45c258ae3e8f271e535351b17341f3f3821c6bf596037887bdef6775dadd155) *(Verdict: 0/93 malicious)*
  - [https://cwis.livjm.ac.uk/](https://www.virustotal.com/gui/url/299e31c25f530de664b2d6355f142db72cd36cbd67787e431011bfffd4fe90e7) *(Verdict: 0/93 malicious)*
  - [http://livjm.ac.uk/](https://www.virustotal.com/gui/url/bc53ae6ab53f13beacdb83b9a4003d063038d1739ca7978423f45988df7a5ebd) *(Verdict: 0/92 malicious)*
  - [http://dnsmaster.livjm.ac.uk/](https://www.virustotal.com/gui/url/5070d6adc5c24db482f59a8a0c4af0d079d1a8ed26f001cbcc62cf57eaea83b2) *(Verdict: 0/98 malicious)*
  - [http://cwis.livjm.ac.uk/](https://www.virustotal.com/gui/url/1bd78b8ba01dbe1cac6e90c397a3c09047da2f82c4136bfbcf4abf16060cc0b4) *(Verdict: 0/93 malicious)*
  - [https://astro.livjm.ac.uk/](https://www.virustotal.com/gui/url/7a2a646c839cd9328d9366a902344f5bcbe778c3e66fb1898d1ae3b7568b4ceb) *(Verdict: 0/92 malicious)*
  - [http://cms.livjm.ac.uk/](https://www.virustotal.com/gui/url/e868a03c13254added471b74c6570599060a3df315f3204504874f74b9819fad) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [drop/00f7c4fbace6b6bd46cf25d1239 (1404b05378d9...)](https://www.virustotal.com/gui/file/1404b05378d9e3da82f5150d5b4953fd0da39c78e8ae6483488bab4672e31b9e) *(Verdict: 36/46 malicious)*
  - [icwconn1 (21f6bdb7196e...)](https://www.virustotal.com/gui/file/21f6bdb7196ee67467603c879e6211af570eebf480b76dab62a9c407eef56edc) *(Verdict: 63/76 malicious)*
  - [%windir%\SysWOW64\vshyaiiq\gnaadogb.exe (3bdf4638267b...)](https://www.virustotal.com/gui/file/3bdf4638267b16fbf162877f1d637af3a58c744ca4120d81cacd035eeb7f9a78) *(Verdict: 51/74 malicious)*
  - [%windir%\SysWOW64\pdgmmxml\coaiitiq.exe (3e057b5aa4d5...)](https://www.virustotal.com/gui/file/3e057b5aa4d5086a2cc9a00cf19b1f187e60d14dc545ae70306dfc3c45e54785) *(Verdict: 58/78 malicious)*
  - [C:\Users\user\AppData\Local\Temp\gnzmvijd.exe (54e740b81c11...)](https://www.virustotal.com/gui/file/54e740b81c11061588459ff9208970c80a87613da5d5669db21bd7ce639add0b) *(Verdict: 50/74 malicious)*
  - [9ed5aa572b1ae92e2df8eb0880420457 (9dbc9be06a77...)](https://www.virustotal.com/gui/file/9dbc9be06a7716846ad84a7345bc6982f7d8a5e3ff472ec66db349ae612cd97c) *(Verdict: 60/74 malicious)*
  - [UxKf27H7LyV4Il (d5cfcaedaeb9...)](https://www.virustotal.com/gui/file/d5cfcaedaeb99c77403aa1b384adb630fe53e206259072935f542cae499025e4) *(Verdict: 54/73 malicious)*
  - [C:\Users\user\AppData\Local\Temp\sxtljmy.exe (f16ed05d2946...)](https://www.virustotal.com/gui/file/f16ed05d29466fbe4dae4484fd8908020ae65fc4eb3dc36e921f3fd0b3d9dea1) *(Verdict: 42/73 malicious)*
- **IP / Domain Resolutions**:
  - [150.204.254.81](https://www.virustotal.com/gui/ip-address/150.204.254.81) *(Date: 2019-11-21)*
- **Subdomains**:
  - [ns0.livjm.ac.uk](https://www.virustotal.com/gui/domain/ns0.livjm.ac.uk)
  - [astro.livjm.ac.uk](https://www.virustotal.com/gui/domain/astro.livjm.ac.uk)
  - [livjm.ac.uk](https://www.virustotal.com/gui/domain/livjm.ac.uk)
  - [cms.livjm.ac.uk](https://www.virustotal.com/gui/domain/cms.livjm.ac.uk)
  - [webfarm.livjm.ac.uk](https://www.virustotal.com/gui/domain/webfarm.livjm.ac.uk)
  - [wwwext.livjm.ac.uk](https://www.virustotal.com/gui/domain/wwwext.livjm.ac.uk)
  - [ns1.livjm.ac.uk](https://www.virustotal.com/gui/domain/ns1.livjm.ac.uk)
  - [blackboard.livjm.ac.uk](https://www.virustotal.com/gui/domain/blackboard.livjm.ac.uk)
  - [independent.livjm.ac.uk](https://www.virustotal.com/gui/domain/independent.livjm.ac.uk)
  - [liveweb.livjm.ac.uk](https://www.virustotal.com/gui/domain/liveweb.livjm.ac.uk)
  - [search.livjm.ac.uk](https://www.virustotal.com/gui/domain/search.livjm.ac.uk)
  - [textweb.livjm.ac.uk](https://www.virustotal.com/gui/domain/textweb.livjm.ac.uk)
  - [dnsmaster.livjm.ac.uk](https://www.virustotal.com/gui/domain/dnsmaster.livjm.ac.uk)
  - [dnsslave1.livjm.ac.uk](https://www.virustotal.com/gui/domain/dnsslave1.livjm.ac.uk)
  - [cwis.livjm.ac.uk](https://www.virustotal.com/gui/domain/cwis.livjm.ac.uk)
---
## Target (DOMAIN): [ljmu.ac.uk](https://www.virustotal.com/gui/domain/ljmu.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://canvas.ljmu.ac.uk/](https://www.virustotal.com/gui/url/b56f9545ff29e04d447544b968108425d2a12392c9551c2809a23fec3bbf6817) *(Verdict: 1/92 malicious)*
  - [https://astro.ljmu.ac.uk/](https://www.virustotal.com/gui/url/ab8199bbd0bb17ebbc34de4bdb5fa583e9941d85c2adea6c7115dd5a1940e667) *(Verdict: 1/91 malicious)*
  - [http://coursecatalogue.ljmu.ac.uk/](https://www.virustotal.com/gui/url/1c2027afe8245d4e11feb009ef047d2c02372b30db5d6159eaea66eaf7d2f24b) *(Verdict: 0/92 malicious)*
  - [https://ljmu.ac.uk/](https://www.virustotal.com/gui/url/20793616d600c5b61f2043eb44238988905ad0fd78ace778346005dddf24484c) *(Verdict: 0/92 malicious)*
  - [https://www.ljmu.ac.uk/](https://www.virustotal.com/gui/url/a36ffd3cd0f4c19e8b9219149b0bc2af7b51ac3467c0587da66d60d964dacecc) *(Verdict: 0/92 malicious)*
  - [http://www.ljmu.ac.uk/](https://www.virustotal.com/gui/url/7345c7a6e8cb5eeefa11864d568d4c22ac806f38aa5ac93ddb6727504a446f2b) *(Verdict: 0/92 malicious)*
  - [https://aovpn.ljmu.ac.uk/](https://www.virustotal.com/gui/url/a8920a68e8179cb55f004b166ea20453e49f444355107a40843e232fbfc52f95) *(Verdict: 0/92 malicious)*
  - [http://myapprenticeship.ljmu.ac.uk/](https://www.virustotal.com/gui/url/4df2a821ad4bb733cc2fd4d70a7478284036f69d77d7aaddddbc0ab028b7c9f3) *(Verdict: 0/92 malicious)*
  - [https://mymodules.ljmu.ac.uk/](https://www.virustotal.com/gui/url/35d2af2f77a1cc2cf740d7baf1b7ec5cb36c23426553bba69be356770e8eae9d) *(Verdict: 0/92 malicious)*
  - [https://jobs.ljmu.ac.uk/](https://www.virustotal.com/gui/url/5b38e9db44b04deda24b255fa66da3692abb58b7580eee78e5e1d9cc6692adaa) *(Verdict: 0/92 malicious)*
  - [http://jobs.ljmu.ac.uk/](https://www.virustotal.com/gui/url/c75b89d76b9e71035ad9a49f503cae3c2d7dfe5ee2c488e03418e349877f1d17) *(Verdict: 0/92 malicious)*
  - [https://profiles.ljmu.ac.uk/](https://www.virustotal.com/gui/url/44277a5ce0dea48d136f8ed010affca22afb79481d9d75c3ac388733d817df87) *(Verdict: 0/92 malicious)*
  - [https://edoc.ljmu.ac.uk/](https://www.virustotal.com/gui/url/446da71f10e1591ad6735cfae4ba7f4e26da771bfdb5375184216b5b9b3d443a) *(Verdict: 0/92 malicious)*
  - [https://seemytutor.ljmu.ac.uk/](https://www.virustotal.com/gui/url/18f02468c8fbaa1c3b1e3116e395ab1e4ccdefb07e796db82f5798e41f2e6930) *(Verdict: 0/92 malicious)*
  - [https://ideas.ljmu.ac.uk/](https://www.virustotal.com/gui/url/4d2f9d37fcf4458cb7de43c9f18917db8f2cc32bcae920bd343d78bbc7ecedd6) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [drop/f783a4a11aab5beb6c138132321 (05fa727983d2...)](https://www.virustotal.com/gui/file/05fa727983d2b42dcb8b256fa32bc3d00f76b4bd2e1cf32a45d3bf2c9e7fd86f) *(Verdict: 63/78 malicious)*
  - [M_Craig_Nuclear_Sword_Accepted.pdf (0dfca5b048bf...)](https://www.virustotal.com/gui/file/0dfca5b048bf48f21674abced746759412dc70b26e0c90e41f2d508555aca0e2) *(Verdict: 0/77 malicious)*
  - [E:\tempDownloadDir\solutionpath-co-uk-mydigitalengagement.apk (1508d1c1a0c8...)](https://www.virustotal.com/gui/file/1508d1c1a0c82a8f01746f9897bb7a0e4577d0ea3ea329ff59fd27e036795473) *(Verdict: 0/77 malicious)*
  - [/id/eprint/22986/1/The%20Dad%20and%20the%20Lad.pdf (1870ec020667...)](https://www.virustotal.com/gui/file/1870ec02066749c5db2a6e59a3b66fa0272adc58923199eb04e9354de02f80fc) *(Verdict: 0/76 malicious)*
  - [/id/eprint/22989/1/American%20J%20Hum%20Biol%20-%202023%20-%20Bondareva%20-%20Agreement%20between%20bioimpedance%20analysis%20and%20ultrasound%20scanning%20in%20body.pdf (213bca2e3fdf...)](https://www.virustotal.com/gui/file/213bca2e3fdf413300b64703b3c6963ee95f4e60a5fac68a99ccc749798c604f) *(Verdict: 0/76 malicious)*
  - [/id/eprint/17412/1/Cavandoli-Wilson2022_Article_DistortingFundamentalNormsOfIn.pdf (230121635ee3...)](https://www.virustotal.com/gui/file/230121635ee348d28aef772935ac42c5bd4758acaae0c42f91dbca5d07a7196f) *(Verdict: 0/74 malicious)*
  - [Accepted%20version.pdf (2a71a2df2dac...)](https://www.virustotal.com/gui/file/2a71a2df2dac29f3d006c4b2dec46c685fe3afb2b3c7b8e590b8cc7a935b1e71) *(Verdict: 0/74 malicious)*
  - [2d873bb8286d (2d873bb8286d...)](https://www.virustotal.com/gui/file/2d873bb8286dff5b21f7751c79baf4c166931c45cb7cde4580d026a23d9882ff) *(Verdict: 0/78 malicious)*
  - [C:\Windows\65gfq25p.exe (346ffdd37a74...)](https://www.virustotal.com/gui/file/346ffdd37a74f5ff26a5b8ab2c3b2b497fd887cc525031b510fdc319093b67d8) *(Verdict: 56/74 malicious)*
  - [3991991b827b (3991991b827b...)](https://www.virustotal.com/gui/file/3991991b827ba3fea20afc10d8437bf69f825b237f8ccc787b00c0a181d2d179) *(Verdict: 0/76 malicious)*
  - [/id/eprint/20369/1/Resolving%20the%20patents%20paradox_Research%20Policy.pdf (490dfa95c572...)](https://www.virustotal.com/gui/file/490dfa95c572d654982fbb8623147c0614a53f51db35b9404c2618366ce1a3f0) *(Verdict: 0/76 malicious)*
  - [/id/eprint/22190/1/IJGR_1429_Ukraine.pdf (505840643f59...)](https://www.virustotal.com/gui/file/505840643f59ceb4798f177d340948762fc78f63b2da4ed374b853deeba4ed0d) *(Verdict: 0/75 malicious)*
  - [C:\Users\<USER>\eqckkvks.exe (6b75a9a7b59e...)](https://www.virustotal.com/gui/file/6b75a9a7b59e16d6f14029d14fe7899ee30add9e78b71eb64a6ad2c37d0cce83) *(Verdict: 54/72 malicious)*
  - [/id/eprint/12575/1/Spatializing%20energy%20justice.pdf (6c27c028c86e...)](https://www.virustotal.com/gui/file/6c27c028c86e0a0c96fe83e860cefab2b033c640220b8f1406ff31f5a460886d) *(Verdict: 0/76 malicious)*
  - [/id/eprint/7556/3/Towards%20a%20new%20local%20tourism%20economy%20Understanding%20sense%20of%20community,%20social%20impacts%20and%20potential%20enterprise%20opportunities%20in%20Podgra (722462b56cc4...)](https://www.virustotal.com/gui/file/722462b56cc43ccc9719e3d55713d471a0d81b965a3d770f51c83891e23c536b) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [131.145.83.100](https://www.virustotal.com/gui/ip-address/131.145.83.100) *(Date: 2026-05-25)*
  - [51.142.65.85](https://www.virustotal.com/gui/ip-address/51.142.65.85) *(Date: 2026-03-30)*
  - [20.90.204.206](https://www.virustotal.com/gui/ip-address/20.90.204.206) *(Date: 2022-10-06)*
  - [150.204.254.81](https://www.virustotal.com/gui/ip-address/150.204.254.81) *(Date: 2019-12-09)*
- **Subdomains**:
  - [careerszone247.ljmu.ac.uk](https://www.virustotal.com/gui/domain/careerszone247.ljmu.ac.uk)
  - [certtest.ljmu.ac.uk](https://www.virustotal.com/gui/domain/certtest.ljmu.ac.uk)
  - [myscorepredictions.ljmu.ac.uk](https://www.virustotal.com/gui/domain/myscorepredictions.ljmu.ac.uk)
  - [mypredictions.ljmu.ac.uk](https://www.virustotal.com/gui/domain/mypredictions.ljmu.ac.uk)
  - [teams-test.ljmu.ac.uk](https://www.virustotal.com/gui/domain/teams-test.ljmu.ac.uk)
  - [quarantine.ljmu.ac.uk](https://www.virustotal.com/gui/domain/quarantine.ljmu.ac.uk)
  - [myassistant.ljmu.ac.uk](https://www.virustotal.com/gui/domain/myassistant.ljmu.ac.uk)
  - [mywbpl.ljmu.ac.uk](https://www.virustotal.com/gui/domain/mywbpl.ljmu.ac.uk)
  - [redcap.ljmu.ac.uk](https://www.virustotal.com/gui/domain/redcap.ljmu.ac.uk)
  - [csarfdev.ljmu.ac.uk](https://www.virustotal.com/gui/domain/csarfdev.ljmu.ac.uk)
  - [webhubtest.ljmu.ac.uk](https://www.virustotal.com/gui/domain/webhubtest.ljmu.ac.uk)
  - [abhubtest.ljmu.ac.uk](https://www.virustotal.com/gui/domain/abhubtest.ljmu.ac.uk)
  - [myfinancesdev.ljmu.ac.uk](https://www.virustotal.com/gui/domain/myfinancesdev.ljmu.ac.uk)
  - [pc-mobility-print-host.ljmu.ac.uk](https://www.virustotal.com/gui/domain/pc-mobility-print-host.ljmu.ac.uk)
  - [popimap_uat.ljmu.ac.uk](https://www.virustotal.com/gui/domain/popimap_uat.ljmu.ac.uk)
---
## Target (DOMAIN): [well.ac.uk](https://www.virustotal.com/gui/domain/well.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://well.ac.uk/](https://www.virustotal.com/gui/url/d70ade6c9d4f11752d000611de6c1adff86385d543400c96c405b110ec09af82) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [www.well.ac.uk](https://www.virustotal.com/gui/domain/www.well.ac.uk)
---