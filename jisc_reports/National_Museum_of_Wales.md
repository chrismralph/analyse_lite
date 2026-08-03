# GTI Analysis Report
Generated on: 2026-07-31 13:21:20


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Risk Assessment

---

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence analysis based on aggregated VirusTotal/GTI telemetry for several interconnected domain assets affiliated with the National Museum Wales / Amgueddfa Cymru ecosystem, including **[amgueddfacymru.ac.uk](https://www.virustotal.com/gui/domain/amgueddfacymru.ac.uk)**, **[museumwales.ac.uk](https://www.virustotal.com/gui/domain/museumwales.ac.uk)**, **[gbmolluscatypes.ac.uk](https://www.virustotal.com/gui/domain/gbmolluscatypes.ac.uk)**, and **[nmgw.ac.uk](https://www.virustotal.com/gui/domain/nmgw.ac.uk)**.

The primary targeted and related web domains maintain clean security posture scores across security vendors (**0/91 flags**, classified as **UNDETECTED** with a severity rating of **NONE**). However, pivotal telemetry reveals **communicating malicious files** operating on client endpoints that initiate outbound sessions to **[amgueddfacymru.ac.uk](https://www.virustotal.com/gui/domain/amgueddfacymru.ac.uk)**. Specifically, two highly malicious binaries have been flagged by the security community:

1. **[C:\Windows\java.exe (73d6802b8751...)](https://www.virustotal.com/gui/file/73d6802b87512b9fb7caa941554dd500f0736ce11e870e0dc8876b5fc63f264d)** — Flagged by **64/76** security vendors.
2. **[C:\Users\user\AppData\Local\Temp\exmckjlk.ztt\message.scr (ed110d9381f6...)](https://www.virustotal.com/gui/file/ed110d9381f60af71c45d3d9cea6d3849d75b90dcd38f0c655bde7796a79e09c)** — Flagged by **56/76** security vendors.

These artifacts demonstrate clear indicators of **Defense Evasion (T1036)** through binary path masquerading (placing an executable named `java.exe` in `C:\Windows\`) and staging within user temporary subdirectories (`%APPDATA%\Local\Temp\...\message.scr`). While the primary web servers remain uncompromised, internal endpoints communicating with these domain infrastructures pose a significant operational risk.

---

## II. Threat Actors and Campaigns

While no explicit Advanced Persistent Threat (APT) group names or formally named campaigns are directly designated in the dataset telemetry, the tactics, techniques, and procedures (TTPs) observed in the payload executions strongly reflect targeted or opportunistic malware campaigns utilizing Living-off-the-Land (LotL) and path-spoofing techniques.

### TTP & Behavioral Analysis:
* **Masquerading & Path Hijacking (MITRE ATT&CK T1036.005 / T1036.004):**
  The executable **[C:\Windows\java.exe (73d6802b8751...)](https://www.virustotal.com/gui/file/73d6802b87512b9fb7caa941554dd500f0736ce11e870e0dc8876b5fc63f264d)** attempts to impersonate legitimate Java Runtime Environment binaries while residing in the root `C:\Windows\` directory. Legitimate Java binaries are standardly located within `%ProgramFiles%\Java\` or `%ProgramFiles(x86)%\Java\`. Placing a binary named `java.exe` directly inside `C:\Windows\` is a classic technique used to blend into process lists and bypass basic execution path controls.
* **Malicious Script / Screen Saver Drop (MITRE ATT&CK T1218 / T1204.002):**
  The sample **[C:\Users\user\AppData\Local\Temp\exmckjlk.ztt\message.scr (ed110d9381f6...)](https://www.virustotal.com/gui/file/ed110d9381f60af71c45d3d9cea6d3849d75b90dcd38f0c655bde7796a79e09c)** utilizes a `.scr` (Windows Screen Saver binary format) extension executing out of a randomized temporary folder (`AppData\Local\Temp\exmckjlk.ztt`). This structure is characteristic of initial access payloads delivered via spear-phishing attachments or secondary stage payload drops.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Detection & Response (EDR) Process Hunting:**
   * Immediately search EDR and SIEM logs for any host executing `java.exe` outside of approved installation paths (e.g., `C:\Windows\java.exe`).
   * Flag and quarantine any process execution involving `.scr` files originating from `%TEMP%` or `%APPDATA%` subdirectories.

2. **Endpoint Isolation:**
   * Identify and isolate endpoints executing **[C:\Windows\java.exe (73d6802b8751...)](https://www.virustotal.com/gui/file/73d6802b87512b9fb7caa941554dd500f0736ce11e870e0dc8876b5fc63f264d)** or **[C:\Users\user\AppData\Local\Temp\exmckjlk.ztt\message.scr (ed110d9381f6...)](https://www.virustotal.com/gui/file/ed110d9381f60af71c45d3d9cea6d3849d75b90dcd38f0c655bde7796a79e09c)** for forensic capture and remediation.

3. **Software Restriction & AppLocker Policies:**
   * Enforce Group Policy / AppLocker rules blocking the execution of executable extensions (`.exe`, `.scr`, `.pif`) from `%LOCALAPPDATA%\Temp\*`.

---

### Detection Artifacts (YARA Rules)

```yara
rule Detect_Malicious_Java_Path_Masquerade {
    meta:
        description = "Detects malicious binary masquerading as java.exe in non-standard Windows paths"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        reference_hash = "73d6802b87512b9fb7caa941554dd500f0736ce11e870e0dc8876b5fc63f264d"
    strings:
        $mz = { 4D 5A }
        $win_path = "C:\\Windows\\java.exe" nocase
    condition:
        $mz at 0 and $win_path
}
```

```yara
rule Detect_Suspicious_Temp_SCR_Execution {
    meta:
        description = "Detects suspicious screensaver (.scr) executables deployed in AppData Temp directories"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        reference_hash = "ed110d9381f60af71c45d3d9cea6d3849d75b90dcd38f0c655bde7796a79e09c"
    strings:
        $mz = { 4D 5A }
        $temp_path = "AppData\\Local\\Temp\\" nocase
        $scr_ext = ".scr" nocase
    condition:
        $mz at 0 and $temp_path and $scr_ext
}
```

---

### Network Blocklist Candidates

The following IP addresses resolved historically to the targeted infrastructure and should be audited in firewall and EDR network log connection records:

* **[51.142.209.9](https://www.virustotal.com/gui/ip-address/51.142.209.9)** (Associated with **[amgueddfacymru.ac.uk](https://www.virustotal.com/gui/domain/amgueddfacymru.ac.uk)** and **[museumwales.ac.uk](https://www.virustotal.com/gui/domain/museumwales.ac.uk)**)
* **[5.148.117.221](https://www.virustotal.com/gui/ip-address/5.148.117.221)** (Associated with **[amgueddfacymru.ac.uk](https://www.virustotal.com/gui/domain/amgueddfacymru.ac.uk)** and **[museumwales.ac.uk](https://www.virustotal.com/gui/domain/museumwales.ac.uk)**)
* **[194.83.72.21](https://www.virustotal.com/gui/ip-address/194.83.72.21)** (Associated with **[amgueddfacymru.ac.uk](https://www.virustotal.com/gui/domain/amgueddfacymru.ac.uk)**, **[museumwales.ac.uk](https://www.virustotal.com/gui/domain/museumwales.ac.uk)**, and **[nmgw.ac.uk](https://www.virustotal.com/gui/domain/nmgw.ac.uk)**)
* **[5.148.117.218](https://www.virustotal.com/gui/ip-address/5.148.117.218)** (Associated with **[gbmolluscatypes.ac.uk](https://www.virustotal.com/gui/domain/gbmolluscatypes.ac.uk)**)

---

## IV. Key Threats Identified

### High Severity Threats

#### 1. Binary Masquerading Payload: `java.exe`
* **File Reference:** **[C:\Windows\java.exe (73d6802b8751...)](https://www.virustotal.com/gui/file/73d6802b87512b9fb7caa941554dd500f0736ce11e870e0dc8876b5fc63f264d)**
* **Detection Ratio:** **64/76 Security Vendors**
* **Severity Level:** **HIGH**
* **Detailed Analysis:** This executable operates under the name of a legitimate system utility (`java.exe`) but resides in the critical `C:\Windows\` system root path. This path placement bypasses user-level execution suspicion while attempting to hide within standard process lists. Telemetry indicates this process established communications directly with **[amgueddfacymru.ac.uk](https://www.virustotal.com/gui/domain/amgueddfacymru.ac.uk)**, indicating potential command-and-control (C2) or web traffic generation from an infected system targeting or leveraging academic domain infrastructure.

#### 2. Temp Directory Dropper / Executable: `message.scr`
* **File Reference:** **[C:\Users\user\AppData\Local\Temp\exmckjlk.ztt\message.scr (ed110d9381f6...)](https://www.virustotal.com/gui/file/ed110d9381f60af71c45d3d9cea6d3849d75b90dcd38f0c655bde7796a79e09c)**
* **Detection Ratio:** **56/76 Security Vendors**
* **Severity Level:** **HIGH**
* **Detailed Analysis:** Disguised as a screen saver file (`.scr`), this binary executes out of a randomized temporary folder (`AppData\Local\Temp\exmckjlk.ztt\`). Executables located within subdirectories of the user `%TEMP%` path represent high-confidence indicators of malicious drop activity or phish-delivered malware payloads.

---

## V. Undetected/Benign Observations

### Domain Infrastructure Evaluation

All four core domains evaluated during this threat analysis returned **0/91 vendor flags** and are assessed as **UNDETECTED / BENIGN**:

* **[amgueddfacymru.ac.uk](https://www.virustotal.com/gui/domain/amgueddfacymru.ac.uk)** — Primary domain for Amgueddfa Cymru (National Museum Wales).
* **[gbmolluscatypes.ac.uk](https://www.virustotal.com/gui/domain/gbmolluscatypes.ac.uk)** — Great Britain Mollusca Types collection database domain.
* **[museumwales.ac.uk](https://www.virustotal.com/gui/domain/museumwales.ac.uk)** — English domain alias for National Museum Wales.
* **[nmgw.ac.uk](https://www.virustotal.com/gui/domain/nmgw.ac.uk)** — Legacy National Museums and Galleries of Wales domain.

#### Communicating URLs & Subdomain Analysis
Associated web URLs across all domains consistently return clean verdicts (0 malicious flags):
* [https://amgueddfacymru.ac.uk/](https://www.virustotal.com/gui/url/da7527a30127058ecdf514dccdc763bbe182583dd1dd2ec3d3fb8c47a9549302) *(0/92)*
* [http://amgueddfacymru.ac.uk/](https://www.virustotal.com/gui/url/8f2e69f51d5ac6899f89ed629843426e9fea36348aae0591f9142820c7608f77) *(0/92)*
* [https://delweddau.amgueddfacymru.ac.uk/](https://www.virustotal.com/gui/url/1403bb3d9cdee663bd14a74ac296df6048e9f7c261bfbf43015f4da2392072df) *(0/95)*
* Specimen catalog endpoints on **[gbmolluscatypes.ac.uk](https://www.virustotal.com/gui/domain/gbmolluscatypes.ac.uk)**, such as [https://gbmolluscatypes.ac.uk/specimens/3632](https://www.virustotal.com/gui/url/089688f6d12aae48ed377ce37f203af153c6d79e8d619d84b891b2c48c5c2698) *(0/97)*.
* Internal services and administrative subdomains including [delweddau.amgueddfacymru.ac.uk](https://www.virustotal.com/gui/domain/delweddau.amgueddfacymru.ac.uk), [mewnrwyd.amgueddfacymru.ac.uk](https://www.virustotal.com/gui/domain/mewnrwyd.amgueddfacymru.ac.uk), [ftp.amgueddfacymru.ac.uk](https://www.virustotal.com/gui/domain/ftp.amgueddfacymru.ac.uk), [mail.amgueddfacymru.ac.uk](https://www.virustotal.com/gui/domain/mail.amgueddfacymru.ac.uk), [imagelibrary.museumwales.ac.uk](https://www.virustotal.com/gui/domain/imagelibrary.museumwales.ac.uk), [intranet.museumwales.ac.uk](https://www.virustotal.com/gui/domain/intranet.museumwales.ac.uk), [owa.museumwales.ac.uk](https://www.virustotal.com/gui/domain/owa.museumwales.ac.uk), and [intranet.nmgw.ac.uk](https://www.virustotal.com/gui/domain/intranet.nmgw.ac.uk).

**Analytical Conclusion:** The academic and museum domain infrastructures themselves are non-malicious and do not currently host active web-based exploit kits. The correlation with high-severity malicious files is driven by endpoint-side execution, where compromised host processes initiate outbound connections to legitimate web servers during sandbox testing or routine host-level browsing.

---

## Target (DOMAIN): [amgueddfacymru.ac.uk](https://www.virustotal.com/gui/domain/amgueddfacymru.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://amgueddfacymru.ac.uk/](https://www.virustotal.com/gui/url/da7527a30127058ecdf514dccdc763bbe182583dd1dd2ec3d3fb8c47a9549302) *(Verdict: 0/92 malicious)*
  - [http://amgueddfacymru.ac.uk/](https://www.virustotal.com/gui/url/8f2e69f51d5ac6899f89ed629843426e9fea36348aae0591f9142820c7608f77) *(Verdict: 0/92 malicious)*
  - [https://delweddau.amgueddfacymru.ac.uk/](https://www.virustotal.com/gui/url/1403bb3d9cdee663bd14a74ac296df6048e9f7c261bfbf43015f4da2392072df) *(Verdict: 0/95 malicious)*
- **Communicating Malicious Files**:
  - [C:\Windows\java.exe (73d6802b8751...)](https://www.virustotal.com/gui/file/73d6802b87512b9fb7caa941554dd500f0736ce11e870e0dc8876b5fc63f264d) *(Verdict: 64/76 malicious)*
  - [C:\Users\user\AppData\Local\Temp\exmckjlk.ztt\message.scr (ed110d9381f6...)](https://www.virustotal.com/gui/file/ed110d9381f60af71c45d3d9cea6d3849d75b90dcd38f0c655bde7796a79e09c) *(Verdict: 56/76 malicious)*
- **IP / Domain Resolutions**:
  - [51.142.209.9](https://www.virustotal.com/gui/ip-address/51.142.209.9) *(Date: 2025-11-25)*
  - [5.148.117.221](https://www.virustotal.com/gui/ip-address/5.148.117.221) *(Date: 2019-11-28)*
  - [194.83.72.21](https://www.virustotal.com/gui/ip-address/194.83.72.21) *(Date: 2015-08-07)*
- **Subdomains**:
  - [delweddau.amgueddfacymru.ac.uk](https://www.virustotal.com/gui/domain/delweddau.amgueddfacymru.ac.uk)
  - [amgueddfacymru.ac.uk](https://www.virustotal.com/gui/domain/amgueddfacymru.ac.uk)
  - [mewnrwyd.amgueddfacymru.ac.uk](https://www.virustotal.com/gui/domain/mewnrwyd.amgueddfacymru.ac.uk)
  - [ftp.amgueddfacymru.ac.uk](https://www.virustotal.com/gui/domain/ftp.amgueddfacymru.ac.uk)
  - [mail.amgueddfacymru.ac.uk](https://www.virustotal.com/gui/domain/mail.amgueddfacymru.ac.uk)
  - [www.amgueddfacymru.ac.uk](https://www.virustotal.com/gui/domain/www.amgueddfacymru.ac.uk)
---
## Target (DOMAIN): [gbmolluscatypes.ac.uk](https://www.virustotal.com/gui/domain/gbmolluscatypes.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://gbmolluscatypes.ac.uk/specimens/3632](https://www.virustotal.com/gui/url/089688f6d12aae48ed377ce37f203af153c6d79e8d619d84b891b2c48c5c2698) *(Verdict: 0/97 malicious)*
  - [https://gbmolluscatypes.ac.uk/specimens/1029/Marginella-mirabilis](https://www.virustotal.com/gui/url/0648e2504e21d43ea6980d064fbc9be534e694369b2dc1b689062ec1d67f4fe3) *(Verdict: 0/97 malicious)*
  - [https://gbmolluscatypes.ac.uk/specimens?-action=search&Keywords=Lowe](https://www.virustotal.com/gui/url/bbeb6e81c8bab8f93b90a81a2a9d203882d243e8f6c80d41fcf76b3969388ac9) *(Verdict: 0/96 malicious)*
  - [https://gbmolluscatypes.ac.uk/specimens/874/Amygdalum-anoxicolum](https://www.virustotal.com/gui/url/07d5a8617a1034b9e8162a0116ba723b26ea8c637674587dddc5636f8699a977) *(Verdict: 0/96 malicious)*
  - [https://gbmolluscatypes.ac.uk/specimens/3959/Venus-gallina](https://www.virustotal.com/gui/url/9c1137cdfea3961a82df2e122d014394464169709349cbf18047f799b7126ea9) *(Verdict: 0/96 malicious)*
  - [https://gbmolluscatypes.ac.uk/specimens/3884/Tellina-laevigata](https://www.virustotal.com/gui/url/ed82c084266cf841ce41205486cb108bfdd86f368254f0e1f4aeaffef229591f) *(Verdict: 0/96 malicious)*
  - [https://gbmolluscatypes.ac.uk/specimens/3507](https://www.virustotal.com/gui/url/9490417ce003e1a7de93cbbaf5377b96a17adfc2e80a7ed9f7c669f85bd95e2a) *(Verdict: 0/95 malicious)*
  - [https://gbmolluscatypes.ac.uk/specimens/3694/Murex-brandaris](https://www.virustotal.com/gui/url/e94f46dae0ab6f7e0ac1625f4c2cb5591ada55afc949921e07c58e8d91a6171c) *(Verdict: 0/95 malicious)*
  - [https://gbmolluscatypes.ac.uk/](https://www.virustotal.com/gui/url/79c5caed744e3ed1738291600c4e8f28a00ecf98b6b86e5d61ba46dbc1c242bb) *(Verdict: 0/90 malicious)*
  - [https://gbmolluscatypes.ac.uk/specimens/3598/Cypraea-arabica](https://www.virustotal.com/gui/url/5f2b7e3e6ed143604030b372c612625dccb6ce3084717ab9c2c08c2bae1d63ee) *(Verdict: 0/90 malicious)*
  - [https://gbmolluscatypes.ac.uk/specimens/1021](https://www.virustotal.com/gui/url/a5ce76c407a25fc729e85a056a607dcd701e3a5f7980bd97b9e702a1f8f8c660) *(Verdict: 0/90 malicious)*
  - [https://gbmolluscatypes.ac.uk/specimens/3422](https://www.virustotal.com/gui/url/b0348a3ce9a0cc99a950ac0579690f9f9d6bd2e2965501fd54de5ebd90b58bb2) *(Verdict: 0/88 malicious)*
  - [https://gbmolluscatypes.ac.uk/specimens?-action=search](https://www.virustotal.com/gui/url/1a4937bdf690c0547927584405344b9cb3faf9ca63a883b1505efc929a379eb2) *(Verdict: 0/87 malicious)*
  - [https://gbmolluscatypes.ac.uk/collections](https://www.virustotal.com/gui/url/fd5fc5a233912b417a1ed00d05fddca32b125c1ea5f9a53d1e4f0b077325820a) *(Verdict: 0/85 malicious)*
- **IP / Domain Resolutions**:
  - [5.148.117.218](https://www.virustotal.com/gui/ip-address/5.148.117.218) *(Date: 2019-05-20)*
- **Subdomains**:
  - [gbmolluscatypes.ac.uk](https://www.virustotal.com/gui/domain/gbmolluscatypes.ac.uk)
---
## Target (DOMAIN): [museumwales.ac.uk](https://www.virustotal.com/gui/domain/museumwales.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://museumwales.ac.uk/](https://www.virustotal.com/gui/url/cbcc397151aabcb1c56a825ee32435c0a525bd0ad12e6bb37d705bb10f3ba615) *(Verdict: 0/92 malicious)*
  - [https://naturalhistory.museumwales.ac.uk/](https://www.virustotal.com/gui/url/86d825389f5712b171f74bf26318cba198134a3694eef0f20829c221c468c590) *(Verdict: 0/92 malicious)*
  - [https://intranet.museumwales.ac.uk/](https://www.virustotal.com/gui/url/01f3a233f9e00b411b6d8db135f0ebbb41515ee579043509b5d12441c5b94e2d) *(Verdict: 0/92 malicious)*
  - [http://museumwales.ac.uk/](https://www.virustotal.com/gui/url/091cdef895ddcd094b114f602b833fc23ee2c7fd1499886176e3d835fb5e0c46) *(Verdict: 0/92 malicious)*
  - [http://naturalhistory.museumwales.ac.uk/](https://www.virustotal.com/gui/url/431fa4315642e14107761f6f5e7fc122278f27dfac24198b726ed89bc3f0a7cf) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [51.142.209.9](https://www.virustotal.com/gui/ip-address/51.142.209.9) *(Date: 2022-08-19)*
  - [5.148.117.221](https://www.virustotal.com/gui/ip-address/5.148.117.221) *(Date: 2019-07-25)*
  - [194.83.72.21](https://www.virustotal.com/gui/ip-address/194.83.72.21) *(Date: 2015-03-16)*
- **Subdomains**:
  - [imagelibrary.museumwales.ac.uk](https://www.virustotal.com/gui/domain/imagelibrary.museumwales.ac.uk)
  - [museumwales.ac.uk](https://www.virustotal.com/gui/domain/museumwales.ac.uk)
  - [images.museumwales.ac.uk](https://www.virustotal.com/gui/domain/images.museumwales.ac.uk)
  - [naturalsciences.museumwales.ac.uk](https://www.virustotal.com/gui/domain/naturalsciences.museumwales.ac.uk)
  - [cowcam.museumwales.ac.uk](https://www.virustotal.com/gui/domain/cowcam.museumwales.ac.uk)
  - [porth2.museumwales.ac.uk](https://www.virustotal.com/gui/domain/porth2.museumwales.ac.uk)
  - [twf.museumwales.ac.uk](https://www.virustotal.com/gui/domain/twf.museumwales.ac.uk)
  - [intranet.museumwales.ac.uk](https://www.virustotal.com/gui/domain/intranet.museumwales.ac.uk)
  - [post.museumwales.ac.uk](https://www.virustotal.com/gui/domain/post.museumwales.ac.uk)
  - [wsus.museumwales.ac.uk](https://www.virustotal.com/gui/domain/wsus.museumwales.ac.uk)
  - [amgueddfacms.museumwales.ac.uk](https://www.virustotal.com/gui/domain/amgueddfacms.museumwales.ac.uk)
  - [owa.museumwales.ac.uk](https://www.virustotal.com/gui/domain/owa.museumwales.ac.uk)
  - [stor.museumwales.ac.uk](https://www.virustotal.com/gui/domain/stor.museumwales.ac.uk)
  - [mail.museumwales.ac.uk](https://www.virustotal.com/gui/domain/mail.museumwales.ac.uk)
  - [webmail.museumwales.ac.uk](https://www.virustotal.com/gui/domain/webmail.museumwales.ac.uk)
---
## Target (DOMAIN): [nmgw.ac.uk](https://www.virustotal.com/gui/domain/nmgw.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://nmgw.ac.uk/](https://www.virustotal.com/gui/url/5c6a957a5104bfcb4f86efa1997bc33d87e27ca36f827aaadac01f4bd4b46b3e) *(Verdict: 0/92 malicious)*
  - [https://nmgw.ac.uk/](https://www.virustotal.com/gui/url/46dca9aed42b2d3ed8dedc07f1a7e09ab3461e4003a6c2826b05846275b969c8) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [194.83.72.21](https://www.virustotal.com/gui/ip-address/194.83.72.21) *(Date: 2019-07-21)*
- **Subdomains**:
  - [nmgw.ac.uk](https://www.virustotal.com/gui/domain/nmgw.ac.uk)
  - [ping1.nmgw.ac.uk](https://www.virustotal.com/gui/domain/ping1.nmgw.ac.uk)
  - [intranet.nmgw.ac.uk](https://www.virustotal.com/gui/domain/intranet.nmgw.ac.uk)
  - [liszt.nmgw.ac.uk](https://www.virustotal.com/gui/domain/liszt.nmgw.ac.uk)
  - [naturalhistory.nmgw.ac.uk](https://www.virustotal.com/gui/domain/naturalhistory.nmgw.ac.uk)
  - [beta.nmgw.ac.uk](https://www.virustotal.com/gui/domain/beta.nmgw.ac.uk)
  - [websrv2.nmgw.ac.uk](https://www.virustotal.com/gui/domain/websrv2.nmgw.ac.uk)
  - [ftps.nmgw.ac.uk](https://www.virustotal.com/gui/domain/ftps.nmgw.ac.uk)
  - [handel.nmgw.ac.uk](https://www.virustotal.com/gui/domain/handel.nmgw.ac.uk)
  - [boudin.nmgw.ac.uk](https://www.virustotal.com/gui/domain/boudin.nmgw.ac.uk)
  - [escher.nmgw.ac.uk](https://www.virustotal.com/gui/domain/escher.nmgw.ac.uk)
  - [degas.nmgw.ac.uk](https://www.virustotal.com/gui/domain/degas.nmgw.ac.uk)
  - [ftp.nmgw.ac.uk](https://www.virustotal.com/gui/domain/ftp.nmgw.ac.uk)
  - [mail.nmgw.ac.uk](https://www.virustotal.com/gui/domain/mail.nmgw.ac.uk)
  - [bach.nmgw.ac.uk](https://www.virustotal.com/gui/domain/bach.nmgw.ac.uk)
---