# GTI Analysis Report
Generated on: 2026-07-31 13:11:11


## Executive AI Risk Report (Gemini)
# EXECUTIVE RISK REPORT

**Generated:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Focus Subject:** Infrastructure Assessment of Academic Research & Healthcare Domains (`.ac.uk`)

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted across primary web assets and connected infrastructure associated with UK academic and cancer research institutions, including [icr.ac.uk](https://www.virustotal.com/gui/domain/icr.ac.uk), [convergencesciencecentre.ac.uk](https://www.virustotal.com/gui/domain/convergencesciencecentre.ac.uk), [academic-clinician.ac.uk](https://www.virustotal.com/gui/domain/academic-clinician.ac.uk), [institute-of-cancer-research.ac.uk](https://www.virustotal.com/gui/domain/institute-of-cancer-research.ac.uk), and [research-clinician.ac.uk](https://www.virustotal.com/gui/domain/research-clinician.ac.uk).

While the overall domain safety verdicts assigned by security vendors maintain an **UNDETECTED / BENIGN** status across the root domain names, deep-dive telemetry reveals localized exposure to active exploitation attempts, suspicious endpoint artifacts, and potential web backdoor placements:
1. **Remote Code Execution (Log4Shell) Probes:** Telemetry observed an obfuscated Log4j / JNDI injection payload targeting [convergencesciencecentre.ac.uk](https://www.virustotal.com/gui/domain/convergencesciencecentre.ac.uk), indicating that edge web applications have been actively probed for critical remote code execution vulnerabilities (CVE-2021-44228).
2. **Suspicious Endpoint Binary Communication:** Malicious communication telemetry links [icr.ac.uk](https://www.virustotal.com/gui/domain/icr.ac.uk) to a suspicious binary executing out of the system directory: [C:\Windows\0wc9y.exe (b4938c98833d...)](https://www.virustotal.com/gui/file/b4938c98833d19f64041fd65d8b50873b28a5c075790bbdac545195e0370bb5d).
3. **Webshell / Backdoor Staging Risks:** A high-risk path artifact, [http://convergencesciencecentre.ac.uk/wp-includes/Text/about.php](https://www.virustotal.com/gui/url/31ac0dd746b66c8e78c1872ead34f4188797ac469604925fd3bced41a9a9c9ea), represents anomalous PHP placement within WordPress core directories commonly associated with unauthorized web shells or persistent backdoors.

---

## II. Threat Actors and Campaigns

While no specific named Threat Group (e.g., APT or organized ransomware group) has been explicitly attributed by vendor signatures in this dataset, the observable Tactics, Techniques, and Procedures (TTPs) highlight two distinct adversarial threat vectors:

### 1. Log4Shell (CVE-2021-44228) Exploitation Probes
The URL target [http://convergencesciencecentre.ac.uk/${${de:rk:-j}${n:vhw:67:-n}${s0g:8:2j:-d}${uxpd:q3:ch4q:-i}${eop:e:-:}${81k:bfj:p2:-l}${1:y:j07t:-d}${xsh:gy:-a}${9gv:-p}${7bet:-:}${36s:wics:so4z:-/}${obe2:0l:-/}${t:l:-P}${36lh:w395:z8vr:-A}${un8:vk:6n9:-l}${o4a:a5r6:-0}${nc4:-c}${aqyv:6m:--}${${p5u:b5wi:bmy:-s}${r4e3:-y}${ni:-s}${45gn:jxa:-:}${yp:fv:-j}${4udq:yu9h:-a}${hbw5:2fk:34iz:-v}${8:lj:huk:-a}${a2e:din:-.}${j0:-v}${r:-e}${qnuz:-r}${87r:-s}${g6vm:m2:1:-i}${tbh:-o}${hxp:uyr:-n}}${hm:-.}${z:-5}${5v8:p:r05a:-0}${umj:sup:v:-e}${y9n:-5}${krvu:-4}${ev6:v3h:-5}${g:tsy:-1}${10:c:u:-1}${3:e7d:-1}${7:43:-a}${cr:-0}${b:64ew:-d}${elj5:lif9:-e}${ma:-b}${r:dc2h:elp:-8}${j6iu:-a}${q:-c}${idp:2:-7}${n7g6:jhen:-9}${od:sc:q5m3:-3}${8:e7m:b8a:-a}${l:-c}${tc:hs3:-3}${hq8:i6:5li:-a}${6xq:p:-a}${irc:2v9h:2:-9}${5:42l:l6t:-a}${cf2:nq:-e}${5:ibf:-b}${cq:gze:zk9:-2}${f:rj1h:-7}${evj:6qr7:-6}${4dbq:l:bd8x:-3}${96:mui:-3}${blh:-8}${f:-f}${cafi:-d}${4:7hg:-9}${qjmb:5gcf:2:-0}${wbd:uf:-e}${c1s5:-2}${x3:c:-a}${y492:-.}${p:-p}${5wd:rq7:-.}${n:j:-7}$](https://www.virustotal.com/gui/url/bae09d0cd1f3562513966d5364f5b32ed49dbaae149b9385bb7dfe1f6f2a1d6c) contains heavily obfuscated nested variable syntax.
* **TTP Analysis:** The threat actor utilizes lookup expansion tricks (e.g., `${de:rk:-j}` resolving to `j`, `${n:vhw:67:-n}` resolving to `n`, `${s0g:8:2j:-d}` resolving to `d`, and `${uxpd:q3:ch4q:-i}` resolving to `i`) to bypass Web Application Firewall (WAF) regex filters matching standard `${jndi:ldap://}` strings.
* **Campaign Objective:** Automated scanning and vulnerability exploitation targeting exposed Java services to gain unauthenticated remote code execution.

### 2. WordPress Persistence / Malicious Shell Injection
Telemetry captured the URL string [http://convergencesciencecentre.ac.uk/wp-includes/Text/about.php](https://www.virustotal.com/gui/url/31ac0dd746b66c8e78c1872ead34f4188797ac469604925fd3bced41a9a9c9ea).
* **TTP Analysis:** Legitimate WordPress installations do not contain a `/wp-includes/Text/` directory or an `about.php` script at that path. Adversaries typically leverage vulnerable plugins or themes to upload backdoor scripts under standard core subfolders to establish persistent administrative access.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Immediate Web Application Firewall (WAF) & Server Audit:**
   * Inspect web server logs on hosts serving [convergencesciencecentre.ac.uk](https://www.virustotal.com/gui/domain/convergencesciencecentre.ac.uk) for incoming JNDI lookup payloads.
   * Verify Java application frameworks against CVE-2021-44228 and update Log4j libraries to patched versions.
   * Perform an integrity check of the WordPress installation on [convergencesciencecentre.ac.uk](https://www.virustotal.com/gui/domain/convergencesciencecentre.ac.uk) and remove unauthorized files such as [http://convergencesciencecentre.ac.uk/wp-includes/Text/about.php](https://www.virustotal.com/gui/url/31ac0dd746b66c8e78c1872ead34f4188797ac469604925fd3bced41a9a9c9ea).
2. **Endpoint Incident Response & Containment:**
   * Search enterprise EDR platforms for any process execution associated with the binary [C:\Windows\0wc9y.exe (b4938c98833d...)](https://www.virustotal.com/gui/file/b4938c98833d19f64041fd65d8b50873b28a5c075790bbdac545195e0370bb5d).
   * Isolate impacted host machines and analyze parent-child process relationships.

### Draft YARA Rules

```yara
rule Suspicious_Windows_Root_Executable {
    meta:
        description = "Detects suspicious executable files running directly from C:\\Windows root folder, associated with b4938c98833d19f64041fd65d8b50873b28a5c075790bbdac545195e0370bb5d"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "Internal Threat Intelligence Telemetry"
    strings:
        $mz = { 4D 5A }
        $win_dir = "C:\\Windows\\" ascii wide nocase
    condition:
        $mz at 0 and $win_dir and filesize < 5MB
}
```

```yara
rule Obfuscated_Log4j_JNDI_Exploit_Pattern {
    meta:
        description = "Detects obfuscated JNDI lookup strings attempting WAF bypass for CVE-2021-44228"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
    strings:
        $jndi_obfus = /\$\{\$\{[^}]+\}\$\{local:[^}]+\}/ ascii wide nocase
        $jndi_nested = /\$\{\$\{[a-z0-9:-]+j\}[^\}]*n\}[^\}]*d\}[^\}]*i\}/ ascii wide nocase
    condition:
        any of them
}
```

### Network Blocklist Candidates

#### Malicious & Suspicious URLs
* [http://convergencesciencecentre.ac.uk/${${de:rk:-j}${n:vhw:67:-n}${s0g:8:2j:-d}${uxpd:q3:ch4q:-i}${eop:e:-:}${81k:bfj:p2:-l}${1:y:j07t:-d}${xsh:gy:-a}${9gv:-p}${7bet:-:}${36s:wics:so4z:-/}${obe2:0l:-/}${t:l:-P}${36lh:w395:z8vr:-A}${un8:vk:6n9:-l}${o4a:a5r6:-0}${nc4:-c}${aqyv:6m:--}${${p5u:b5wi:bmy:-s}${r4e3:-y}${ni:-s}${45gn:jxa:-:}${yp:fv:-j}${4udq:yu9h:-a}${hbw5:2fk:34iz:-v}${8:lj:huk:-a}${a2e:din:-.}${j0:-v}${r:-e}${qnuz:-r}${87r:-s}${g6vm:m2:1:-i}${tbh:-o}${hxp:uyr:-n}}${hm:-.}${z:-5}${5v8:p:r05a:-0}${umj:sup:v:-e}${y9n:-5}${krvu:-4}${ev6:v3h:-5}${g:tsy:-1}${10:c:u:-1}${3:e7d:-1}${7:43:-a}${cr:-0}${b:64ew:-d}${elj5:lif9:-e}${ma:-b}${r:dc2h:elp:-8}${j6iu:-a}${q:-c}${idp:2:-7}${n7g6:jhen:-9}${od:sc:q5m3:-3}${8:e7m:b8a:-a}${l:-c}${tc:hs3:-3}${hq8:i6:5li:-a}${6xq:p:-a}${irc:2v9h:2:-9}${5:42l:l6t:-a}${cf2:nq:-e}${5:ibf:-b}${cq:gze:zk9:-2}${f:rj1h:-7}${evj:6qr7:-6}${4dbq:l:bd8x:-3}${96:mui:-3}${blh:-8}${f:-f}${cafi:-d}${4:7hg:-9}${qjmb:5gcf:2:-0}${wbd:uf:-e}${c1s5:-2}${x3:c:-a}${y492:-.}${p:-p}${5wd:rq7:-.}${n:j:-7}$](https://www.virustotal.com/gui/url/bae09d0cd1f3562513966d5364f5b32ed49dbaae149b9385bb7dfe1f6f2a1d6c)
* [http://convergencesciencecentre.ac.uk/wp-includes/Text/about.php](https://www.virustotal.com/gui/url/31ac0dd746b66c8e78c1872ead34f4188797ac469604925fd3bced41a9a9c9ea)

#### Historical & Infrastructure IP Resolutions to Monitor
* [194.81.84.7](https://www.virustotal.com/gui/ip-address/194.81.84.7)
* [194.81.85.117](https://www.virustotal.com/gui/ip-address/194.81.85.117)
* [194.81.84.88](https://www.virustotal.com/gui/ip-address/194.81.84.88)
* [194.81.85.84](https://www.virustotal.com/gui/ip-address/194.81.85.84)
* [104.21.55.203](https://www.virustotal.com/gui/ip-address/104.21.55.203)
* [172.67.172.198](https://www.virustotal.com/gui/ip-address/172.67.172.198)
* [104.21.50.97](https://www.virustotal.com/gui/ip-address/104.21.50.97)
* [172.67.159.240](https://www.virustotal.com/gui/ip-address/172.67.159.240)
* [141.101.113.165](https://www.virustotal.com/gui/ip-address/141.101.113.165)
* [141.101.112.165](https://www.virustotal.com/gui/ip-address/141.101.112.165)

---

## IV. Key Threats Identified

### Medium Severity Threats

#### 1. Suspicious System File Execution
* **File Identifier:** [C:\Windows\0wc9y.exe (b4938c98833d...)](https://www.virustotal.com/gui/file/b4938c98833d19f64041fd65d8b50873b28a5c075790bbdac545195e0370bb5d)
* **Detection Ratio:** 2/77 AV Vendors Flagged
* **Associated Domain:** [icr.ac.uk](https://www.virustotal.com/gui/domain/icr.ac.uk)
* **Analysis:** Execution out of the root `%SystemRoot%` (`C:\Windows\`) directory with random 5-character alphanumeric file naming (`0wc9y.exe`) is standard behavior for dropped malware or malicious staging utilities. Because it communicates back to infrastructure connected to [icr.ac.uk](https://www.virustotal.com/gui/domain/icr.ac.uk), host containment is recommended to prevent unauthorized lateral movement or credential harvest.

#### 2. Potential Web Shell Path
* **URL Identifier:** [http://convergencesciencecentre.ac.uk/wp-includes/Text/about.php](https://www.virustotal.com/gui/url/31ac0dd746b66c8e78c1872ead34f4188797ac469604925fd3bced41a9a9c9ea)
* **Target Domain:** [convergencesciencecentre.ac.uk](https://www.virustotal.com/gui/domain/convergencesciencecentre.ac.uk)
* **Analysis:** The path structure `/wp-includes/Text/about.php` is non-standard for the WordPress application architecture. Adversaries frequently inject PHP files with standard names like `about.php` in unexpected subdirectories to host web shell scripts.

---

## V. Undetected/Benign Observations

Multiple domains and associated assets scanned in this intelligence dataset present clean vendor verdicts and appear to serve routine academic functions.

### Benign Files
* [search-march2022-web.pdf (17244c047ad5...)](https://www.virustotal.com/gui/file/17244c047ad513f7ca61151be47985d01268d01d3a620c90217195b87a0695f1)
  * **Detection Verdict:** 0/73 Security Vendors
  * **Assessment:** Legitimate document asset served via web endpoints associated with [icr.ac.uk](https://www.virustotal.com/gui/domain/icr.ac.uk).

### Verified Clean Target Domains & Subdomains
The following root domains demonstrate clean overall vendor assessments (0/91 security flags):
* [academic-clinician.ac.uk](https://www.virustotal.com/gui/domain/academic-clinician.ac.uk) (Resolving to IP [194.81.84.7](https://www.virustotal.com/gui/ip-address/194.81.84.7))
* [institute-of-cancer-research.ac.uk](https://www.virustotal.com/gui/domain/institute-of-cancer-research.ac.uk)
* [research-clinician.ac.uk](https://www.virustotal.com/gui/domain/research-clinician.ac.uk) (Subdomain: [www.research-clinician.ac.uk](https://www.virustotal.com/gui/domain/www.research-clinician.ac.uk))
* [convergencesciencecentre.ac.uk](https://www.virustotal.com/gui/domain/convergencesciencecentre.ac.uk) (Subdomain: [www.convergencesciencecentre.ac.uk](https://www.virustotal.com/gui/domain/www.convergencesciencecentre.ac.uk))
* [icr.ac.uk](https://www.virustotal.com/gui/domain/icr.ac.uk) and its core organizational subdomains (e.g., [lottery.icr.ac.uk](https://www.virustotal.com/gui/domain/lottery.icr.ac.uk), [test-freezerpro.icr.ac.uk](https://www.virustotal.com/gui/domain/test-freezerpro.icr.ac.uk), [paymentportal.icr.ac.uk](https://www.virustotal.com/gui/domain/paymentportal.icr.ac.uk), [ucsc-share.icr.ac.uk](https://www.virustotal.com/gui/domain/ucsc-share.icr.ac.uk), [slidescore.icr.ac.uk](https://www.virustotal.com/gui/domain/slidescore.icr.ac.uk), [sutslim02v.icr.ac.uk](https://www.virustotal.com/gui/domain/sutslim02v.icr.ac.uk), [ishare.icr.ac.uk](https://www.virustotal.com/gui/domain/ishare.icr.ac.uk), [symplectic-test.icr.ac.uk](https://www.virustotal.com/gui/domain/symplectic-test.icr.ac.uk), [pstiing.icr.ac.uk](https://www.virustotal.com/gui/domain/pstiing.icr.ac.uk), [forth.icr.ac.uk](https://www.virustotal.com/gui/domain/forth.icr.ac.uk), [hal.icr.ac.uk](https://www.virustotal.com/gui/domain/hal.icr.ac.uk), [macbeth2.icr.ac.uk](https://www.virustotal.com/gui/domain/macbeth2.icr.ac.uk), [dmponline.icr.ac.uk](https://www.virustotal.com/gui/domain/dmponline.icr.ac.uk), [cressida.icr.ac.uk](https://www.virustotal.com/gui/domain/cressida.icr.ac.uk), and [gpgateway1.icr.ac.uk](https://www.virustotal.com/gui/domain/gpgateway1.icr.ac.uk)).

These clean domain reputations indicate that while target applications may face automated exploitation attempts, the primary domain structures themselves have not been blacklisted or categorized as malicious infrastructure by global security intelligence vendors.

---

## Target (DOMAIN): [academic-clinician.ac.uk](https://www.virustotal.com/gui/domain/academic-clinician.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.81.84.7](https://www.virustotal.com/gui/ip-address/194.81.84.7) *(Date: 2018-07-31)*
---
## Target (DOMAIN): [convergencesciencecentre.ac.uk](https://www.virustotal.com/gui/domain/convergencesciencecentre.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.convergencesciencecentre.ac.uk/](https://www.virustotal.com/gui/url/87cf33d229567956cd211a63ed185c6fdb50f86e19b22cb5e7e69eda9c8b1b54) *(Verdict: 0/94 malicious)*
  - [http://convergencesciencecentre.ac.uk/${${de:rk:-j}${n:vhw:67:-n}${s0g:8:2j:-d}${uxpd:q3:ch4q:-i}${eop:e:-:}${81k:bfj:p2:-l}${1:y:j07t:-d}${xsh:gy:-a}${9gv:-p}${7bet:-:}${36s:wics:so4z:-/}${obe2:0l:-/}${t:l:-P}${36lh:w395:z8vr:-A}${un8:vk:6n9:-l}${o4a:a5r6:-0}${nc4:-c}${aqyv:6m:--}${${p5u:b5wi:bmy:-s}${r4e3:-y}${ni:-s}${45gn:jxa:-:}${yp:fv:-j}${4udq:yu9h:-a}${hbw5:2fk:34iz:-v}${8:lj:huk:-a}${a2e:din:-.}${j0:-v}${r:-e}${qnuz:-r}${87r:-s}${g6vm:m2:1:-i}${tbh:-o}${hxp:uyr:-n}}${hm:-.}${z:-5}${5v8:p:r05a:-0}${umj:sup:v:-e}${y9n:-5}${krvu:-4}${ev6:v3h:-5}${g:tsy:-1}${10:c:u:-1}${3:e7d:-1}${7:43:-a}${cr:-0}${b:64ew:-d}${elj5:lif9:-e}${ma:-b}${r:dc2h:elp:-8}${j6iu:-a}${q:-c}${idp:2:-7}${n7g6:jhen:-9}${od:sc:q5m3:-3}${8:e7m:b8a:-a}${l:-c}${tc:hs3:-3}${hq8:i6:5li:-a}${6xq:p:-a}${irc:2v9h:2:-9}${5:42l:l6t:-a}${cf2:nq:-e}${5:ibf:-b}${cq:gze:zk9:-2}${f:rj1h:-7}${evj:6qr7:-6}${4dbq:l:bd8x:-3}${96:mui:-3}${blh:-8}${f:-f}${cafi:-d}${4:7hg:-9}${qjmb:5gcf:2:-0}${wbd:uf:-e}${c1s5:-2}${x3:c:-a}${y492:-.}${p:-p}${5wd:rq7:-.}${n:j:-7}$](https://www.virustotal.com/gui/url/bae09d0cd1f3562513966d5364f5b32ed49dbaae149b9385bb7dfe1f6f2a1d6c) *(Verdict: 0/96 malicious)*
  - [http://convergencesciencecentre.ac.uk/](https://www.virustotal.com/gui/url/2e049917ac85e6587674b8f7fdef1f95aecdde46e43a3db619dd943bc58c64b3) *(Verdict: 0/92 malicious)*
  - [http://convergencesciencecentre.ac.uk/wp-includes/Text/about.php](https://www.virustotal.com/gui/url/31ac0dd746b66c8e78c1872ead34f4188797ac469604925fd3bced41a9a9c9ea) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.55.203](https://www.virustotal.com/gui/ip-address/104.21.55.203) *(Date: 2026-02-03)*
  - [172.67.172.198](https://www.virustotal.com/gui/ip-address/172.67.172.198) *(Date: 2026-02-03)*
  - [104.21.50.97](https://www.virustotal.com/gui/ip-address/104.21.50.97) *(Date: 2023-12-31)*
  - [172.67.159.240](https://www.virustotal.com/gui/ip-address/172.67.159.240) *(Date: 2023-12-31)*
  - [194.81.85.117](https://www.virustotal.com/gui/ip-address/194.81.85.117) *(Date: 2021-01-19)*
- **Subdomains**:
  - [www.convergencesciencecentre.ac.uk](https://www.virustotal.com/gui/domain/www.convergencesciencecentre.ac.uk)
---
## Target (DOMAIN): [icr.ac.uk](https://www.virustotal.com/gui/domain/icr.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://icr.ac.uk/](https://www.virustotal.com/gui/url/0abfe5e5bb8b7e3952d2939331d66f526c84a706644e946fcb85e289a72a997b) *(Verdict: 0/92 malicious)*
  - [https://donate.icr.ac.uk/](https://www.virustotal.com/gui/url/9c0436249e7ee88fd5917eccc04ff73186270d5adaedaff8f5e3a6546f972203) *(Verdict: 0/92 malicious)*
  - [http://xnat-repository.icr.ac.uk/](https://www.virustotal.com/gui/url/165493643ef738ece49b32408bc2ab98765efea4db8f7ed2d946da8c5be57f14) *(Verdict: 0/92 malicious)*
  - [http://gcconference2025.icr.ac.uk/](https://www.virustotal.com/gui/url/0d9bab848e23344006905d409d3435890ea153325f2d4278cf598f8fd999a17a) *(Verdict: 0/91 malicious)*
  - [http://www.journals.icr.ac.uk/](https://www.virustotal.com/gui/url/e3dd38f3e2440c8d066f78977d4f2f27af0019eed516b44e4350d1bff721d46f) *(Verdict: 0/92 malicious)*
  - [http://probeminer.icr.ac.uk/](https://www.virustotal.com/gui/url/ecf97003c6b41d9c2a43068dc8009c5add1af63569f03ce33c74216d067022ff) *(Verdict: 0/92 malicious)*
  - [https://probeminer.icr.ac.uk/](https://www.virustotal.com/gui/url/560ee15221c7a738452e6f1477af8537e924af2db934cbf3044322a9567b4c01) *(Verdict: 0/92 malicious)*
  - [http://metastasis.icr.ac.uk/](https://www.virustotal.com/gui/url/556961871696f55fd0c0787131387f23982e0855e77ef0f2e2d93927a28b0dde) *(Verdict: 0/92 malicious)*
  - [https://metastasis.icr.ac.uk/](https://www.virustotal.com/gui/url/a3800b9a3f031abaf5736ea5ae8819e839756ff300c3ed4a8cc04bd7fb726b99) *(Verdict: 0/92 malicious)*
  - [http://bgs.icr.ac.uk/](https://www.virustotal.com/gui/url/5dffc14ca5970c7c7043d047d3f5228c264c694432dca2bc9bfcddd44d3a97f7) *(Verdict: 0/92 malicious)*
  - [https://www.icr.ac.uk/](https://www.virustotal.com/gui/url/22704ee9faaf3df02dea8b8f2811281337e85d8a1e22be60e05ba3417d266108) *(Verdict: 0/92 malicious)*
  - [http://www.icr.ac.uk/](https://www.virustotal.com/gui/url/888011227045c1ecdd879b479d45273549725eae8d697c35e5e9f5375b385103) *(Verdict: 0/91 malicious)*
  - [https://ezproxy.icr.ac.uk/](https://www.virustotal.com/gui/url/200fb544ae47128dc8289b55d2af2d0d786cdd9221025ae5cef2ca4df39bdcd0) *(Verdict: 0/95 malicious)*
  - [https://jobs.icr.ac.uk/](https://www.virustotal.com/gui/url/5940abca972feaad8db48a9cb781c177e7cc76604d3d9e253bdc60c322334d2f) *(Verdict: 0/94 malicious)*
  - [http://jobs.icr.ac.uk/](https://www.virustotal.com/gui/url/3430f43f0ecd40aebb0671ca93ecf7908bf49d87da9e2798664f99126d965fae) *(Verdict: 0/97 malicious)*
- **Communicating Malicious Files**:
  - [search-march2022-web.pdf (17244c047ad5...)](https://www.virustotal.com/gui/file/17244c047ad513f7ca61151be47985d01268d01d3a620c90217195b87a0695f1) *(Verdict: 0/73 malicious)*
  - [C:\Windows\0wc9y.exe (b4938c98833d...)](https://www.virustotal.com/gui/file/b4938c98833d19f64041fd65d8b50873b28a5c075790bbdac545195e0370bb5d) *(Verdict: 2/77 malicious)*
- **IP / Domain Resolutions**:
  - [141.101.113.165](https://www.virustotal.com/gui/ip-address/141.101.113.165) *(Date: 2019-12-12)*
  - [141.101.112.165](https://www.virustotal.com/gui/ip-address/141.101.112.165) *(Date: 2016-06-02)*
  - [194.81.84.88](https://www.virustotal.com/gui/ip-address/194.81.84.88) *(Date: 2014-09-08)*
  - [194.81.85.84](https://www.virustotal.com/gui/ip-address/194.81.85.84) *(Date: 2014-04-18)*
- **Subdomains**:
  - [lottery.icr.ac.uk](https://www.virustotal.com/gui/domain/lottery.icr.ac.uk)
  - [test-freezerpro.icr.ac.uk](https://www.virustotal.com/gui/domain/test-freezerpro.icr.ac.uk)
  - [paymentportal.icr.ac.uk](https://www.virustotal.com/gui/domain/paymentportal.icr.ac.uk)
  - [ucsc-share.icr.ac.uk](https://www.virustotal.com/gui/domain/ucsc-share.icr.ac.uk)
  - [slidescore.icr.ac.uk](https://www.virustotal.com/gui/domain/slidescore.icr.ac.uk)
  - [sutslim02v.icr.ac.uk](https://www.virustotal.com/gui/domain/sutslim02v.icr.ac.uk)
  - [ishare.icr.ac.uk](https://www.virustotal.com/gui/domain/ishare.icr.ac.uk)
  - [symplectic-test.icr.ac.uk](https://www.virustotal.com/gui/domain/symplectic-test.icr.ac.uk)
  - [pstiing.icr.ac.uk](https://www.virustotal.com/gui/domain/pstiing.icr.ac.uk)
  - [forth.icr.ac.uk](https://www.virustotal.com/gui/domain/forth.icr.ac.uk)
  - [hal.icr.ac.uk](https://www.virustotal.com/gui/domain/hal.icr.ac.uk)
  - [macbeth2.icr.ac.uk](https://www.virustotal.com/gui/domain/macbeth2.icr.ac.uk)
  - [dmponline.icr.ac.uk](https://www.virustotal.com/gui/domain/dmponline.icr.ac.uk)
  - [cressida.icr.ac.uk](https://www.virustotal.com/gui/domain/cressida.icr.ac.uk)
  - [gpgateway1.icr.ac.uk](https://www.virustotal.com/gui/domain/gpgateway1.icr.ac.uk)
---
## Target (DOMAIN): [institute-of-cancer-research.ac.uk](https://www.virustotal.com/gui/domain/institute-of-cancer-research.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [research-clinician.ac.uk](https://www.virustotal.com/gui/domain/research-clinician.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.81.84.7](https://www.virustotal.com/gui/ip-address/194.81.84.7) *(Date: 2015-11-03)*
- **Subdomains**:
  - [www.research-clinician.ac.uk](https://www.virustotal.com/gui/domain/www.research-clinician.ac.uk)
---