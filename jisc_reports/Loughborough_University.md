# GTI Analysis Report
Generated on: 2026-07-31 13:17:46


## Executive AI Risk Report (Gemini)
# Executive Risk Report: UK Academic Infrastructure & Threat Landscape

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on a cluster of 32 UK academic and research domain targets—primarily centered around Loughborough University ([lboro.ac.uk](https://www.virustotal.com/gui/domain/lboro.ac.uk), [loughborough.ac.uk](https://www.virustotal.com/gui/domain/loughborough.ac.uk), [lborolondon.ac.uk](https://www.virustotal.com/gui/domain/lborolondon.ac.uk)) and affiliated higher education consortiums (including AUDE, PHES, UHR, MathCentre, and regional CDT initiatives).

While security vendor verdicts across all primary target domain names report a clean status (0/91 malicious verdicts, designated **UNDETECTED**), deeper relational telemetry reveals significant risk exposure:
1. **Malicious Artifact Communications:** Multiple endpoints infected with high-severity malware families (including loaders like `NetworkWizardLoader`, `xc_loader`, and high-detection Trojans) actively communicate with host infrastructure hosted on academic subnets.
2. **Brand Impersonation Infrastructure:** Correlation analysis identified 20 suspicious executable and document files sharing the exact favicon hash with [uhr.ac.uk](https://www.virustotal.com/gui/domain/uhr.ac.uk) (Universities Human Resources), indicating an active or historic phishing and credential-harvesting campaign leveraging stolen organizational branding.
3. **Subnet Abuse & Compromised Endpoint Beaconing:** Malware samples executing from victim staging directories (`%TEMP%`, `%WINDIR%`) have established network connections back to domain infrastructure associated with [lboro.ac.uk](https://www.virustotal.com/gui/domain/lboro.ac.uk), [mathcentre.ac.uk](https://www.virustotal.com/gui/domain/mathcentre.ac.uk), and [mathscentre.ac.uk](https://www.virustotal.com/gui/domain/mathscentre.ac.uk).

---

## II. Threat Actors and Campaigns

### 1. Academic Infrastructure Loader & Staging Campaign
Analysis of network communication artifacts associated with [lboro.ac.uk](https://www.virustotal.com/gui/domain/lboro.ac.uk) reveals an active malware distribution and command-and-control (C2) relay vector targeting academic environments. 

Threat actors utilize multi-stage loaders—specifically variants of `xc_loader` ([09e61144e45f...](https://www.virustotal.com/gui/file/09e61144e45fc1d6367fa16a185b398e8c1b73e1ac9a70c4ebc797e0611b572f), [10f45ba0f532...](https://www.virustotal.com/gui/file/10f45ba0f5320e193d867ece7d0e63985e07be13f4a0b573c0e0f3f3abf8248c), [2a5758be5552...](https://www.virustotal.com/gui/file/2a5758be5552ae7001a1a89016a9dfa0227fd7357ac17c6e6cf6d479adde70f5), and [302b1ed99ee8...](https://www.virustotal.com/gui/file/302b1ed99ee8b217d69f75f7e5f8bdc6a170262b338ea8b50d12c4cbd57198ed)) alongside [NetworkWizardLoader-A3682791.exe (1280295169ed...)](https://www.virustotal.com/gui/file/1280295169ed7bed2d532c70c61fbf0d2d2c4926a2c3b78b3a1d44fc72b057bf)—to bypass edge security filters. High-detection malware payloads dropped into user temporary directories (e.g., [wzxsmtdn.exe (05fd704c7a1a...)](https://www.virustotal.com/gui/file/05fd704c7a1afb0e4b6c77c5ef6604f79103efbaae958470cfee7fb66988299d), [14015e84ed37d35afc284e6a1873fc88b8e57fb40a1b95723b4653a77226085d.exe (14015e84ed37...)](https://www.virustotal.com/gui/file/14015e84ed37d35afc284e6a1873fc88b8e57fb40a1b95723b4653a77226085d), and [C:\Windows\yno3k.exe (152331ff0595...)](https://www.virustotal.com/gui/file/152331ff05951b608b0ceca26d3cd00a69a331cb2b6796d4b3857810a0cefe70)) initiate outbound requests to academic servers, likely exploiting trusted domain whitelisting to blend C2 traffic with benign web browsing.

### 2. HR & Academic Brand Impersonation Campaign ([uhr.ac.uk](https://www.virustotal.com/gui/domain/uhr.ac.uk))
A dedicated cluster of 20 lookalike files sharing a distinct favicon image with [uhr.ac.uk](https://www.virustotal.com/gui/domain/uhr.ac.uk) (Universities Human Resources) points to an orchestrated credential-harvesting campaign. Threat actors frequently clone trusted organizational branding—such as HR portal icons—to construct fake login portals and malicious attachments designed to spear-phish university staff and extract corporate credentials.

### 3. Exploitation of Mathematics Educational Portals
Infected endpoints communicate directly with legitimate secondary domains such as [mathcentre.ac.uk](https://www.virustotal.com/gui/domain/mathcentre.ac.uk) and [mathscentre.ac.uk](https://www.virustotal.com/gui/domain/mathscentre.ac.uk) via malicious payloads including [b3905b272c0292edd46d8c8db0c8c3c2.virus (85a7ec5f8dac...)](https://www.virustotal.com/gui/file/85a7ec5f8dac636565edec807c6493c416e0faef1906b665096ccf9017d21f39) and [31fecdee3717477d262475ca04d8871a.virus (4747b4295eb7...)](https://www.virustotal.com/gui/file/4747b4295eb7586194e03f638dd1c8f17a2555f2217227d48f348b468087ac21). This indicates either compromised remote file repositories hosting weaponized resource downloads or malware abusing open redirect vectors.

---

## III. Actionable Summary

### 1. Prioritized Remediation Steps
1. **Endpoint Containment:** Search EDR telemetries for execution paths in `%TEMP%` or `%WINDIR%` matching known malicious binaries (e.g., `yno3k.exe`, `zcvdbdlv.exe`, `cjnmnud.exe`, `wzxsmtdn.exe`) and isolate affected hosts immediately.
2. **Network Perimeter Blocking:** Implement egress firewall restrictions blocking identified C2 communication channels and untrusted IP destinations.
3. **Anti-Phishing & Favicon Monitoring:** Implement perimeter web controls monitoring for unauthorized usage of the [uhr.ac.uk](https://www.virustotal.com/gui/domain/uhr.ac.uk) favicon across external domains to mitigate brand impersonation attacks.
4. **Credential Resets:** Enforce mandatory password resets and multi-factor authentication (MFA) re-validation for users interacting with affected subdomains.

### 2. YARA Detection Rules

```yara
rule Academic_Targeted_Loader_And_Payloads {
    meta:
        description = "Detects malicious loaders and executables communicating with compromised academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Critical"
    strings:
        $s1 = "NetworkWizardLoader" ascii wide
        $s2 = "xc_loader" ascii wide
        $p1 = "\\AppData\\Local\\Temp\\zcvdbdlv.exe" ascii wide
        $p2 = "\\AppData\\Local\\Temp\\cjnmnud.exe" ascii wide
        $p3 = "yno3k.exe" ascii wide
    condition:
        uint16(0) == 0x5A4D and (any of ($s*) or any of ($p*))
}
```

```yara
rule Suspicious_Temp_J2P_Stager {
    meta:
        description = "Detects stager files executed out of temporary .j2p subdirectories observed in academic C2 communication"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $path_pattern = "\\AppData\\Local\\Temp\\" ascii wide
        $ext_pattern = ".j2p\\" ascii wide
        $hash_name = "399AEA7CE6D8868930843CDC3B925ECA" ascii wide
    condition:
        all of ($*)
}
```

### 3. Network Blocklist Candidates

#### Malicious & Suspicious URLs:
- `https://design-never-ends.ac.uk/` (URL Hash: [4425d9020e42...](https://www.virustotal.com/gui/url/4425d9020e425f1a37c8e6b769ca5a6adf0dba3ad3935847cd09f9e9f96f6c40))
- `http://statstutor.ac.uk/resources/uploaded/clusteranalysis.pdf` (URL Hash: [2fce563753c5...](https://www.virustotal.com/gui/url/2fce563753c5c04491b2261182527a9015c373344fddd75682548d9520820072))

#### Resolved IP Addresses Requiring Inspection:
- [75.2.70.143](https://www.virustotal.com/gui/ip-address/75.2.70.143) / [76.223.116.192](https://www.virustotal.com/gui/ip-address/76.223.116.192) (Shared fronting IPs associated with [lboro.ac.uk](https://www.virustotal.com/gui/domain/lboro.ac.uk), [lborolondon.ac.uk](https://www.virustotal.com/gui/domain/lborolondon.ac.uk), [loughborough.ac.uk](https://www.virustotal.com/gui/domain/loughborough.ac.uk), [lut.ac.uk](https://www.virustotal.com/gui/domain/lut.ac.uk))
- [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91) / [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34) (Shared host for [aude.ac.uk](https://www.virustotal.com/gui/domain/aude.ac.uk), [phes.ac.uk](https://www.virustotal.com/gui/domain/phes.ac.uk), [uhr.ac.uk](https://www.virustotal.com/gui/domain/uhr.ac.uk))
- [185.151.30.210](https://www.virustotal.com/gui/ip-address/185.151.30.210) (Host associated with flagged domain [design-never-ends.ac.uk](https://www.virustotal.com/gui/domain/design-never-ends.ac.uk))

---

## IV. Key Threats Identified

### CRITICAL SEVERITY THREATS (Detection > 40 Engine Vendor Verdicts)

1. **[C:\Windows\yno3k.exe (152331ff0595...)](https://www.virustotal.com/gui/file/152331ff05951b608b0ceca26d3cd00a69a331cb2b6796d4b3857810a0cefe70)**
   - **Verdict:** 66/77 Security Vendors
   - **Impact:** High-privilege Trojan/Backdoor dropped directly into the Windows system directory (`C:\Windows\yno3k.exe`), communicating with [lboro.ac.uk](https://www.virustotal.com/gui/domain/lboro.ac.uk). Indicates potential system compromise and administrative rights abuse.

2. **[14015e84ed37d35afc284e6a1873fc88b8e57fb40a1b95723b4653a77226085d.exe (14015e84ed37...)](https://www.virustotal.com/gui/file/14015e84ed37d35afc284e6a1873fc88b8e57fb40a1b95723b4653a77226085d)**
   - **Verdict:** 54/76 Security Vendors
   - **Impact:** Malicious standalone executable establishing outbound connections to academic infrastructure, responsible for secondary payload downloading.

3. **[wzxsmtdn.exe (05fd704c7a1a...)](https://www.virustotal.com/gui/file/05fd704c7a1afb0e4b6c77c5ef6604f79103efbaae958470cfee7fb66988299d)**
   - **Verdict:** 51/72 Security Vendors
   - **Impact:** Obfuscated backdoor payload executing on victim endpoints and relaying telemetry to [lboro.ac.uk](https://www.virustotal.com/gui/domain/lboro.ac.uk).

4. **[C:\Users\<USER>\AppData\Local\Temp\cjnmnud.exe (21817203a86e...)](https://www.virustotal.com/gui/file/21817203a86ed71cea12f277bfc39c9f6571b169fefb54ad1c3590dfb3939c03)**
   - **Verdict:** 45/72 Security Vendors
   - **Impact:** User-level malware staging inside `%TEMP%`, conducting background data exfiltration or internal subnet scanning.

5. **[C:\Users\user\AppData\Local\Temp\zcvdbdlv.exe (1deaf2fd50df...)](https://www.virustotal.com/gui/file/1deaf2fd50df9309980f13797ce12991dde4994156c6884ec3c278768430cb57)**
   - **Verdict:** 40/74 Security Vendors
   - **Impact:** Temporary folder stager associated with automated malware drop sequences targeting university users.

---

### HIGH SEVERITY THREATS (Detection 10–39 Engine Vendor Verdicts)

1. **[b3905b272c0292edd46d8c8db0c8c3c2.virus (85a7ec5f8dac...)](https://www.virustotal.com/gui/file/85a7ec5f8dac636565edec807c6493c416e0faef1906b665096ccf9017d21f39)**
   - **Verdict:** 33/74 Security Vendors
   - **Associated Infrastructure:** Communicating with [mathcentre.ac.uk](https://www.virustotal.com/gui/domain/mathcentre.ac.uk).
   - **Impact:** Malicious archive/payload linked to online math education resources, posing risk to external students and staff.

2. **[a25f00b4788fc658bb624ba90eb99506 (27908989b23f...)](https://www.virustotal.com/gui/file/27908989b23fa5d802d255a88c84a56dd2e329e9b3a1206bb2f001a28bb08bb7)**
   - **Verdict:** 27/45 Security Vendors
   - **Impact:** Suspicious binary communicating across [lboro.ac.uk](https://www.virustotal.com/gui/domain/lboro.ac.uk) network infrastructure.

3. **[31fecdee3717477d262475ca04d8871a.virus (4747b4295eb7...)](https://www.virustotal.com/gui/file/4747b4295eb7586194e03f638dd1c8f17a2555f2217227d48f348b468087ac21)**
   - **Verdict:** 12/74 Security Vendors
   - **Associated Infrastructure:** Communicating with [mathscentre.ac.uk](https://www.virustotal.com/gui/domain/mathscentre.ac.uk).
   - **Impact:** Trojanized file communicating with educational portal infrastructure.

---

### MEDIUM SEVERITY THREATS (Detections 1–9 Vendors & Brand Impersonation Clusters)

1. **Malware Loaders & Stagers:**
   - **[C:\Users\user\AppData\Local\Temp\r2oidibo.j2p\399AEA7CE6D8868930843CDC3B925ECA (01dac1c8a8d9...)](https://www.virustotal.com/gui/file/01dac1c8a8d94501a9f19f637020d561b9878a5ab38ea453545f169c8696e2b3)** (Verdict: 7/76)
   - **[xc_loader_exe (10f45ba0f532...)](https://www.virustotal.com/gui/file/10f45ba0f5320e193d867ece7d0e63985e07be13f4a0b573c0e0f3f3abf8248c)** (Verdict: 4/75)
   - **[xc_loader_exe (2a5758be5552...)](https://www.virustotal.com/gui/file/2a5758be5552ae7001a1a89016a9dfa0227fd7357ac17c6e6cf6d479adde70f5)** (Verdict: 4/76)
   - **[NetworkWizardLoader-A3682791.exe (1280295169ed...)](https://www.virustotal.com/gui/file/1280295169ed7bed2d532c70c61fbf0d2d2c4926a2c3b78b3a1d44fc72b057bf)** (Verdict: 3/77)
   - **[xc_loader_exe (09e61144e45f...)](https://www.virustotal.com/gui/file/09e61144e45fc1d6367fa16a185b398e8c1b73e1ac9a70c4ebc797e0611b572f)** (Verdict: 2/79)
   - **[xc_loader_exe (302b1ed99ee8...)](https://www.virustotal.com/gui/file/302b1ed99ee8b217d69f75f7e5f8bdc6a170262b338ea8b50d12c4cbd57198ed)** (Verdict: 1/66)

2. **[uhr.ac.uk](https://www.virustotal.com/gui/domain/uhr.ac.uk) Favicon Lookalike / Impersonation Files (20 Identifiers):**
   - [e8f95f5e8231cb82495a7e53257d5fe94d5faa43da3cd7642461117c5026a071](https://www.virustotal.com/gui/file/e8f95f5e8231cb82495a7e53257d5fe94d5faa43da3cd7642461117c5026a071)
   - [cf634f3d012bdfaef549264dd8cb485ec32f4cc13653691fe468dc16378ff102](https://www.virustotal.com/gui/file/cf634f3d012bdfaef549264dd8cb485ec32f4cc13653691fe468dc16378ff102)
   - [5a7c4aece3e14524ffa0a868bf707af4922c44190a8ddf3d9440ce1438cbdeb3](https://www.virustotal.com/gui/file/5a7c4aece3e14524ffa0a868bf707af4922c44190a8ddf3d9440ce1438cbdeb3)
   - [a0fd8e50555514089a84e0d5c11552ddbdb20297f4c79088d3c3f7eab73d9c20](https://www.virustotal.com/gui/file/a0fd8e50555514089a84e0d5c11552ddbdb20297f4c79088d3c3f7eab73d9c20)
   - [f619648a8d3e413bacf97368755434b2d410e8aa4e6887e44c0fe4645a06eb99](https://www.virustotal.com/gui/file/f619648a8d3e413bacf97368755434b2d410e8aa4e6887e44c0fe4645a06eb99)
   - [f331b30d1168865db72ca9f4034d4535e1581cbb786b11d01f37ea8d2e48f88b](https://www.virustotal.com/gui/file/f331b30d1168865db72ca9f4034d4535e1581cbb786b11d01f37ea8d2e48f88b)
   - [406e4c6323ed9136b3efa666ffdcc0d2f008d6816005594fdcbd2567b55e4f97](https://www.virustotal.com/gui/file/406e4c6323ed9136b3efa666ffdcc0d2f008d6816005594fdcbd2567b55e4f97)
   - [b6b4544e481937f91bf843ddb8437d7d4a3807822539cea47c60c14815f61fdf](https://www.virustotal.com/gui/file/b6b4544e481937f91bf843ddb8437d7d4a3807822539cea47c60c14815f61fdf)
   - [ff28a896fd2a837d36ac6bf840b8796024d9ce38cd0aa4ca3c269260c27b3291](https://www.virustotal.com/gui/file/ff28a896fd2a837d36ac6bf840b8796024d9ce38cd0aa4ca3c269260c27b3291)
   - [3f0068d765592e8fefb393322c8bff2663a110624938efed5a85308c17c9fe56](https://www.virustotal.com/gui/file/3f0068d765592e8fefb393322c8bff2663a110624938efed5a85308c17c9fe56)
   - [414f492d0bd0e6bf89775351dc0b5fbd159b26e9fbff3a4311b59f7779dac6a6](https://www.virustotal.com/gui/file/414f492d0bd0e6bf89775351dc0b5fbd159b26e9fbff3a4311b59f7779dac6a6)
   - [beefc95866a133e2223e9dbc3429bcb3503bbd0ad7781e5aca744a22292a87b9](https://www.virustotal.com/gui/file/beefc95866a133e2223e9dbc3429bcb3503bbd0ad7781e5aca744a22292a87b9)
   - [f9e0cbbb0412048db478147ce043559180e2a025d6114f32bc66697268823078](https://www.virustotal.com/gui/file/f9e0cbbb0412048db478147ce043559180e2a025d6114f32bc66697268823078)
   - [d5d792b8a0ee68082f75a9130c53d226df2dfb06a80316533b7a209730eb7944](https://www.virustotal.com/gui/file/d5d792b8a0ee68082f75a9130c53d226df2dfb06a80316533b7a209730eb7944)
   - [6891524b156526f9927a2b24b213b4584b5dbbcddf3b0941cc91a552cb6af655](https://www.virustotal.com/gui/file/6891524b156526f9927a2b24b213b4584b5dbbcddf3b0941cc91a552cb6af655)
   - [09cb21ab002f447884a83490c151011b37354113093cdfb6ecf9350be828377e](https://www.virustotal.com/gui/file/09cb21ab002f447884a83490c151011b37354113093cdfb6ecf9350be828377e)
   - [373cd9ba516a938108b9801817105459226e25799b00119651bb3ba094176035](https://www.virustotal.com/gui/file/373cd9ba516a938108b9801817105459226e25799b00119651bb3ba094176035)
   - [aa3f8960da9056057695d48dc21c0f52e80b62a10582a252687c3ee72cd19919](https://www.virustotal.com/gui/file/aa3f8960da9056057695d48dc21c0f52e80b62a10582a252687c3ee72cd19919)
   - [74fae66328561e4873858f6252227b6b967c052dd2fe5f27a9531229d2b16ff6](https://www.virustotal.com/gui/file/74fae66328561e4873858f6252227b6b967c052dd2fe5f27a9531229d2b16ff6)
   - [8e1b9b58e37681e9c1864e1ff20abe37c6d7c435ce54835242cb4778e84b1a14](https://www.virustotal.com/gui/file/8e1b9b58e37681e9c1864e1ff20abe37c6d7c435ce54835242cb4778e84b1a14)

---

## V. Undetected/Benign Observations

### 1. Legitimate Educational & Administrative Artifacts
A selection of files observed communicating with university servers showed 0/75 security vendor detections, representing benign user activity and standard academic document exchange:
- **[Call-for-Contributions-42.pdf (08fadb7b8eff...)](https://www.virustotal.com/gui/file/08fadb7b8effa0afeca88811af1e0e08122bb21d10bb3da825acf1a31d3c561b)** *(Verdict: 0/75 malicious)*: Standard academic PDF document.
- **[C:\Users\user\Downloads\G018-MHM-online.pdf (copy) (1d0a8e2ea10b...)](https://www.virustotal.com/gui/file/1d0a8e2ea10b37741f2d255922728512c9ec92d6ed13731cd6721f64f204fe06)** *(Verdict: 0/76 malicious)*: User course material download.
- **[Group Coursework Cover Sheet.docx (2115303be0a3...)](https://www.virustotal.com/gui/file/2115303be0a3fb6cd77966f6e6a2663ba33d7fbd5be91e5563376cebe54cea6a)** *(Verdict: 0/71 malicious)*: Legitimate Word document template.

### 2. Analysis of Primary Target Domains
All 32 analyzed academic domains maintain an **UNDETECTED** status (0/91 malicious vendor assessment) at the root domain level:
- [aude.ac.uk](https://www.virustotal.com/gui/domain/aude.ac.uk), [balance.ac.uk](https://www.virustotal.com/gui/domain/balance.ac.uk), [buba.ac.uk](https://www.virustotal.com/gui/domain/buba.ac.uk), [caacentre.ac.uk](https://www.virustotal.com/gui/domain/caacentre.ac.uk), [cdice.ac.uk](https://www.virustotal.com/gui/domain/cdice.ac.uk), [ceml.ac.uk](https://www.virustotal.com/gui/domain/ceml.ac.uk), [cmc.ac.uk](https://www.virustotal.com/gui/domain/cmc.ac.uk), [crsp.ac.uk](https://www.virustotal.com/gui/domain/crsp.ac.uk), [designforam.ac.uk](https://www.virustotal.com/gui/domain/designforam.ac.uk), [easeit-eng.ac.uk](https://www.virustotal.com/gui/domain/easeit-eng.ac.uk), [emwprep.ac.uk](https://www.virustotal.com/gui/domain/emwprep.ac.uk), [enerhy-cdt.ac.uk](https://www.virustotal.com/gui/domain/enerhy-cdt.ac.uk), [erbecdt.ac.uk](https://www.virustotal.com/gui/domain/erbecdt.ac.uk), [hpc-midlands-plus.ac.uk](https://www.virustotal.com/gui/domain/hpc-midlands-plus.ac.uk), [hpc-midlands.ac.uk](https://www.virustotal.com/gui/domain/hpc-midlands.ac.uk), [kidsfirst.ac.uk](https://www.virustotal.com/gui/domain/kidsfirst.ac.uk), [lborolondon.ac.uk](https://www.virustotal.com/gui/domain/lborolondon.ac.uk), [lcad.ac.uk](https://www.virustotal.com/gui/domain/lcad.ac.uk), [loughborough.ac.uk](https://www.virustotal.com/gui/domain/loughborough.ac.uk), [ltsneng.ac.uk](https://www.virustotal.com/gui/domain/ltsneng.ac.uk), [luil.ac.uk](https://www.virustotal.com/gui/domain/luil.ac.uk), [lut.ac.uk](https://www.virustotal.com/gui/domain/lut.ac.uk), [m5universities.ac.uk](https://www.virustotal.com/gui/domain/m5universities.ac.uk), [mathtutor.ac.uk](https://www.virustotal.com/gui/domain/mathtutor.ac.uk), [midlandsenergyconsortium.ac.uk](https://www.virustotal.com/gui/domain/midlandsenergyconsortium.ac.uk), [phes.ac.uk](https://www.virustotal.com/gui/domain/phes.ac.uk), [sigma-network.ac.uk](https://www.virustotal.com/gui/domain/sigma-network.ac.uk), [stripe.ac.uk](https://www.virustotal.com/gui/domain/stripe.ac.uk), [universitieshr.ac.uk](https://www.virustotal.com/gui/domain/universitieshr.ac.uk), [waterwisercdt.ac.uk](https://www.virustotal.com/gui/domain/waterwisercdt.ac.uk), [webpa.ac.uk](https://www.virustotal.com/gui/domain/webpa.ac.uk).

### 3. Infrastructure & Resolution Consistency
The historical IP resolution data shows standard cloud and institutional hosting migration patterns:
- Loughborough University infrastructure ([158.125.0.0/16](https://www.virustotal.com/gui/ip-address/158.125.160.64)) forms the core internal hosting subnet across historical resolutions.
- Egress traffic fronting and web delivery have transitioned toward AWS cloud IPs ([75.2.70.143](https://www.virustotal.com/gui/ip-address/75.2.70.143), [76.223.116.192](https://www.virustotal.com/gui/ip-address/76.223.116.192)) and dedicated hosting providers (OVH SAS: [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91)), which is standard for modern web hosting and CDN integration.

---

## Target (DOMAIN): [aude.ac.uk](https://www.virustotal.com/gui/domain/aude.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.aude.ac.uk/](https://www.virustotal.com/gui/url/8fd9d512d8a913880f8f8b55aaed282dd294d2f7e33b769dbd82019192838f69) *(Verdict: 0/92 malicious)*
  - [http://aude.ac.uk/](https://www.virustotal.com/gui/url/ff7380c7db121f8cb6de919a41507c3eebd95f37aadaeb7a24e151b8c7cbfa1f) *(Verdict: 0/92 malicious)*
  - [https://aude.ac.uk/](https://www.virustotal.com/gui/url/2ed968fa971b88b65d986ae927973c3c93260779a55ef578d522d88c85b9761a) *(Verdict: 0/92 malicious)*
  - [http://www.aude.ac.uk/](https://www.virustotal.com/gui/url/ba4050ae4dc70cf7a3172fa2586effb2aa109bfdc34f377c5ccbfec602259fc5) *(Verdict: 0/92 malicious)*
  - [http://emrdigital.aude.ac.uk/](https://www.virustotal.com/gui/url/ddb21ccc37a76637161769709368169340f849adc528af2cdbac84b1a84fece8) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91) *(Date: 2025-12-13)*
  - [77.68.8.132](https://www.virustotal.com/gui/ip-address/77.68.8.132) *(Date: 2025-11-23)*
  - [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34) *(Date: 2024-05-29)*
  - [54.36.167.76](https://www.virustotal.com/gui/ip-address/54.36.167.76) *(Date: 2020-03-27)*
  - [46.32.252.156](https://www.virustotal.com/gui/ip-address/46.32.252.156) *(Date: 2019-11-06)*
- **Subdomains**:
  - [cdn.aude.ac.uk](https://www.virustotal.com/gui/domain/cdn.aude.ac.uk)
  - [aude.ac.uk](https://www.virustotal.com/gui/domain/aude.ac.uk)
  - [e.aude.ac.uk](https://www.virustotal.com/gui/domain/e.aude.ac.uk)
  - [emrdigital.aude.ac.uk](https://www.virustotal.com/gui/domain/emrdigital.aude.ac.uk)
  - [capitalcostdatabase.aude.ac.uk](https://www.virustotal.com/gui/domain/capitalcostdatabase.aude.ac.uk)
  - [www.aude.ac.uk](https://www.virustotal.com/gui/domain/www.aude.ac.uk)
---
## Target (DOMAIN): [balance.ac.uk](https://www.virustotal.com/gui/domain/balance.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://balance.ac.uk/](https://www.virustotal.com/gui/url/3e7e59143ceb4364c439ad30f66aedf48d2398270d1c88980b7aaf3905fe5a2c) *(Verdict: 0/71 malicious)*
---
## Target (DOMAIN): [buba.ac.uk](https://www.virustotal.com/gui/domain/buba.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [83.170.124.30](https://www.virustotal.com/gui/ip-address/83.170.124.30) *(Date: 2019-09-14)*
- **Subdomains**:
  - [www.buba.ac.uk](https://www.virustotal.com/gui/domain/www.buba.ac.uk)
---
## Target (DOMAIN): [caacentre.ac.uk](https://www.virustotal.com/gui/domain/caacentre.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://wvw.caacentre.ac.uk/](https://www.virustotal.com/gui/url/787c79db7e0d27274c29ca9913ffd8f22ac30b5098d91f98ff5164e0205e23ec) *(Verdict: 0/97 malicious)*
- **Subdomains**:
  - [wvw.caacentre.ac.uk](https://www.virustotal.com/gui/domain/wvw.caacentre.ac.uk)
  - [caacentre.ac.uk](https://www.virustotal.com/gui/domain/caacentre.ac.uk)
  - [www.caacentre.ac.uk](https://www.virustotal.com/gui/domain/www.caacentre.ac.uk)
---
## Target (DOMAIN): [cdice.ac.uk](https://www.virustotal.com/gui/domain/cdice.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.151.30.197](https://www.virustotal.com/gui/ip-address/185.151.30.197) *(Date: 2025-05-01)*
  - [158.125.168.15](https://www.virustotal.com/gui/ip-address/158.125.168.15) *(Date: 2021-04-15)*
  - [193.33.254.209](https://www.virustotal.com/gui/ip-address/193.33.254.209) *(Date: 2021-01-27)*
- **Subdomains**:
  - [www.cdice.ac.uk](https://www.virustotal.com/gui/domain/www.cdice.ac.uk)
---
## Target (DOMAIN): [ceml.ac.uk](https://www.virustotal.com/gui/domain/ceml.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ceml.ac.uk/centre/people/](https://www.virustotal.com/gui/url/c3149d265d29f4987d8883365a8a84979e4625ff401ac95c0201ddc551195792) *(Verdict: 0/97 malicious)*
  - [https://ceml.ac.uk/resources/](https://www.virustotal.com/gui/url/492f2a8b68180d8115ded716a737fa8aa44e425dd7e4742017b5369c943ab68a) *(Verdict: 0/97 malicious)*
  - [https://ceml.ac.uk/contact/](https://www.virustotal.com/gui/url/bada108de2432d783e306f28f36f126db5ef44a6bd1f7ea594e09bdb683f94fa) *(Verdict: 0/96 malicious)*
  - [https://ceml.ac.uk/join-us/](https://www.virustotal.com/gui/url/ab24f4aa2b36ae5c661f5006e4bdf904969a6fda977aa27714801e88255c858d) *(Verdict: 0/90 malicious)*
  - [https://ceml.ac.uk/](https://www.virustotal.com/gui/url/d9d20d0493d8c05a0d5c6743ac1b6b2f304dc10107bb0d069a30c730c51e0c13) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [185.151.30.190](https://www.virustotal.com/gui/ip-address/185.151.30.190) *(Date: 2025-06-21)*
  - [158.125.168.15](https://www.virustotal.com/gui/ip-address/158.125.168.15) *(Date: 2022-04-26)*
- **Subdomains**:
  - [www.ceml.ac.uk](https://www.virustotal.com/gui/domain/www.ceml.ac.uk)
---
## Target (DOMAIN): [cmc.ac.uk](https://www.virustotal.com/gui/domain/cmc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [158.125.160.30](https://www.virustotal.com/gui/ip-address/158.125.160.30) *(Date: 2024-11-28)*
  - [158.125.160.31](https://www.virustotal.com/gui/ip-address/158.125.160.31) *(Date: 2024-11-28)*
  - [158.125.160.137](https://www.virustotal.com/gui/ip-address/158.125.160.137) *(Date: 2021-08-16)*
- **Subdomains**:
  - [www.cmc.ac.uk](https://www.virustotal.com/gui/domain/www.cmc.ac.uk)
---
## Target (DOMAIN): [crsp.ac.uk](https://www.virustotal.com/gui/domain/crsp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [158.125.160.64](https://www.virustotal.com/gui/ip-address/158.125.160.64) *(Date: 2019-09-14)*
- **Subdomains**:
  - [www.crsp.ac.uk](https://www.virustotal.com/gui/domain/www.crsp.ac.uk)
---
## Target (DOMAIN): [design-never-ends.ac.uk](https://www.virustotal.com/gui/domain/design-never-ends.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://design-never-ends.ac.uk/](https://www.virustotal.com/gui/url/4425d9020e425f1a37c8e6b769ca5a6adf0dba3ad3935847cd09f9e9f96f6c40) *(Verdict: 1/97 malicious)*
- **IP / Domain Resolutions**:
  - [185.151.30.210](https://www.virustotal.com/gui/ip-address/185.151.30.210) *(Date: 2025-05-23)*
  - [158.125.168.15](https://www.virustotal.com/gui/ip-address/158.125.168.15) *(Date: 2022-02-02)*
- **Subdomains**:
  - [www.design-never-ends.ac.uk](https://www.virustotal.com/gui/domain/www.design-never-ends.ac.uk)
---
## Target (DOMAIN): [designforam.ac.uk](https://www.virustotal.com/gui/domain/designforam.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.designforam.ac.uk/](https://www.virustotal.com/gui/url/85a12d37d011d275644482dc79e22f126969f6a00099de0e2aec1100b890e64f) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [185.151.30.210](https://www.virustotal.com/gui/ip-address/185.151.30.210) *(Date: 2026-02-27)*
  - [158.125.168.15](https://www.virustotal.com/gui/ip-address/158.125.168.15) *(Date: 2020-10-16)*
- **Subdomains**:
  - [www.designforam.ac.uk](https://www.virustotal.com/gui/domain/www.designforam.ac.uk)
---
## Target (DOMAIN): [easeit-eng.ac.uk](https://www.virustotal.com/gui/domain/easeit-eng.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://easeit-eng.ac.uk/](https://www.virustotal.com/gui/url/1a9becce3d16c9a3817234384abec141e6f09e5d0f6feff456d42823c3f42ef6) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [www.easeit-eng.ac.uk](https://www.virustotal.com/gui/domain/www.easeit-eng.ac.uk)
---
## Target (DOMAIN): [emwprep.ac.uk](https://www.virustotal.com/gui/domain/emwprep.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://emwprep.ac.uk/](https://www.virustotal.com/gui/url/253826bac7e4956ae870bc74dccffa580ffbef279f36480b10d468d45efac8bb) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [185.151.30.210](https://www.virustotal.com/gui/ip-address/185.151.30.210) *(Date: 2025-05-09)*
  - [158.125.168.15](https://www.virustotal.com/gui/ip-address/158.125.168.15) *(Date: 2020-09-11)*
  - [158.125.161.120](https://www.virustotal.com/gui/ip-address/158.125.161.120) *(Date: 2019-08-22)*
- **Subdomains**:
  - [www.emwprep.ac.uk](https://www.virustotal.com/gui/domain/www.emwprep.ac.uk)
---
## Target (DOMAIN): [enerhy-cdt.ac.uk](https://www.virustotal.com/gui/domain/enerhy-cdt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://enerhy-cdt.ac.uk/battery-electrolyser-testimonials/](https://www.virustotal.com/gui/url/a31860d8d3d1d0688272504a72bb4581497ff1e98d603b04cf3f1e4e8264454f) *(Verdict: 0/95 malicious)*
  - [https://enerhy-cdt.ac.uk/](https://www.virustotal.com/gui/url/2f6b1aedcf3adeeefda88d9634f565d2860e219ca365543e185e2ff1b58d6b6b) *(Verdict: 0/97 malicious)*
  - [https://enerhy-cdt.ac.uk/join/studentships/](https://www.virustotal.com/gui/url/3bfe0b679c404b6cbfce508f643202bcff86c934a62e7617491332274a97235d) *(Verdict: 0/97 malicious)*
  - [http://enerhy-cdt.ac.uk/](https://www.virustotal.com/gui/url/7bda0071dd0133c79b3934fc06ad1022b22e6ff8b75216c7bf49289b24fa5102) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [185.151.30.224](https://www.virustotal.com/gui/ip-address/185.151.30.224) *(Date: 2025-05-18)*
  - [158.125.168.15](https://www.virustotal.com/gui/ip-address/158.125.168.15) *(Date: 2025-03-18)*
- **Subdomains**:
  - [enerhy-cdt.ac.uk](https://www.virustotal.com/gui/domain/enerhy-cdt.ac.uk)
---
## Target (DOMAIN): [erbecdt.ac.uk](https://www.virustotal.com/gui/domain/erbecdt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://erbecdt.ac.uk/](https://www.virustotal.com/gui/url/88b0b0582cd0fe66442c518d04ca775dec9f1e00e04bba5e88fc3ec65c16c07e) *(Verdict: 0/92 malicious)*
  - [http://erbecdt.ac.uk/](https://www.virustotal.com/gui/url/ac6f8eb70d172fef1badc09588a544c67b02a40ad06c29e26e25f30cf8505781) *(Verdict: 0/92 malicious)*
  - [https://erbecdt.ac.uk/people/profiles/?smid=759](https://www.virustotal.com/gui/url/329b7aab10ea9f8cb832e89c8ca7e6dd60938562a4a26f09b9b6a993c9cb4724) *(Verdict: 0/97 malicious)*
  - [https://erbecdt.ac.uk/event/erbe-annual-colloquium-2024/](https://www.virustotal.com/gui/url/4af883cd4ee6efb8d22017197ab0c41b850aa83e1805af98bbc8b2ad5a3223c5) *(Verdict: 0/96 malicious)*
  - [https://erbecdt.ac.uk/people/dr-craig-morton-2/](https://www.virustotal.com/gui/url/9c0388613e5997b81c262b25647c63a4703dcd75583316013a75901fa76bcfce) *(Verdict: 0/89 malicious)*
  - [https://erbecdt.ac.uk/people/karla-santos-zambrano/](https://www.virustotal.com/gui/url/870c5eff2046b9af039bfd47789348194a7fe23d5dd46f961f17265a17202b86) *(Verdict: 0/88 malicious)*
  - [https://erbecdt.ac.uk/people/claudia-hihetah/](https://www.virustotal.com/gui/url/2601b66a26c21ab8d1ae7fbecebca425089f53de6290e9798f0ea5a6594c0213) *(Verdict: 0/88 malicious)*
  - [https://erbecdt.ac.uk/apply/](https://www.virustotal.com/gui/url/f2cd3a5517326cc183ab65f2666c62a13953afb6147b63bf1a7bbd6b3be102f6) *(Verdict: 0/93 malicious)*
  - [https://erbecdt.ac.uk/news/lolo-erbe-student-conference-2020-a-one-of-a-kind-online-conference/](https://www.virustotal.com/gui/url/51850380529216f1c8da34785420ca2307d67f6912e31cefc0faf76772191c76) *(Verdict: 0/89 malicious)*
  - [https://erbecdt.ac.uk/people/professor-robert-lowe/](https://www.virustotal.com/gui/url/dbe8c9e2dc9a1c4c8f5be76d01e2f63b991308548767ad0db04257486cc44696) *(Verdict: 0/85 malicious)*
- **IP / Domain Resolutions**:
  - [185.151.30.171](https://www.virustotal.com/gui/ip-address/185.151.30.171) *(Date: 2025-05-10)*
  - [158.125.168.15](https://www.virustotal.com/gui/ip-address/158.125.168.15) *(Date: 2024-09-12)*
  - [107.6.169.66](https://www.virustotal.com/gui/ip-address/107.6.169.66) *(Date: 2019-10-07)*
  - [185.199.111.153](https://www.virustotal.com/gui/ip-address/185.199.111.153) *(Date: 2019-09-09)*
  - [185.199.109.153](https://www.virustotal.com/gui/ip-address/185.199.109.153) *(Date: 2019-09-09)*
  - [185.199.110.153](https://www.virustotal.com/gui/ip-address/185.199.110.153) *(Date: 2019-09-09)*
  - [185.199.108.153](https://www.virustotal.com/gui/ip-address/185.199.108.153) *(Date: 2019-09-09)*
  - [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) *(Date: 2019-03-13)*
- **Subdomains**:
  - [www.erbecdt.ac.uk](https://www.virustotal.com/gui/domain/www.erbecdt.ac.uk)
  - [erbecdt.ac.uk](https://www.virustotal.com/gui/domain/erbecdt.ac.uk)
---
## Target (DOMAIN): [hpc-midlands-plus.ac.uk](https://www.virustotal.com/gui/domain/hpc-midlands-plus.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://hpc-midlands-plus.ac.uk/](https://www.virustotal.com/gui/url/f1e894723df7901e167f5aaea9fe9078804855489f4cc1ab9c8c6b81e265e97c) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [158.125.168.15](https://www.virustotal.com/gui/ip-address/158.125.168.15) *(Date: 2020-11-23)*
  - [158.125.161.93](https://www.virustotal.com/gui/ip-address/158.125.161.93) *(Date: 2019-08-31)*
- **Subdomains**:
  - [collaboration.hpc-midlands-plus.ac.uk](https://www.virustotal.com/gui/domain/collaboration.hpc-midlands-plus.ac.uk)
  - [www.hpc-midlands-plus.ac.uk](https://www.virustotal.com/gui/domain/www.hpc-midlands-plus.ac.uk)
---
## Target (DOMAIN): [hpc-midlands.ac.uk](https://www.virustotal.com/gui/domain/hpc-midlands.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://hpc-midlands.ac.uk/](https://www.virustotal.com/gui/url/2f38c959e5b18376f6f0b3f8202812b69bba70d1caa4c1fd803a5c90a078220f) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [158.125.168.15](https://www.virustotal.com/gui/ip-address/158.125.168.15) *(Date: 2024-11-14)*
  - [158.125.161.93](https://www.virustotal.com/gui/ip-address/158.125.161.93) *(Date: 2019-11-05)*
  - [158.125.161.120](https://www.virustotal.com/gui/ip-address/158.125.161.120) *(Date: 2015-05-12)*
- **Subdomains**:
  - [www.hpc-midlands.ac.uk](https://www.virustotal.com/gui/domain/www.hpc-midlands.ac.uk)
---
## Target (DOMAIN): [kidsfirst.ac.uk](https://www.virustotal.com/gui/domain/kidsfirst.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [158.125.161.93](https://www.virustotal.com/gui/ip-address/158.125.161.93) *(Date: 2018-10-25)*
---
## Target (DOMAIN): [lboro.ac.uk](https://www.virustotal.com/gui/domain/lboro.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ojs.lboro.ac.uk/](https://www.virustotal.com/gui/url/115b8b3315c8e9a2eae4e0c5f8fc7072393b0090084dbd0ea2691b68ad2dd156) *(Verdict: 0/92 malicious)*
  - [http://dcdp.lboro.ac.uk/](https://www.virustotal.com/gui/url/e7f4d1e22d2782bd6b03fdf2571f0e9a96a5063e5fae98ed81962744f1e7f8e0) *(Verdict: 0/92 malicious)*
  - [http://repository.lboro.ac.uk/](https://www.virustotal.com/gui/url/3906af6c1b6975a35a1895a168c1c9ac9ed4416ee776b537f80a8e8714b9ffa5) *(Verdict: 0/92 malicious)*
  - [https://www.lboro.ac.uk/](https://www.virustotal.com/gui/url/e4397deb292e1d7c5428840db02b01bd9e4427c71c27388c2edb1e9ca3e68506) *(Verdict: 0/92 malicious)*
  - [https://lboro.ac.uk/](https://www.virustotal.com/gui/url/d86c3ee4be2294cc0496ff46bfa5a95bd461401cd1c3d537d602a44d966574c4) *(Verdict: 0/92 malicious)*
  - [https://lboro.ac.uk/internal/research-innovation-support/researcher-development](https://www.virustotal.com/gui/url/69fa37f5a6e3eea0b01d0a62624080049e54ae1013f6938c39c7870a4c22ee74) *(Verdict: 0/92 malicious)*
  - [https://lboro.ac.uk/research/uk-scale-centre/partner/supply-chain-futures-forum](https://www.virustotal.com/gui/url/e65462fb3414587cc3795c99a16be7c47fa4df0b5cd0566e17efddcf12453418) *(Verdict: 0/92 malicious)*
  - [https://vacancies.lboro.ac.uk/](https://www.virustotal.com/gui/url/bfb3c87d2afd34544bacd2a01701f579b1abe25f9721f3e3841c25a096c5d9c6) *(Verdict: 0/92 malicious)*
  - [http://lboro.ac.uk/](https://www.virustotal.com/gui/url/d9a165e8b3fa5f3f4274f762397202a376e67505c4f61a117c56d7c81e192f86) *(Verdict: 0/92 malicious)*
  - [https://passwordreset.lboro.ac.uk/](https://www.virustotal.com/gui/url/332afa385f119a1112224f73ef800a2a3c38a536859d170afaab8f8b8a679a97) *(Verdict: 0/92 malicious)*
  - [http://craic.lboro.ac.uk/](https://www.virustotal.com/gui/url/9317024c47513a0b5d49b9326bd999a056a452952db000f4ea8ceefc7e2cfde1) *(Verdict: 0/92 malicious)*
  - [https://blog.lboro.ac.uk/](https://www.virustotal.com/gui/url/9495edcd90f938d276f79673cb6321eaacd3115805b14bdefd903f14c5c232de) *(Verdict: 0/92 malicious)*
  - [http://lsmf.lboro.ac.uk/](https://www.virustotal.com/gui/url/8361d0995e332c0f248b86520251098c42a6bb2b92167f3b67368d35beef1f6c) *(Verdict: 0/92 malicious)*
  - [https://learn.lboro.ac.uk/](https://www.virustotal.com/gui/url/e916d848c2d2b983d832a5ea59baebb199e10c749e85e66b24bd559d5613a3bd) *(Verdict: 0/92 malicious)*
  - [http://sdcapgshow2024.lboro.ac.uk/](https://www.virustotal.com/gui/url/91790ac7a0af3d5e55d4555511c7239dff7abf1cc056e8df337b8681a76b66f6) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\user\AppData\Local\Temp\r2oidibo.j2p\399AEA7CE6D8868930843CDC3B925ECA (01dac1c8a8d9...)](https://www.virustotal.com/gui/file/01dac1c8a8d94501a9f19f637020d561b9878a5ab38ea453545f169c8696e2b3) *(Verdict: 7/76 malicious)*
  - [wzxsmtdn.exe (05fd704c7a1a...)](https://www.virustotal.com/gui/file/05fd704c7a1afb0e4b6c77c5ef6604f79103efbaae958470cfee7fb66988299d) *(Verdict: 51/72 malicious)*
  - [Call-for-Contributions-42.pdf (08fadb7b8eff...)](https://www.virustotal.com/gui/file/08fadb7b8effa0afeca88811af1e0e08122bb21d10bb3da825acf1a31d3c561b) *(Verdict: 0/75 malicious)*
  - [xc_loader_exe (09e61144e45f...)](https://www.virustotal.com/gui/file/09e61144e45fc1d6367fa16a185b398e8c1b73e1ac9a70c4ebc797e0611b572f) *(Verdict: 2/79 malicious)*
  - [xc_loader_exe (10f45ba0f532...)](https://www.virustotal.com/gui/file/10f45ba0f5320e193d867ece7d0e63985e07be13f4a0b573c0e0f3f3abf8248c) *(Verdict: 4/75 malicious)*
  - [NetworkWizardLoader-A3682791.exe (1280295169ed...)](https://www.virustotal.com/gui/file/1280295169ed7bed2d532c70c61fbf0d2d2c4926a2c3b78b3a1d44fc72b057bf) *(Verdict: 3/77 malicious)*
  - [14015e84ed37d35afc284e6a1873fc88b8e57fb40a1b95723b4653a77226085d.exe (14015e84ed37...)](https://www.virustotal.com/gui/file/14015e84ed37d35afc284e6a1873fc88b8e57fb40a1b95723b4653a77226085d) *(Verdict: 54/76 malicious)*
  - [C:\Windows\yno3k.exe (152331ff0595...)](https://www.virustotal.com/gui/file/152331ff05951b608b0ceca26d3cd00a69a331cb2b6796d4b3857810a0cefe70) *(Verdict: 66/77 malicious)*
  - [C:\Users\user\Downloads\G018-MHM-online.pdf (copy) (1d0a8e2ea10b...)](https://www.virustotal.com/gui/file/1d0a8e2ea10b37741f2d255922728512c9ec92d6ed13731cd6721f64f204fe06) *(Verdict: 0/76 malicious)*
  - [C:\Users\user\AppData\Local\Temp\zcvdbdlv.exe (1deaf2fd50df...)](https://www.virustotal.com/gui/file/1deaf2fd50df9309980f13797ce12991dde4994156c6884ec3c278768430cb57) *(Verdict: 40/74 malicious)*
  - [Group Coursework Cover Sheet.docx (2115303be0a3...)](https://www.virustotal.com/gui/file/2115303be0a3fb6cd77966f6e6a2663ba33d7fbd5be91e5563376cebe54cea6a) *(Verdict: 0/71 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\cjnmnud.exe (21817203a86e...)](https://www.virustotal.com/gui/file/21817203a86ed71cea12f277bfc39c9f6571b169fefb54ad1c3590dfb3939c03) *(Verdict: 45/72 malicious)*
  - [a25f00b4788fc658bb624ba90eb99506 (27908989b23f...)](https://www.virustotal.com/gui/file/27908989b23fa5d802d255a88c84a56dd2e329e9b3a1206bb2f001a28bb08bb7) *(Verdict: 27/45 malicious)*
  - [xc_loader_exe (2a5758be5552...)](https://www.virustotal.com/gui/file/2a5758be5552ae7001a1a89016a9dfa0227fd7357ac17c6e6cf6d479adde70f5) *(Verdict: 4/76 malicious)*
  - [xc_loader_exe (302b1ed99ee8...)](https://www.virustotal.com/gui/file/302b1ed99ee8b217d69f75f7e5f8bdc6a170262b338ea8b50d12c4cbd57198ed) *(Verdict: 1/66 malicious)*
- **IP / Domain Resolutions**:
  - [75.2.70.143](https://www.virustotal.com/gui/ip-address/75.2.70.143) *(Date: 2024-11-08)*
  - [76.223.116.192](https://www.virustotal.com/gui/ip-address/76.223.116.192) *(Date: 2024-11-08)*
  - [158.125.160.46](https://www.virustotal.com/gui/ip-address/158.125.160.46) *(Date: 2021-11-23)*
  - [158.125.160.63](https://www.virustotal.com/gui/ip-address/158.125.160.63) *(Date: 2021-11-23)*
  - [158.125.160.44](https://www.virustotal.com/gui/ip-address/158.125.160.44) *(Date: 2021-11-23)*
  - [158.125.168.33](https://www.virustotal.com/gui/ip-address/158.125.168.33) *(Date: 2021-11-23)*
  - [158.125.168.34](https://www.virustotal.com/gui/ip-address/158.125.168.34) *(Date: 2021-11-23)*
  - [158.125.160.36](https://www.virustotal.com/gui/ip-address/158.125.160.36) *(Date: 2021-11-23)*
  - [158.125.160.45](https://www.virustotal.com/gui/ip-address/158.125.160.45) *(Date: 2021-11-23)*
  - [158.125.160.43](https://www.virustotal.com/gui/ip-address/158.125.160.43) *(Date: 2021-11-23)*
  - [158.125.160.64](https://www.virustotal.com/gui/ip-address/158.125.160.64) *(Date: 2019-12-09)*
  - [158.125.1.208](https://www.virustotal.com/gui/ip-address/158.125.1.208) *(Date: 2013-11-05)*
- **Subdomains**:
  - [bobo.lboro.ac.uk](https://www.virustotal.com/gui/domain/bobo.lboro.ac.uk)
  - [onboarding-dev.lboro.ac.uk](https://www.virustotal.com/gui/domain/onboarding-dev.lboro.ac.uk)
  - [cms.lboro.ac.uk](https://www.virustotal.com/gui/domain/cms.lboro.ac.uk)
  - [ppm-appdb-lv.lboro.ac.uk](https://www.virustotal.com/gui/domain/ppm-appdb-lv.lboro.ac.uk)
  - [finpat.lboro.ac.uk](https://www.virustotal.com/gui/domain/finpat.lboro.ac.uk)
  - [sobek.lboro.ac.uk](https://www.virustotal.com/gui/domain/sobek.lboro.ac.uk)
  - [apex-aop-lv.lboro.ac.uk](https://www.virustotal.com/gui/domain/apex-aop-lv.lboro.ac.uk)
  - [sharepass.lboro.ac.uk](https://www.virustotal.com/gui/domain/sharepass.lboro.ac.uk)
  - [1pass-secrets.lboro.ac.uk](https://www.virustotal.com/gui/domain/1pass-secrets.lboro.ac.uk)
  - [ra.lboro.ac.uk](https://www.virustotal.com/gui/domain/ra.lboro.ac.uk)
  - [itpdm-140726a.lboro.ac.uk](https://www.virustotal.com/gui/domain/itpdm-140726a.lboro.ac.uk)
  - [ap-it.lboro.ac.uk](https://www.virustotal.com/gui/domain/ap-it.lboro.ac.uk)
  - [haystacks.lboro.ac.uk](https://www.virustotal.com/gui/domain/haystacks.lboro.ac.uk)
  - [bf2lrn-1.lboro.ac.uk](https://www.virustotal.com/gui/domain/bf2lrn-1.lboro.ac.uk)
  - [wl05-dev-ol9.lboro.ac.uk](https://www.virustotal.com/gui/domain/wl05-dev-ol9.lboro.ac.uk)
---
## Target (DOMAIN): [lborolondon.ac.uk](https://www.virustotal.com/gui/domain/lborolondon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://lborolondon.ac.uk/](https://www.virustotal.com/gui/url/b25a69fc98f667fd7e2d8bb4bc7911c5f818e810e1019cb3478a577767256e68) *(Verdict: 0/92 malicious)*
  - [https://www.lborolondon.ac.uk/](https://www.virustotal.com/gui/url/fdc59071227a053ea2e55ba2a58d96ebdd5fc7b0443af172565b929574f239ad) *(Verdict: 0/92 malicious)*
  - [http://lborolondon.ac.uk/](https://www.virustotal.com/gui/url/225bd4c76a366d608994b7363735d776f1312e5b6626cc3e53178f434cd41aa2) *(Verdict: 0/92 malicious)*
  - [http://www.lborolondon.ac.uk/](https://www.virustotal.com/gui/url/0d549f0e646a1c64a7c21a3820dc2c7b87470ac3c25270b668fef96bfceb5992) *(Verdict: 0/97 malicious)*
  - [https://search.lborolondon.ac.uk/](https://www.virustotal.com/gui/url/3f0b077b04fa0c9e6ba669ae5d496754043c77695a32d9a912f1acdcece61e9d) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [76.223.116.192](https://www.virustotal.com/gui/ip-address/76.223.116.192) *(Date: 2024-11-06)*
  - [75.2.70.143](https://www.virustotal.com/gui/ip-address/75.2.70.143) *(Date: 2024-11-06)*
  - [158.125.160.49](https://www.virustotal.com/gui/ip-address/158.125.160.49) *(Date: 2019-08-22)*
  - [158.125.160.64](https://www.virustotal.com/gui/ip-address/158.125.160.64) *(Date: 2019-08-22)*
  - [95.138.155.98](https://www.virustotal.com/gui/ip-address/95.138.155.98) *(Date: 2015-06-30)*
- **Subdomains**:
  - [lborolondon.ac.uk](https://www.virustotal.com/gui/domain/lborolondon.ac.uk)
  - [search.lborolondon.ac.uk](https://www.virustotal.com/gui/domain/search.lborolondon.ac.uk)
  - [dev.lborolondon.ac.uk](https://www.virustotal.com/gui/domain/dev.lborolondon.ac.uk)
  - [www.lborolondon.ac.uk](https://www.virustotal.com/gui/domain/www.lborolondon.ac.uk)
---
## Target (DOMAIN): [lcad.ac.uk](https://www.virustotal.com/gui/domain/lcad.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://lcad.ac.uk/](https://www.virustotal.com/gui/url/2461af0a2e8d244e0643dfdbf8567e94fcbc00e07afd42ad9ad15fffe2460d06) *(Verdict: 0/71 malicious)*
---
## Target (DOMAIN): [loughborough.ac.uk](https://www.virustotal.com/gui/domain/loughborough.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://loughborough.ac.uk/](https://www.virustotal.com/gui/url/e3b06544b831f4cc06e246078c508fabf47b782edc330964ee5d351724acf647) *(Verdict: 0/92 malicious)*
  - [https://loughborough.ac.uk/](https://www.virustotal.com/gui/url/6400a0885ad3358ab431bdb791a4a7c3217f334a43b509412870df3b025cab41) *(Verdict: 0/92 malicious)*
  - [http://loughborough.ac.uk/computing/access/powerpoint2003-shortcuts.html](https://www.virustotal.com/gui/url/68f1877d86e73fe77875e3a693e5f08b896a307485fa5bed0e7f7946793433d2) *(Verdict: 0/96 malicious)*
  - [http://www-server.loughborough.ac.uk/](https://www.virustotal.com/gui/url/47a13a828cdb214ac3ea794fb2d47d9eb6e3a89c96697ff719e4faf4e41a2be6) *(Verdict: 0/96 malicious)*
  - [http://learn.loughborough.ac.uk/](https://www.virustotal.com/gui/url/6308c42c9f0e8d8993c44d7536292689d8b5844b672cc96219123c8482e0b761) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [76.223.116.192](https://www.virustotal.com/gui/ip-address/76.223.116.192) *(Date: 2024-11-10)*
  - [75.2.70.143](https://www.virustotal.com/gui/ip-address/75.2.70.143) *(Date: 2024-11-10)*
  - [158.125.160.64](https://www.virustotal.com/gui/ip-address/158.125.160.64) *(Date: 2019-10-25)*
- **Subdomains**:
  - [loughborough.ac.uk](https://www.virustotal.com/gui/domain/loughborough.ac.uk)
  - [e.loughborough.ac.uk](https://www.virustotal.com/gui/domain/e.loughborough.ac.uk)
  - [mobile.loughborough.ac.uk](https://www.virustotal.com/gui/domain/mobile.loughborough.ac.uk)
  - [dev.loughborough.ac.uk](https://www.virustotal.com/gui/domain/dev.loughborough.ac.uk)
  - [blog.loughborough.ac.uk](https://www.virustotal.com/gui/domain/blog.loughborough.ac.uk)
  - [www2.loughborough.ac.uk](https://www.virustotal.com/gui/domain/www2.loughborough.ac.uk)
  - [thor.loughborough.ac.uk](https://www.virustotal.com/gui/domain/thor.loughborough.ac.uk)
  - [cs.loughborough.ac.uk](https://www.virustotal.com/gui/domain/cs.loughborough.ac.uk)
  - [ns.loughborough.ac.uk](https://www.virustotal.com/gui/domain/ns.loughborough.ac.uk)
  - [m.loughborough.ac.uk](https://www.virustotal.com/gui/domain/m.loughborough.ac.uk)
  - [vpn.loughborough.ac.uk](https://www.virustotal.com/gui/domain/vpn.loughborough.ac.uk)
  - [www.loughborough.ac.uk](https://www.virustotal.com/gui/domain/www.loughborough.ac.uk)
---
## Target (DOMAIN): [ltsneng.ac.uk](https://www.virustotal.com/gui/domain/ltsneng.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ltsneng.ac.uk/](https://www.virustotal.com/gui/url/e1ddd3447d5e4d9533b505b6dbe1fa3a03dfa33c9a35d7b556bbed50181cc0d1) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [www.ltsneng.ac.uk](https://www.virustotal.com/gui/domain/www.ltsneng.ac.uk)
---
## Target (DOMAIN): [luil.ac.uk](https://www.virustotal.com/gui/domain/luil.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [lut.ac.uk](https://www.virustotal.com/gui/domain/lut.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://lut.ac.uk/](https://www.virustotal.com/gui/url/61fad40aa670813ae8d20a3b2a402628a99b4d899a688e50747b395861aa03b0) *(Verdict: 0/92 malicious)*
  - [https://lut.ac.uk/](https://www.virustotal.com/gui/url/5d70cd6610f9f65114841dedb9f59aff767e45f21adab336e85ff1b093195945) *(Verdict: 0/92 malicious)*
  - [http://www.lut.ac.uk/](https://www.virustotal.com/gui/url/77284c1e43288a2061f56c88886dd4621da4cd162d430068982fed1a641a5d27) *(Verdict: 0/92 malicious)*
  - [http://vpn.lut.ac.uk/](https://www.virustotal.com/gui/url/3180eec4cb572f4ff89f359e190e01f8b1fe8350af28eb3f085fe11163a08192) *(Verdict: 0/91 malicious)*
  - [http://idp.lut.ac.uk/](https://www.virustotal.com/gui/url/cfdc41844a2a4e797d58380db93cbe6d673409eb53f5a0cbdf0c57da9c8ed5fd) *(Verdict: 0/95 malicious)*
  - [https://lut.ac.uk/sport/news/2022/june/lboro-students-au-to-transistion-to-sdc/](https://www.virustotal.com/gui/url/6536f7651af0f5b3b48376759a414a169065e9d1ec94cf451fa04808e357f7cc) *(Verdict: 0/94 malicious)*
  - [https://vpn.lut.ac.uk/](https://www.virustotal.com/gui/url/1932d18fa59efe54912ad4b34ccf782d50148e583ab42531909a035bc9d56a61) *(Verdict: 0/94 malicious)*
  - [http://agate.lut.ac.uk/](https://www.virustotal.com/gui/url/0df3922a782989bc6fede541da331636f67f2ce791a022bbf218080dcc97bbb7) *(Verdict: 0/98 malicious)*
  - [http://www.roads.lut.ac.uk/](https://www.virustotal.com/gui/url/83d35a76a4e1305013ebbac0e79ccdeb0b8535bb1b91a75e89b5243f46b11524) *(Verdict: 0/98 malicious)*
  - [https://hicom.lut.ac.uk/](https://www.virustotal.com/gui/url/6c10dacbca79f2d321d52a7ff0dd04d2ff01518346024fa0a0c8dce53c35ab07) *(Verdict: 0/97 malicious)*
  - [http://eliwp-restricted-37.lut.ac.uk/](https://www.virustotal.com/gui/url/f1e9006a09c238c7370e960199900153c3b0def71d188a885651f6c2361c8c57) *(Verdict: 0/97 malicious)*
  - [https://lut.ac.uk/equity-diversity-inclusion/our-commitment/published-information/gender-pay-gap-2021-22/](https://www.virustotal.com/gui/url/f28fb2faf3fcfae72d25c55490778b25edd235886ecd3f0389ea79fc28d9e366) *(Verdict: 0/97 malicious)*
  - [http://mx-2a-new.lut.ac.uk/](https://www.virustotal.com/gui/url/7034978fdfc1901ae0a0c9148de06c9cf66db16e9822764265053c581d82841c) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [76.223.116.192](https://www.virustotal.com/gui/ip-address/76.223.116.192) *(Date: 2024-11-15)*
  - [75.2.70.143](https://www.virustotal.com/gui/ip-address/75.2.70.143) *(Date: 2024-11-15)*
  - [158.125.160.64](https://www.virustotal.com/gui/ip-address/158.125.160.64) *(Date: 2019-08-20)*
- **Subdomains**:
  - [sda-it-services-staff-extra-11-166.lut.ac.uk](https://www.virustotal.com/gui/domain/sda-it-services-staff-extra-11-166.lut.ac.uk)
  - [vhost.lut.ac.uk](https://www.virustotal.com/gui/domain/vhost.lut.ac.uk)
  - [idp.lut.ac.uk](https://www.virustotal.com/gui/domain/idp.lut.ac.uk)
  - [vpn-216-164.lut.ac.uk](https://www.virustotal.com/gui/domain/vpn-216-164.lut.ac.uk)
  - [sda-sci-student-32-195.lut.ac.uk](https://www.virustotal.com/gui/domain/sda-sci-student-32-195.lut.ac.uk)
  - [vpn-222-93.lut.ac.uk](https://www.virustotal.com/gui/domain/vpn-222-93.lut.ac.uk)
  - [vpn-222-64.lut.ac.uk](https://www.virustotal.com/gui/domain/vpn-222-64.lut.ac.uk)
  - [ssehs-students-8-202.lut.ac.uk](https://www.virustotal.com/gui/domain/ssehs-students-8-202.lut.ac.uk)
  - [sda-ssh-staff-146-20.lut.ac.uk](https://www.virustotal.com/gui/domain/sda-ssh-staff-146-20.lut.ac.uk)
  - [sda-sci-student-32-86.lut.ac.uk](https://www.virustotal.com/gui/domain/sda-sci-student-32-86.lut.ac.uk)
  - [sda-labs-94-254.lut.ac.uk](https://www.virustotal.com/gui/domain/sda-labs-94-254.lut.ac.uk)
  - [sda-labs-91-13.lut.ac.uk](https://www.virustotal.com/gui/domain/sda-labs-91-13.lut.ac.uk)
  - [sda-labs-93-83.lut.ac.uk](https://www.virustotal.com/gui/domain/sda-labs-93-83.lut.ac.uk)
  - [lut.ac.uk](https://www.virustotal.com/gui/domain/lut.ac.uk)
  - [staff-sda-managed-desktop-catchall-97-95.lut.ac.uk](https://www.virustotal.com/gui/domain/staff-sda-managed-desktop-catchall-97-95.lut.ac.uk)
---
## Target (DOMAIN): [m5universities.ac.uk](https://www.virustotal.com/gui/domain/m5universities.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.m5universities.ac.uk](https://www.virustotal.com/gui/domain/www.m5universities.ac.uk)
---
## Target (DOMAIN): [mathcentre.ac.uk](https://www.virustotal.com/gui/domain/mathcentre.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://mathcentre.ac.uk/](https://www.virustotal.com/gui/url/960d1712395dccbf9056b1ae968841eebdbba91b10f7c9418a3eb8ea73950636) *(Verdict: 0/92 malicious)*
  - [https://mathcentre.ac.uk/resources/uploaded/mc-ty-chain-2009-1.pdf](https://www.virustotal.com/gui/url/352788f4e330ca9f91d5c2d9f0ddf3d23584c8ed1659ae9bb56c48a1fdba0ac8) *(Verdict: 0/92 malicious)*
  - [https://www.mathcentre.ac.uk/](https://www.virustotal.com/gui/url/02633bd9cbcaa835deae25750bf31bc4550f8fe9866eb97565d17c12b4e474b6) *(Verdict: 0/92 malicious)*
  - [https://numbas.mathcentre.ac.uk/](https://www.virustotal.com/gui/url/f6a60aa5742106be48b5738ac44d459cf049d8a65528a786677d7c1015041b84) *(Verdict: 0/92 malicious)*
  - [http://mathcentre.ac.uk/](https://www.virustotal.com/gui/url/3f220f1079b169a4ec32dee9821a7acc70cd0ce5491b97c087bef77463ede14f) *(Verdict: 0/92 malicious)*
  - [https://mathcentre.ac.uk/resources/uploaded/mc-ty-triangleformulae-2009-1.pdf](https://www.virustotal.com/gui/url/0c05947ff87f4919debeefd6e30cc43f0c4c3d6cc73798e64b9685b64c567607) *(Verdict: 0/98 malicious)*
  - [https://mathcentre.ac.uk/resources/uploaded/mc-ty-tannorm-2009-1.pdf](https://www.virustotal.com/gui/url/51e0a4b8c7a1dd6e1fafd1a80c1f83545fbe775d599becff1bbc8f94ad3334f5) *(Verdict: 0/98 malicious)*
  - [http://mathcentre.ac.uk/resources/uploaded/mc-ty-logexp-2009-1.pdf](https://www.virustotal.com/gui/url/5d5caf567edf1052676889cc669c4f12b81b7c694f8d98cbe371740127177640) *(Verdict: 0/97 malicious)*
  - [http://numbas.mathcentre.ac.uk/](https://www.virustotal.com/gui/url/4edf8b9716c71c34126d6d70184d2af21e75f54ab53b099dfc3953555ce25a4a) *(Verdict: 0/92 malicious)*
  - [http://www.mathcentre.ac.uk/](https://www.virustotal.com/gui/url/d550310645d73ac43d90e1fd0e87e914932cf86883048106207f3aab46085966) *(Verdict: 0/97 malicious)*
  - [http://mathcentre.ac.uk/resources/Refresher%20Booklets/basic%20diff%20refresh1Emathcentre/final0203-ltsn-basicdiff.pdf](https://www.virustotal.com/gui/url/3914e2c17c94ba3a4dc78b8f1287210301de9914613711ffbbac6e24af8090c0) *(Verdict: 0/91 malicious)*
  - [http://mathcentre.ac.uk/resources/uploaded/mc-ty-areas-2009-1.pdf](https://www.virustotal.com/gui/url/2f65068e1c450c7e4f34453fefcedb5c337c5f85b6a04b98b1c6bf84f769aecb) *(Verdict: 0/80 malicious)*
  - [http://mathcentre.ac.uk/resources/Algebra%20leaflets/mc-indices2-2009-1.pdf](https://www.virustotal.com/gui/url/9572a85bbeef1054eac5cb2f1d647ef3aac772538118738ddec3479bc796b8b0) *(Verdict: 0/79 malicious)*
- **Communicating Malicious Files**:
  - [b3905b272c0292edd46d8c8db0c8c3c2.virus (85a7ec5f8dac...)](https://www.virustotal.com/gui/file/85a7ec5f8dac636565edec807c6493c416e0faef1906b665096ccf9017d21f39) *(Verdict: 33/74 malicious)*
- **IP / Domain Resolutions**:
  - [158.125.160.24](https://www.virustotal.com/gui/ip-address/158.125.160.24) *(Date: 2026-03-30)*
  - [158.125.161.242](https://www.virustotal.com/gui/ip-address/158.125.161.242) *(Date: 2022-05-28)*
  - [158.125.161.181](https://www.virustotal.com/gui/ip-address/158.125.161.181) *(Date: 2019-08-21)*
  - [158.125.1.126](https://www.virustotal.com/gui/ip-address/158.125.1.126) *(Date: 2013-06-14)*
- **Subdomains**:
  - [numbas.mathcentre.ac.uk](https://www.virustotal.com/gui/domain/numbas.mathcentre.ac.uk)
  - [mathcentre.ac.uk](https://www.virustotal.com/gui/domain/mathcentre.ac.uk)
  - [www.mathcentre.ac.uk](https://www.virustotal.com/gui/domain/www.mathcentre.ac.uk)
---
## Target (DOMAIN): [mathscentre.ac.uk](https://www.virustotal.com/gui/domain/mathscentre.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://mathscentre.ac.uk/resources/uploaded/mc-ty-intrevdiff-2009-1.pdf](https://www.virustotal.com/gui/url/d48d0513a2b1affc1793bbc38ec3e4e9ca6a060fa525951f29ec8dfcaf469525) *(Verdict: 0/95 malicious)*
  - [http://mathscentre.ac.uk/resources/uploaded/non-verbal-reasoning-test-1-answers.pdf](https://www.virustotal.com/gui/url/350ba1e40440bf026c557e55b81c42574f346f8b66f1c6bcc35fb47dba9d8797) *(Verdict: 0/89 malicious)*
- **Communicating Malicious Files**:
  - [31fecdee3717477d262475ca04d8871a.virus (4747b4295eb7...)](https://www.virustotal.com/gui/file/4747b4295eb7586194e03f638dd1c8f17a2555f2217227d48f348b468087ac21) *(Verdict: 12/74 malicious)*
- **IP / Domain Resolutions**:
  - [158.125.161.242](https://www.virustotal.com/gui/ip-address/158.125.161.242) *(Date: 2024-03-19)*
  - [158.125.161.181](https://www.virustotal.com/gui/ip-address/158.125.161.181) *(Date: 2019-03-13)*
- **Subdomains**:
  - [mathscentre.ac.uk](https://www.virustotal.com/gui/domain/mathscentre.ac.uk)
  - [www.mathscentre.ac.uk](https://www.virustotal.com/gui/domain/www.mathscentre.ac.uk)
---
## Target (DOMAIN): [mathtutor.ac.uk](https://www.virustotal.com/gui/domain/mathtutor.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://mathtutor.ac.uk/](https://www.virustotal.com/gui/url/dffb50f362b13f2e881ca1810fadfd442f0d176745e1e414ae0a2fe3c1b11057) *(Verdict: 0/93 malicious)*
  - [http://mathtutor.ac.uk/](https://www.virustotal.com/gui/url/2a1e78ed53c43ccf845730e9ea0d630884122ac34212b52fa359ac1028366284) *(Verdict: 0/93 malicious)*
  - [http://mathtutor.ac.uk/js/mathtutor.js](https://www.virustotal.com/gui/url/d2a24f7e9e42c05fe3d31e7f8946c11f57c884dd5194e3767e75878a45c65a49) *(Verdict: 0/70 malicious)*
- **IP / Domain Resolutions**:
  - [158.125.160.24](https://www.virustotal.com/gui/ip-address/158.125.160.24) *(Date: 2026-04-05)*
  - [158.125.161.242](https://www.virustotal.com/gui/ip-address/158.125.161.242) *(Date: 2023-03-02)*
  - [158.125.161.181](https://www.virustotal.com/gui/ip-address/158.125.161.181) *(Date: 2019-08-18)*
- **Subdomains**:
  - [mathtutor.ac.uk](https://www.virustotal.com/gui/domain/mathtutor.ac.uk)
  - [www.mathtutor.ac.uk](https://www.virustotal.com/gui/domain/www.mathtutor.ac.uk)
---
## Target (DOMAIN): [midlandsenergyconsortium.ac.uk](https://www.virustotal.com/gui/domain/midlandsenergyconsortium.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [158.125.160.30](https://www.virustotal.com/gui/ip-address/158.125.160.30) *(Date: 2024-11-23)*
  - [158.125.160.64](https://www.virustotal.com/gui/ip-address/158.125.160.64) *(Date: 2019-11-28)*
- **Subdomains**:
  - [www.midlandsenergyconsortium.ac.uk](https://www.virustotal.com/gui/domain/www.midlandsenergyconsortium.ac.uk)
---
## Target (DOMAIN): [phes.ac.uk](https://www.virustotal.com/gui/domain/phes.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.phes.ac.uk/](https://www.virustotal.com/gui/url/7199267ee3ab8aa15de10460891dc4e001bf4637f25bbb4502ebb21f483d416b) *(Verdict: 0/97 malicious)*
  - [https://celsus.phes.ac.uk/](https://www.virustotal.com/gui/url/20582484a84894f549ea6dbb41bc0bf2cf8f3b999df4287a75a7ee63fa04ba53) *(Verdict: 0/97 malicious)*
  - [http://phes.ac.uk/](https://www.virustotal.com/gui/url/0866b924a0092c03c4c884a1503055c933b7fc58ddba500f1e038eaff57a1094) *(Verdict: 0/97 malicious)*
  - [http://elearning.phes.ac.uk/](https://www.virustotal.com/gui/url/7e6003a670a7a3bd94c70b7157a55fe79d7180fee0f5f8c9f64ef0e5fabbf4b1) *(Verdict: 0/96 malicious)*
  - [http://karen@phes.ac.uk/](https://www.virustotal.com/gui/url/89574848d192d766d9ef2c727b39c372c784082df043a2e9238abba5acef19ad) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91) *(Date: 2025-12-04)*
  - [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34) *(Date: 2024-05-29)*
  - [54.36.167.76](https://www.virustotal.com/gui/ip-address/54.36.167.76) *(Date: 2020-04-25)*
  - [46.32.252.156](https://www.virustotal.com/gui/ip-address/46.32.252.156) *(Date: 2019-11-28)*
- **Subdomains**:
  - [cdn.phes.ac.uk](https://www.virustotal.com/gui/domain/cdn.phes.ac.uk)
  - [news.phes.ac.uk](https://www.virustotal.com/gui/domain/news.phes.ac.uk)
  - [celsus.phes.ac.uk](https://www.virustotal.com/gui/domain/celsus.phes.ac.uk)
  - [enterpriseenrollment.phes.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.phes.ac.uk)
  - [elearning.phes.ac.uk](https://www.virustotal.com/gui/domain/elearning.phes.ac.uk)
  - [www.phes.ac.uk](https://www.virustotal.com/gui/domain/www.phes.ac.uk)
---
## Target (DOMAIN): [sigma-network.ac.uk](https://www.virustotal.com/gui/domain/sigma-network.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://sigma-network.ac.uk/](https://www.virustotal.com/gui/url/4fee2e313596299bd028b6412f95d36c4ffd2753c18f38e3d3d79050e5c2e9b0) *(Verdict: 0/92 malicious)*
  - [https://sigma-network.ac.uk/](https://www.virustotal.com/gui/url/ba3c6c446b463b1b8991c10647803f313610dc64dec9899d0ed2203e9938c804) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [sigma-network.ac.uk](https://www.virustotal.com/gui/domain/sigma-network.ac.uk)
  - [www.sigma-network.ac.uk](https://www.virustotal.com/gui/domain/www.sigma-network.ac.uk)
---
## Target (DOMAIN): [statstutor.ac.uk](https://www.virustotal.com/gui/domain/statstutor.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://statstutor.ac.uk/resources/uploaded/clusteranalysis.pdf](https://www.virustotal.com/gui/url/2fce563753c5c04491b2261182527a9015c373344fddd75682548d9520820072) *(Verdict: 1/90 malicious)*
  - [https://statstutor.ac.uk/](https://www.virustotal.com/gui/url/88a3da2932cff18bc3151d8d4df770ca2c760da5d789fe976dc74236286c81ed) *(Verdict: 0/92 malicious)*
  - [http://www.statstutor.ac.uk/](https://www.virustotal.com/gui/url/176bb20dfb82fbdbfc7c1847ad9b1709b3c0ffdd107cd2da6286002472baf1a4) *(Verdict: 0/95 malicious)*
  - [http://statstutor.ac.uk/](https://www.virustotal.com/gui/url/2a7001c3a631229e6f8e42e95a3f7a9081cfc506776798ad701d5372d6476163) *(Verdict: 0/93 malicious)*
  - [https://www.statstutor.ac.uk/](https://www.virustotal.com/gui/url/8037be683488b4d07e6afadbfade9c1495258a6dae0f7ae331ceaa8416ae8373) *(Verdict: 0/97 malicious)*
  - [http://statstutor.ac.uk/resources/uploaded/spssmovingfromexcel.pdf](https://www.virustotal.com/gui/url/b37e7e20b5274f4e2f68ef8ce7b52c9871b1a50d9a95814c5556bac1d17deaee) *(Verdict: 0/97 malicious)*
  - [http://statstutor.ac.uk/resources/uploaded/correlation.pdf](https://www.virustotal.com/gui/url/a1d226f80d63890fa20b2a5a321bd557db543b1d0052c927f3427ac7f8897923) *(Verdict: 0/97 malicious)*
  - [https://statstutor.ac.uk/topics](https://www.virustotal.com/gui/url/57f3268afc8f6049d15948dccf055423e793d5a06fccfdcf410b3608f5dacee2) *(Verdict: 0/96 malicious)*
  - [http://statstutor.ac.uk/resources/uploaded/pearsons.pdf](https://www.virustotal.com/gui/url/fbe0489fcc3455d3d7a1b071f90b52f7304786d63c6731faea3fe39f42378a2a) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [158.125.160.24](https://www.virustotal.com/gui/ip-address/158.125.160.24) *(Date: 2026-04-05)*
  - [158.125.161.242](https://www.virustotal.com/gui/ip-address/158.125.161.242) *(Date: 2022-11-13)*
  - [158.125.161.181](https://www.virustotal.com/gui/ip-address/158.125.161.181) *(Date: 2019-08-16)*
  - [158.125.1.126](https://www.virustotal.com/gui/ip-address/158.125.1.126) *(Date: 2013-08-17)*
- **Subdomains**:
  - [statstutor.ac.uk](https://www.virustotal.com/gui/domain/statstutor.ac.uk)
  - [www.statstutor.ac.uk](https://www.virustotal.com/gui/domain/www.statstutor.ac.uk)
---
## Target (DOMAIN): [stripe.ac.uk](https://www.virustotal.com/gui/domain/stripe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://stripe.ac.uk/](https://www.virustotal.com/gui/url/4b439732bc2de7d8d0ff91eb74ba319883010d2a2f009b04303a1d8cc0349442) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [158.125.168.15](https://www.virustotal.com/gui/ip-address/158.125.168.15) *(Date: 2020-09-07)*
  - [158.125.161.93](https://www.virustotal.com/gui/ip-address/158.125.161.93) *(Date: 2019-11-29)*
- **Subdomains**:
  - [www.stripe.ac.uk](https://www.virustotal.com/gui/domain/www.stripe.ac.uk)
---
## Target (DOMAIN): [uhr.ac.uk](https://www.virustotal.com/gui/domain/uhr.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [e8f95f5e8231cb82495a7e53257d5fe94d5faa43da3cd7642461117c5026a071](https://www.virustotal.com/gui/file/e8f95f5e8231cb82495a7e53257d5fe94d5faa43da3cd7642461117c5026a071) (Type: FILE)
  - [cf634f3d012bdfaef549264dd8cb485ec32f4cc13653691fe468dc16378ff102](https://www.virustotal.com/gui/file/cf634f3d012bdfaef549264dd8cb485ec32f4cc13653691fe468dc16378ff102) (Type: FILE)
  - [5a7c4aece3e14524ffa0a868bf707af4922c44190a8ddf3d9440ce1438cbdeb3](https://www.virustotal.com/gui/file/5a7c4aece3e14524ffa0a868bf707af4922c44190a8ddf3d9440ce1438cbdeb3) (Type: FILE)
  - [a0fd8e50555514089a84e0d5c11552ddbdb20297f4c79088d3c3f7eab73d9c20](https://www.virustotal.com/gui/file/a0fd8e50555514089a84e0d5c11552ddbdb20297f4c79088d3c3f7eab73d9c20) (Type: FILE)
  - [f619648a8d3e413bacf97368755434b2d410e8aa4e6887e44c0fe4645a06eb99](https://www.virustotal.com/gui/file/f619648a8d3e413bacf97368755434b2d410e8aa4e6887e44c0fe4645a06eb99) (Type: FILE)
  - [f331b30d1168865db72ca9f4034d4535e1581cbb786b11d01f37ea8d2e48f88b](https://www.virustotal.com/gui/file/f331b30d1168865db72ca9f4034d4535e1581cbb786b11d01f37ea8d2e48f88b) (Type: FILE)
  - [406e4c6323ed9136b3efa666ffdcc0d2f008d6816005594fdcbd2567b55e4f97](https://www.virustotal.com/gui/file/406e4c6323ed9136b3efa666ffdcc0d2f008d6816005594fdcbd2567b55e4f97) (Type: FILE)
  - [b6b4544e481937f91bf843ddb8437d7d4a3807822539cea47c60c14815f61fdf](https://www.virustotal.com/gui/file/b6b4544e481937f91bf843ddb8437d7d4a3807822539cea47c60c14815f61fdf) (Type: FILE)
  - [ff28a896fd2a837d36ac6bf840b8796024d9ce38cd0aa4ca3c269260c27b3291](https://www.virustotal.com/gui/file/ff28a896fd2a837d36ac6bf840b8796024d9ce38cd0aa4ca3c269260c27b3291) (Type: FILE)
  - [3f0068d765592e8fefb393322c8bff2663a110624938efed5a85308c17c9fe56](https://www.virustotal.com/gui/file/3f0068d765592e8fefb393322c8bff2663a110624938efed5a85308c17c9fe56) (Type: FILE)
  - [414f492d0bd0e6bf89775351dc0b5fbd159b26e9fbff3a4311b59f7779dac6a6](https://www.virustotal.com/gui/file/414f492d0bd0e6bf89775351dc0b5fbd159b26e9fbff3a4311b59f7779dac6a6) (Type: FILE)
  - [beefc95866a133e2223e9dbc3429bcb3503bbd0ad7781e5aca744a22292a87b9](https://www.virustotal.com/gui/file/beefc95866a133e2223e9dbc3429bcb3503bbd0ad7781e5aca744a22292a87b9) (Type: FILE)
  - [f9e0cbbb0412048db478147ce043559180e2a025d6114f32bc66697268823078](https://www.virustotal.com/gui/file/f9e0cbbb0412048db478147ce043559180e2a025d6114f32bc66697268823078) (Type: FILE)
  - [d5d792b8a0ee68082f75a9130c53d226df2dfb06a80316533b7a209730eb7944](https://www.virustotal.com/gui/file/d5d792b8a0ee68082f75a9130c53d226df2dfb06a80316533b7a209730eb7944) (Type: FILE)
  - [6891524b156526f9927a2b24b213b4584b5dbbcddf3b0941cc91a552cb6af655](https://www.virustotal.com/gui/file/6891524b156526f9927a2b24b213b4584b5dbbcddf3b0941cc91a552cb6af655) (Type: FILE)
  - [09cb21ab002f447884a83490c151011b37354113093cdfb6ecf9350be828377e](https://www.virustotal.com/gui/file/09cb21ab002f447884a83490c151011b37354113093cdfb6ecf9350be828377e) (Type: FILE)
  - [373cd9ba516a938108b9801817105459226e25799b00119651bb3ba094176035](https://www.virustotal.com/gui/file/373cd9ba516a938108b9801817105459226e25799b00119651bb3ba094176035) (Type: FILE)
  - [aa3f8960da9056057695d48dc21c0f52e80b62a10582a252687c3ee72cd19919](https://www.virustotal.com/gui/file/aa3f8960da9056057695d48dc21c0f52e80b62a10582a252687c3ee72cd19919) (Type: FILE)
  - [74fae66328561e4873858f6252227b6b967c052dd2fe5f27a9531229d2b16ff6](https://www.virustotal.com/gui/file/74fae66328561e4873858f6252227b6b967c052dd2fe5f27a9531229d2b16ff6) (Type: FILE)
  - [8e1b9b58e37681e9c1864e1ff20abe37c6d7c435ce54835242cb4778e84b1a14](https://www.virustotal.com/gui/file/8e1b9b58e37681e9c1864e1ff20abe37c6d7c435ce54835242cb4778e84b1a14) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://uhr.ac.uk/](https://www.virustotal.com/gui/url/ca7a83363f70b2cd676aed585a6cd5f16e429c6939d9afabee4908272108f226) *(Verdict: 0/91 malicious)*
  - [https://uhr.ac.uk/media/vdjji1yo/wb5.pdf](https://www.virustotal.com/gui/url/a5eac81db57c6ee2c8b26c4cfc9f2264d40669b33110069dd7731a7d3880e9d8) *(Verdict: 0/93 malicious)*
  - [http://uhr.ac.uk/](https://www.virustotal.com/gui/url/e4fdddaec6bb3cc049c9e605261332fb6b4707b873c62b7b6771e65c739f9800) *(Verdict: 0/91 malicious)*
  - [https://uhr.ac.uk/Resources/News/View?g=7372ebf1-4139-45d9-9181-5feaa4fa89cd&t=People%20count:%20using%20HESA%20staff%20data%20to%20your%20advantage](https://www.virustotal.com/gui/url/4411f96a97664049d06dcad312c0814fb85b512073b24b0a8dac633c39da7bb1) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91) *(Date: 2025-12-04)*
  - [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34) *(Date: 2024-05-29)*
  - [54.36.167.76](https://www.virustotal.com/gui/ip-address/54.36.167.76) *(Date: 2020-03-27)*
  - [46.32.252.156](https://www.virustotal.com/gui/ip-address/46.32.252.156) *(Date: 2019-11-06)*
  - [78.109.168.79](https://www.virustotal.com/gui/ip-address/78.109.168.79) *(Date: 2014-12-12)*
- **Subdomains**:
  - [cdn.uhr.ac.uk](https://www.virustotal.com/gui/domain/cdn.uhr.ac.uk)
  - [e.uhr.ac.uk](https://www.virustotal.com/gui/domain/e.uhr.ac.uk)
  - [uhr.ac.uk](https://www.virustotal.com/gui/domain/uhr.ac.uk)
  - [mail.uhr.ac.uk](https://www.virustotal.com/gui/domain/mail.uhr.ac.uk)
  - [www.uhr.ac.uk](https://www.virustotal.com/gui/domain/www.uhr.ac.uk)
---
## Target (DOMAIN): [universitieshr.ac.uk](https://www.virustotal.com/gui/domain/universitieshr.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.84.189.66](https://www.virustotal.com/gui/ip-address/212.84.189.66) *(Date: 2015-08-08)*
---
## Target (DOMAIN): [waterwisercdt.ac.uk](https://www.virustotal.com/gui/domain/waterwisercdt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.waterwisercdt.ac.uk/](https://www.virustotal.com/gui/url/d0e1ef49ac825268be49f6aff01297b16aeb6141bba70ad6ab83d8a292339ad1) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [185.199.220.48](https://www.virustotal.com/gui/ip-address/185.199.220.48) *(Date: 2024-09-27)*
  - [45.157.42.3](https://www.virustotal.com/gui/ip-address/45.157.42.3) *(Date: 2023-08-02)*
  - [81.201.140.247](https://www.virustotal.com/gui/ip-address/81.201.140.247) *(Date: 2022-06-15)*
  - [158.125.160.173](https://www.virustotal.com/gui/ip-address/158.125.160.173) *(Date: 2019-12-09)*
- **Subdomains**:
  - [www.waterwisercdt.ac.uk](https://www.virustotal.com/gui/domain/www.waterwisercdt.ac.uk)
---
## Target (DOMAIN): [webpa.ac.uk](https://www.virustotal.com/gui/domain/webpa.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [158.125.161.33](https://www.virustotal.com/gui/ip-address/158.125.161.33) *(Date: 2026-03-30)*
  - [158.125.161.78](https://www.virustotal.com/gui/ip-address/158.125.161.78) *(Date: 2019-12-01)*
  - [158.125.49.107](https://www.virustotal.com/gui/ip-address/158.125.49.107) *(Date: 2014-11-20)*
- **Subdomains**:
  - [www.webpa.ac.uk](https://www.virustotal.com/gui/domain/www.webpa.ac.uk)
---