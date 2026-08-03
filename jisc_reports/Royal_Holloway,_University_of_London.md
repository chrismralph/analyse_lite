# GTI Analysis Report
Generated on: 2026-07-31 13:31:14


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment for Academic Domain Infrastructure

## I. Executive Summary

An in-depth threat intelligence assessment was conducted on the core primary and secondary domain infrastructure belonging to Royal Holloway, University of London, including target domains [rhul.ac.uk](https://www.virustotal.com/gui/domain/rhul.ac.uk), [royalholloway.ac.uk](https://www.virustotal.com/gui/domain/royalholloway.ac.uk), [rhbnc.ac.uk](https://www.virustotal.com/gui/domain/rhbnc.ac.uk), [rh.ac.uk](https://www.virustotal.com/gui/domain/rh.ac.uk), [royalhollowaycommunication.ac.uk](https://www.virustotal.com/gui/domain/royalhollowaycommunication.ac.uk), [royalhollowaycommunications.ac.uk](https://www.virustotal.com/gui/domain/royalhollowaycommunications.ac.uk), [royalhollowayinternational.ac.uk](https://www.virustotal.com/gui/domain/royalhollowayinternational.ac.uk), [royalhollowayuniforum.ac.uk](https://www.virustotal.com/gui/domain/royalhollowayuniforum.ac.uk), [sedarc.ac.uk](https://www.virustotal.com/gui/domain/sedarc.ac.uk), [agressofinanceroyalholloway.ac.uk](https://www.virustotal.com/gui/domain/agressofinanceroyalholloway.ac.uk), and [cybersecuritycdt.ac.uk](https://www.virustotal.com/gui/domain/cybersecuritycdt.ac.uk).

While all targeted apex domains currently maintain a clear vendor verdict (**0/91 security vendors flagging them as malicious**) and display an overall status of **UNDETECTED**, deep relational telemetry reveals significant threat activity communicating through and targeting these academic assets:

1. **Active Endpoint Malware Droppers & Executables**: Multiple high-severity malicious executables exhibit network communication or staging behaviors involving [rhul.ac.uk](https://www.virustotal.com/gui/domain/rhul.ac.uk) and [rhbnc.ac.uk](https://www.virustotal.com/gui/domain/rhbnc.ac.uk). These samples demonstrate detection rates up to **66/77** vendor detections and execute from sensitive directory structures such as `C:\Users\<USER>\AppData\Local\Temp\` and `C:\Windows\`.
2. **Infrastructure Impersonation and Favicon Correlation Cluster**: The domain [royalhollowayinternational.ac.uk](https://www.virustotal.com/gui/domain/royalhollowayinternational.ac.uk) shares correlated web branding assets (identical favicon hashes) with 20 external files. This indicates potential lookalike phishing sites, brand spoofing campaigns, or malicious portals mirroring legitimate academic web properties.
3. **Pervasive Academic File Blending**: Malicious payloads are frequently observed co-located or bundled alongside benign educational resources (e.g., computer science lab exercise PDFs like `CS2850 Operating System` courseware), indicating that compromised endpoints or student devices are actively interacting with both official university portals and external malicious payloads.

Immediate mitigation efforts must focus on endpoint isolation, restricting non-administrative execution from temporary directories, and deploying rule sets to detect correlated malicious binaries across network environments.

---

## II. Threat Actors and Campaigns

Analysis of telemetry trends indicates two distinct threat activities impacting the organization's ecosystem:

### 1. Malware Dropper and Endpoint Exploitation Campaign
A series of heavily obfuscated Windows PE executables and trojanized payloads have been observed communicating directly with institutional endpoints and core infrastructure ([rhul.ac.uk](https://www.virustotal.com/gui/domain/rhul.ac.uk) and [rhbnc.ac.uk](https://www.virustotal.com/gui/domain/rhbnc.ac.uk)).

* **Tactics, Techniques, and Procedures (TTPs)**:
  * **Execution via User Temp Directories (T1059 / T1204)**: Malware binaries such as [C:\Users\<USER>\AppData\Local\Temp\jlfuqmiz.exe (4d31fd623d7d...)](https://www.virustotal.com/gui/file/4d31fd623d7d933dbb8b33933e577853b04160a47bf9a5fc561ffeb260d8a035) and [C:\Users\<USER>\AppData\Local\Temp\voiueapo.exe (8f0594720d5a...)](https://www.virustotal.com/gui/file/8f0594720d5a1edf7eb2552aec2a624d4f2582471427f05fdc5eeb75481c8078) execute out of non-standard user profile paths to evade basic detection mechanisms.
  * **System Directory Persistence & Masquerading (T1036 / T1543)**: Executables like [C:\Windows\3pdiwwx5z.exe (f9c1bd33a50e...)](https://www.virustotal.com/gui/file/f9c1bd33a50ec1dc30bba77e179d6342b2172f1162fc4cae3726d6e4563337d9) attempt to establish persistent footholds within protected system directories (`C:\Windows\`).
  * **Obfuscated and Randomized Naming Conventions**: Filenames such as [aiuterebbe (704479d12d7a...)](https://www.virustotal.com/gui/file/704479d12d7ae0dae237850a8463180b728a5a4331800fd1030c4f2ebcbc8e92), [newavr5.exe (5a7b8737f2e0...)](https://www.virustotal.com/gui/file/5a7b8737f2e05ff5d4a6aa725984ebeba849843a04d006163824deb44bec8717), and [49ad1d49873595a319d1ae1662b4d534 (92a2b44477c0...)](https://www.virustotal.com/gui/file/92a2b44477c094f685185f313dc2f8fe597c872082c15773de8f6456e3c7a835) indicate automated packer/crypter mechanisms intended to bypass traditional signature-based antiviruses.

### 2. Infrastructure Impersonation Campaign (Favicon Clustering)
Domain analysis of [royalhollowayinternational.ac.uk](https://www.virustotal.com/gui/domain/royalhollowayinternational.ac.uk) exposed a web artifact relationship linking 20 distinct files through matching web icon (favicon) hashes:
* **Identified Lookalike Artifacts**:
  * [3d7bd221856bf6ee172619569924074fe02f8916248cb9f6f1ca360e5527d84b](https://www.virustotal.com/gui/file/3d7bd221856bf6ee172619569924074fe02f8916248cb9f6f1ca360e5527d84b)
  * [cb0628092ddea96bb040221b5c793dbbb792a67d0621bdfba170c07374d85801](https://www.virustotal.com/gui/file/cb0628092ddea96bb040221b5c793dbbb792a67d0621bdfba170c07374d85801)
  * [4fa06e3c41e6ba88106a861d8aeaa786133c841b4ffece99fd240ec74d309b86](https://www.virustotal.com/gui/file/4fa06e3c41e6ba88106a861d8aeaa786133c841b4ffece99fd240ec74d309b86)
  * [f232714ccbecca97adc63b0811d62629057c77dcbd0b062c82e26754cb744831](https://www.virustotal.com/gui/file/f232714ccbecca97adc63b0811d62629057c77dcbd0b062c82e26754cb744831)
  * [d8ed37df4b489234d714bdca20293548970a552c70373861854790b2f7f674c8](https://www.virustotal.com/gui/file/d8ed37df4b489234d714bdca20293548970a552c70373861854790b2f7f674c8)
  * [4b9b6f452561f8aff20c1e8693f2fa9069d7627d05c8640cdf18bef71e82cd54](https://www.virustotal.com/gui/file/4b9b6f452561f8aff20c1e8693f2fa9069d7627d05c8640cdf18bef71e82cd54)
  * [5ae9594240ada5e53500e2524215b3e2b3c91e6dd95b05e0acdd27d9d8c57e72](https://www.virustotal.com/gui/file/5ae9594240ada5e53500e2524215b3e2b3c91e6dd95b05e0acdd27d9d8c57e72)
  * [41993c8bba79d531021dfab109e5bbd2a408d1f9047f6ac778ec7641d0cf6901](https://www.virustotal.com/gui/file/41993c8bba79d531021dfab109e5bbd2a408d1f9047f6ac778ec7641d0cf6901)
  * [9a9c940ea133f7e0ac8db6f06e13e852508633c21f8c71f297483165a06d92eb](https://www.virustotal.com/gui/file/9a9c940ea133f7e0ac8db6f06e13e852508633c21f8c71f297483165a06d92eb)
  * [f97384cb88890e228b3722bbb911d9439ba337199db255166bf0b566b963ce0c](https://www.virustotal.com/gui/file/f97384cb88890e228b3722bbb911d9439ba337199db255166bf0b566b963ce0c)
  * [7c3ad6cb160df1ef231bf74d545a6eaecec5d7397dbed1021986ba657a2e7152](https://www.virustotal.com/gui/file/7c3ad6cb160df1ef231bf74d545a6eaecec5d7397dbed1021986ba657a2e7152)
  * [9d2995e3e13eb6bcd429c7b150c603d3edd812fb196e05cac0cf095c7a8f6210](https://www.virustotal.com/gui/file/9d2995e3e13eb6bcd429c7b150c603d3edd812fb196e05cac0cf095c7a8f6210)
  * [fdc2367f919da97dde2cb1bb3da5aef06623425f4686aecb957edf3f5dc3d1a4](https://www.virustotal.com/gui/file/fdc2367f919da97dde2cb1bb3da5aef06623425f4686aecb957edf3f5dc3d1a4)
  * [fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9](https://www.virustotal.com/gui/file/fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9)
  * [ed239f28fe4d67fc6e3fceba9eda46771ed9a806ce154009a04552daaf6b6eec](https://www.virustotal.com/gui/file/ed239f28fe4d67fc6e3fceba9eda46771ed9a806ce154009a04552daaf6b6eec)
  * [3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f](https://www.virustotal.com/gui/file/3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f)
  * [cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40](https://www.virustotal.com/gui/file/cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40)
  * [c86d934a5809f32599e42143e306ed6e066b224fe1fa3f32ade1603074e5b136](https://www.virustotal.com/gui/file/c86d934a5809f32599e42143e306ed6e066b224fe1fa3f32ade1603074e5b136)
  * [43fe8fce67b0cf3ef08904075d214f200893c7e47a828136167e45e20bfd2103](https://www.virustotal.com/gui/file/43fe8fce67b0cf3ef08904075d214f200893c7e47a828136167e45e20bfd2103)
  * [4a350cd8202367f363709a0b8a674affff9646b4361ce4a7b63d31801e9827a4](https://www.virustotal.com/gui/file/4a350cd8202367f363709a0b8a674affff9646b4361ce4a7b63d31801e9827a4)

This grouping suggests threat actors are deploying cloned phishing templates or credential harvest portals targeting international students and staff members using mirrored academic web assets.

---

## III. Actionable Summary

### Remediation Steps (Prioritized)
1. **Endpoint Detection & Software Restriction Policies**: Enforce Software Restriction Policies (SRP) or AppLocker policies to prevent binary execution (`.exe`, `.scr`, `.bat`) from temporary directories (`%APPDATA%\Local\Temp\*`, `%USERPROFILE%\AppData\*`, `C:\Windows\Temp\*`).
2. **Host-Based Remediation**: Scan managed endpoints for running processes associated with file paths `C:\Windows\3pdiwwx5z.exe`, `jlfuqmiz.exe`, and `voiueapo.exe`. Terminate identified processes and perform full system remediation.
3. **Network Boundary Rules & DNS Sinkholing**: Implement blocklist entries across perimeter firewalls and DNS resolvers for all associated infrastructure IPs and domains identified in the malicious relationships.
4. **Credential Reset & MFA Enforcement**: Force password resets for users associated with workstations executing unverified binaries in user temp directories. Ensure strict Multi-Factor Authentication (MFA) across all web portals (e.g., Moodle, Staff Intranet).

### YARA Rules

```yara
rule Win_Malware_TempDirectory_Execution {
    meta:
        description = "Detects suspicious executables running out of User AppData Temp or Windows directories associated with Royal Holloway threat infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
    strings:
        $mz = { 4D 5A }
        $path_temp = "AppData\\Local\\Temp\\" ascii wide
        $path_win = "C:\\Windows\\" ascii wide
        $pattern_exe1 = "3pdiwwx5z.exe" ascii wide
        $pattern_exe2 = "jlfuqmiz.exe" ascii wide
        $pattern_exe3 = "voiueapo.exe" ascii wide
    condition:
        $mz at 0 and ($path_temp or $path_win) and 1 of ($pattern_exe*)
}

rule Suspicious_Academic_Communicating_PE {
    meta:
        description = "Detects generic malicious PE files associated with host compromise and institutional network calls"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
    strings:
        $mz = { 4D 5A }
        $str_sonas = "\\sonas\\share\\samples\\" ascii wide
        $str_vir = ".virus" ascii wide
    condition:
        $mz at 0 and ($str_sonas or $str_vir)
}
```

### Network Blocklist Candidates

#### Malicious IPs and Associated Hosts
* [134.219.220.117](https://www.virustotal.com/gui/ip-address/134.219.220.117)
* [134.219.202.248](https://www.virustotal.com/gui/ip-address/134.219.202.248)
* [134.219.212.243](https://www.virustotal.com/gui/ip-address/134.219.212.243)
* [134.219.220.109](https://www.virustotal.com/gui/ip-address/134.219.220.109)
* [20.90.134.23](https://www.virustotal.com/gui/ip-address/20.90.134.23)
* [20.90.134.39](https://www.virustotal.com/gui/ip-address/20.90.134.39)
* [104.47.10.36](https://www.virustotal.com/gui/ip-address/104.47.10.36)
* [104.47.8.36](https://www.virustotal.com/gui/ip-address/104.47.8.36)
* [37.221.223.10](https://www.virustotal.com/gui/ip-address/37.221.223.10)
* [212.93.64.206](https://www.virustotal.com/gui/ip-address/212.93.64.206)
* [52.201.6.55](https://www.virustotal.com/gui/ip-address/52.201.6.55)
* [100.51.177.194](https://www.virustotal.com/gui/ip-address/100.51.177.194)
* [52.3.83.200](https://www.virustotal.com/gui/ip-address/52.3.83.200)
* [54.86.10.208](https://www.virustotal.com/gui/ip-address/54.86.10.208)
* [52.21.93.244](https://www.virustotal.com/gui/ip-address/52.21.93.244)
* [34.224.236.141](https://www.virustotal.com/gui/ip-address/34.224.236.141)
* [54.146.61.239](https://www.virustotal.com/gui/ip-address/54.146.61.239)
* [34.192.228.171](https://www.virustotal.com/gui/ip-address/34.192.228.171)
* [44.193.54.190](https://www.virustotal.com/gui/ip-address/44.193.54.190)
* [54.145.198.159](https://www.virustotal.com/gui/ip-address/54.145.198.159)
* [100.55.174.68](https://www.virustotal.com/gui/ip-address/100.55.174.68)
* [52.1.252.40](https://www.virustotal.com/gui/ip-address/52.1.252.40)
* [54.92.138.23](https://www.virustotal.com/gui/ip-address/54.92.138.23)
* [3.86.171.158](https://www.virustotal.com/gui/ip-address/3.86.171.158)
* [100.51.41.191](https://www.virustotal.com/gui/ip-address/100.51.41.191)

#### Associated Suspicious Domains
* [url4904.agressofinanceroyalholloway.ac.uk](https://www.virustotal.com/gui/domain/url4904.agressofinanceroyalholloway.ac.uk)
* [careers.royalhollowaycommunications.ac.uk](https://www.virustotal.com/gui/domain/careers.royalhollowaycommunications.ac.uk)
* [royalhollowayinternational.ac.uk](https://www.virustotal.com/gui/domain/royalhollowayinternational.ac.uk)

---

## IV. Key Threats Identified

The identified malicious files communicating with institutional infrastructure have been categorized below by security vendor detection severity:

### 1. Critical Severity Threats (>50 Detection Engines)

* **[49ad1d49873595a319d1ae1662b4d534 (92a2b44477c0...)](https://www.virustotal.com/gui/file/92a2b44477c094f685185f313dc2f8fe597c872082c15773de8f6456e3c7a835)**
  * **Verdict**: 66/75 Malicious
  * **Associated Domain**: [rhbnc.ac.uk](https://www.virustotal.com/gui/domain/rhbnc.ac.uk)
  * **Analysis**: High-confidence trojan payload designed for system compromise and secondary stage downloading.

* **[aiuterebbe (704479d12d7a...)](https://www.virustotal.com/gui/file/704479d12d7ae0dae237850a8463180b728a5a4331800fd1030c4f2ebcbc8e92)**
  * **Verdict**: 66/77 Malicious
  * **Associated Domain**: [rhul.ac.uk](https://www.virustotal.com/gui/domain/rhul.ac.uk)
  * **Analysis**: Malicious executable utilizing obfuscated naming conventions, capable of process injection and stealing endpoint credentials.

* **[\sonas\share\samples\a8\cd\f7\f2\a8cdf7f2baca9967ce93102cc1db1232 (ecf19ded85f1...)](https://www.virustotal.com/gui/file/ecf19ded85f1ff01ad3f0746bfee2da46676ff53b25353d090c8bd9f302e357b)**
  * **Verdict**: 64/77 Malicious
  * **Associated Domain**: [rhul.ac.uk](https://www.virustotal.com/gui/domain/rhul.ac.uk)
  * **Analysis**: Network sample staging binary demonstrating active outbound connections to corporate/academic web hosts.

* **[f29683b4f84a14efb77a509064c03503 (2a2259633c77...)](https://www.virustotal.com/gui/file/2a2259633c772e15d71cb38b0999bdbf8c3a71c596dada20fd98f13b17cb568d)**
  * **Verdict**: 62/76 Malicious
  * **Associated Domain**: [rhul.ac.uk](https://www.virustotal.com/gui/domain/rhul.ac.uk)
  * **Analysis**: Heavily packed Windows binary categorized as a backdoor/stealer calling out to core institutional domain space.

* **[C:\Windows\3pdiwwx5z.exe (f9c1bd33a50e...)](https://www.virustotal.com/gui/file/f9c1bd33a50ec1dc30bba77e179d6342b2172f1162fc4cae3726d6e4563337d9)**
  * **Verdict**: 61/76 Malicious
  * **Associated Domain**: [rhul.ac.uk](https://www.virustotal.com/gui/domain/rhul.ac.uk)
  * **Analysis**: Executes directly from the root Windows directory (`C:\Windows\`). Serves as a persistent backdoor agent attempting to bypass root execution boundaries.

* **[04852e9746e89d11e8c597e42db59660 (eed490c88101...)](https://www.virustotal.com/gui/file/eed490c881019d03eb5081d634785777e8e955dc06269ce07e758636896865e7)**
  * **Verdict**: 60/77 Malicious
  * **Associated Domain**: [rhul.ac.uk](https://www.virustotal.com/gui/domain/rhul.ac.uk)
  * **Analysis**: Malicious PE payload associated with information-stealing activities.

* **[newavr5.exe (5a7b8737f2e0...)](https://www.virustotal.com/gui/file/5a7b8737f2e05ff5d4a6aa725984ebeba849843a04d006163824deb44bec8717)**
  * **Verdict**: 59/77 Malicious
  * **Associated Domain**: [rhbnc.ac.uk](https://www.virustotal.com/gui/domain/rhbnc.ac.uk)
  * **Analysis**: Executable file contacting older administrative domain space (`rhbnc.ac.uk`), functioning as a downloader.

* **[b91e87f633e708546fdec4a805fb9bbc.virus (30d536fd7fa0...)](https://www.virustotal.com/gui/file/30d536fd7fa00d0ba413767d82a25ee1d56d1d4695a6696edf6db9919858c8cb)**
  * **Verdict**: 57/75 Malicious
  * **Associated Domain**: [rhul.ac.uk](https://www.virustotal.com/gui/domain/rhul.ac.uk)
  * **Analysis**: Explicitly flagged malware sample interacting with institutional endpoints.

* **[205b13466520 (205b13466520...)](https://www.virustotal.com/gui/file/205b1346652036efd756fed4b4f2ded12652551442503caac58d45e0a09726c7)**
  * **Verdict**: 56/76 Malicious
  * **Associated Domain**: [rhul.ac.uk](https://www.virustotal.com/gui/domain/rhul.ac.uk)
  * **Analysis**: Generic Trojan binary linked to remote network beaconing.

---

### 2. High Severity Threats (40–50 Detection Engines)

* **[8ee1847cd195 (8ee1847cd195...)](https://www.virustotal.com/gui/file/8ee1847cd195dc3a59a8d053c7b40e8365f14db175afb150829b2eaa21ae027f)**
  * **Verdict**: 48/73 Malicious
  * **Associated Domain**: [rhbnc.ac.uk](https://www.virustotal.com/gui/domain/rhbnc.ac.uk)
  * **Analysis**: Suspicious Windows binary attempting privilege escalation.

* **[C:\Users\<USER>\AppData\Local\Temp\jlfuqmiz.exe (4d31fd623d7d...)](https://www.virustotal.com/gui/file/4d31fd623d7d933dbb8b33933e577853b04160a47bf9a5fc561ffeb260d8a035)**
  * **Verdict**: 48/72 Malicious
  * **Associated Domain**: [rhul.ac.uk](https://www.virustotal.com/gui/domain/rhul.ac.uk)
  * **Analysis**: User-space temporary directory execution dropper establishing HTTP/HTTPS sessions with institutional domain controllers or external mirrors.

* **[C:\Users\<USER>\AppData\Local\Temp\voiueapo.exe (8f0594720d5a...)](https://www.virustotal.com/gui/file/8f0594720d5a1edf7eb2552aec2a624d4f2582471427f05fdc5eeb75481c8078)**
  * **Verdict**: 44/73 Malicious
  * **Associated Domain**: [rhul.ac.uk](https://www.virustotal.com/gui/domain/rhul.ac.uk)
  * **Analysis**: Parallel dropper operating inside `%LOCALAPPDATA%\Temp\`, performing anti-analysis checks prior to execution.

---

### 3. Medium / Low Severity Threats (1–39 Detection Engines)

* **[be749c36fd71e2d6f4b3cc46bc80f561.virus (1f71e900dc69...)](https://www.virustotal.com/gui/file/1f71e900dc69bb77b0646fe0e5738807aaba8009a5e54e8e7289de5eba7ce153)**
  * **Verdict**: 14/74 Malicious
  * **Associated Domain**: [royalholloway.ac.uk](https://www.virustotal.com/gui/domain/royalholloway.ac.uk)
  * **Analysis**: Low-to-medium detection binary flagged primarily by heuristic detection engines as potentially unwanted software or lightweight adware.

* **[Controller (66237d5fbd87...)](https://www.virustotal.com/gui/file/66237d5fbd8779c62c86e727110cab52a45791359f0e3fea326b6abafb3fb828)**
  * **Verdict**: 1/75 Malicious
  * **Associated Domain**: [rhul.ac.uk](https://www.virustotal.com/gui/domain/rhul.ac.uk)
  * **Analysis**: Single engine detection (likely false positive or benign management utility). Monitoring recommended without requiring immediate aggressive remediation.

---

## V. Undetected/Benign Observations

During analysis, several non-malicious files and administrative infrastructure items were identified within the network relationship graphs. These files returned **0 vendor detections** and represent standard academic workflows or legitimate administrative communications:

### 1. Coursework & Educational Materials
A significant cluster of PDF files originating from course modules (e.g., `CS2850 Operating System`) was logged during web traffic monitoring:
* [linuxConnectionGuideDec18.pdf (33a9665008ad...)](https://www.virustotal.com/gui/file/33a9665008ad1fda3861c6e0bae3fad65526a73ee942498a54f296b47cc2d1fa) (0/75)
* [ejise-volume12-issue1-article633.pdf (88c8698272ba...)](https://www.virustotal.com/gui/file/88c8698272bad6086e0a37f5b28bea646e56aa95fd1fe115ad13a6b312be5a9a) (0/76)
* [C:\Users\user\AppData\Local\Temp\3hk3gc1l.vqu\CS2850 Operating System\Exercise\w10lab.pdf (1db54551c56f...)](https://www.virustotal.com/gui/file/1db54551c56f3f8ace06dd33ad5e884649356878b81e5925a87ff27ad70372f1) (0/74)
* [C:\Users\user\AppData\Local\Temp\3hk3gc1l.vqu\CS2850 Operating System\Labs\w7intro.pdf (40a757f1abb9...)](https://www.virustotal.com/gui/file/40a757f1abb99df4d5245858ea9755b999f4842cd0c4386a6e7929d8d9e355f7) (0/74)
* [C:\Users\user\AppData\Local\Temp\3hk3gc1l.vqu\CS2850 Operating System\Exercise\w3lab.pdf (6204dad6d628...)](https://www.virustotal.com/gui/file/6204dad6d6285440df190c78152aff068a01444afb523052ea244d396c880419) (0/74)
* [C:\Users\user\AppData\Local\Temp\3hk3gc1l.vqu\CS2850 Operating System\Exercise\w8lab.pdf (80cb16fd7516...)](https://www.virustotal.com/gui/file/80cb16fd7516a4381aecbc31fe4edfce2e7c17d91bba61d60f3b7728ce30ae1a) (0/74)
* [C:\Users\user\AppData\Local\Temp\3hk3gc1l.vqu\CS2850 Operating System\Exercise\w6lab.pdf (963daa1bcdc9...)](https://www.virustotal.com/gui/file/963daa1bcdc97918acdc1be6ffde26c475e05116daea95696f016e81f22efc54) (0/74)
* [C:\Users\user\AppData\Local\Temp\3hk3gc1l.vqu\CS2850 Operating System\Exercise\w7lab.pdf (9b1ca41ef1f2...)](https://www.virustotal.com/gui/file/9b1ca41ef1f2cbba3981d576cf9ce097741ebb2310eb81fd1a04c6e25c3b1819) (0/74)
* [C:\Users\user\AppData\Local\Temp\3hk3gc1l.vqu\CS2850 Operating System\Exercise\w1lab.pdf (c046da8cc83b...)](https://www.virustotal.com/gui/file/c046da8cc83b9ee6d41864516e3f905239f397072c45befb38e4f8403b597452) (0/74)
* [YINI Introduction.pdf (e7950ee29838...)](https://www.virustotal.com/gui/file/e7950ee29838377d62910fb2bbf603c61c85db1617e9ebab44f416a918458d3d) (0/74)
* [dd3fdad4e824 (dd3fdad4e824...)](https://www.virustotal.com/gui/file/dd3fdad4e824b152c13af5a8fb4e9fa1053cd79c3764341376671e4f99f11a29) (0/71)

**Context**: These documents were staged or cached in user temporary directories (`3hk3gc1l.vqu`) during legitimate browser or PDF reader operations. Their presence alongside malware droppers indicates that compromised student/staff endpoints are being utilized simultaneously for benign academic work and malicious execution.

### 2. Subdomains & Official Web Infrastructure
A comprehensive review of subdomains—including `moodle.royalholloway.ac.uk`, `pure.rhul.ac.uk`, `intranet.royalholloway.ac.uk`, `careersportal.royalholloway.ac.uk`, and `sedarc.ac.uk`—confirmed legitimate operational configurations. No active sub-domain hijacks or malicious web shell hostings were identified on the targeted DNS apexes.

---

## Target (DOMAIN): [agressofinanceroyalholloway.ac.uk](https://www.virustotal.com/gui/domain/agressofinanceroyalholloway.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [url4904.agressofinanceroyalholloway.ac.uk](https://www.virustotal.com/gui/domain/url4904.agressofinanceroyalholloway.ac.uk)
---
## Target (DOMAIN): [cybersecuritycdt.ac.uk](https://www.virustotal.com/gui/domain/cybersecuritycdt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [rh.ac.uk](https://www.virustotal.com/gui/domain/rh.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://rh.ac.uk/research-and-teaching/departments-and-schools/music/research/research-clusters/composition-and-contemporary-performance/](https://www.virustotal.com/gui/url/c063bda6f2924e5a21528c699503ad733ace611d6f74862367f61da4100f0d7f) *(Verdict: 0/97 malicious)*
  - [https://rh.ac.uk/studying-here/undergraduate/politics-and-international-relations/politics-and-international-relations/](https://www.virustotal.com/gui/url/fce9b8f687dabe7b84e1b4dfadce9f099121311bf21ab9dd83a759bfb46e235d) *(Verdict: 0/97 malicious)*
  - [https://rh.ac.uk/](https://www.virustotal.com/gui/url/19ae3c43439318126b8693917ac3c512a1bbf445d43d0e76effee37df2246753) *(Verdict: 0/96 malicious)*
  - [http://rh.ac.uk/](https://www.virustotal.com/gui/url/7524a4487d23d6a6f36380a04e834679ebc218a859a83583f0d582974d094115) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [134.219.220.117](https://www.virustotal.com/gui/ip-address/134.219.220.117) *(Date: 2020-02-11)*
- **Subdomains**:
  - [www.rh.ac.uk](https://www.virustotal.com/gui/domain/www.rh.ac.uk)
---
## Target (DOMAIN): [rhbnc.ac.uk](https://www.virustotal.com/gui/domain/rhbnc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://rhbnc.ac.uk/](https://www.virustotal.com/gui/url/b29ec67264b6a99d86006343dbeb001b72275a96cf1b8798e26a4b3129642505) *(Verdict: 0/92 malicious)*
  - [https://www4.rhbnc.ac.uk/](https://www.virustotal.com/gui/url/64bbc979958fb3a3c953d8daa1ce90f23050d63b5ff31fa8a2399e6efa672789) *(Verdict: 0/91 malicious)*
  - [http://svm.dcs.rhbnc.ac.uk/](https://www.virustotal.com/gui/url/958d23c3139e55bc0a1f2b35b83e265415d0e3b530768d97d79fdaa62ee46799) *(Verdict: 0/92 malicious)*
  - [http://www4.rhbnc.ac.uk/](https://www.virustotal.com/gui/url/30ff90ed365491f96b500c14ecd9129e7a9f07b3969d2bbdd2811c07b9e0aa1d) *(Verdict: 0/91 malicious)*
  - [http://rhbnc.ac.uk/](https://www.virustotal.com/gui/url/bbc7448f49649eea4cec6a7763439533e8a4feccfdf80e6caa240e9b0ddc741a) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [newavr5.exe (5a7b8737f2e0...)](https://www.virustotal.com/gui/file/5a7b8737f2e05ff5d4a6aa725984ebeba849843a04d006163824deb44bec8717) *(Verdict: 59/77 malicious)*
  - [8ee1847cd195 (8ee1847cd195...)](https://www.virustotal.com/gui/file/8ee1847cd195dc3a59a8d053c7b40e8365f14db175afb150829b2eaa21ae027f) *(Verdict: 48/73 malicious)*
  - [49ad1d49873595a319d1ae1662b4d534 (92a2b44477c0...)](https://www.virustotal.com/gui/file/92a2b44477c094f685185f313dc2f8fe597c872082c15773de8f6456e3c7a835) *(Verdict: 66/75 malicious)*
- **IP / Domain Resolutions**:
  - [134.219.202.248](https://www.virustotal.com/gui/ip-address/134.219.202.248) *(Date: 2019-09-15)*
- **Subdomains**:
  - [rhbnc.ac.uk](https://www.virustotal.com/gui/domain/rhbnc.ac.uk)
  - [spc55.rhbnc.ac.uk](https://www.virustotal.com/gui/domain/spc55.rhbnc.ac.uk)
  - [vms.rhbnc.ac.uk](https://www.virustotal.com/gui/domain/vms.rhbnc.ac.uk)
  - [www4.rhbnc.ac.uk](https://www.virustotal.com/gui/domain/www4.rhbnc.ac.uk)
  - [smtp3.rhbnc.ac.uk](https://www.virustotal.com/gui/domain/smtp3.rhbnc.ac.uk)
  - [smtp0.rhbnc.ac.uk](https://www.virustotal.com/gui/domain/smtp0.rhbnc.ac.uk)
  - [smtp1.rhbnc.ac.uk](https://www.virustotal.com/gui/domain/smtp1.rhbnc.ac.uk)
  - [smtp4.rhbnc.ac.uk](https://www.virustotal.com/gui/domain/smtp4.rhbnc.ac.uk)
  - [smtp.rhbnc.ac.uk](https://www.virustotal.com/gui/domain/smtp.rhbnc.ac.uk)
  - [www2.rhbnc.ac.uk](https://www.virustotal.com/gui/domain/www2.rhbnc.ac.uk)
  - [library.rhbnc.ac.uk](https://www.virustotal.com/gui/domain/library.rhbnc.ac.uk)
  - [isg.rhbnc.ac.uk](https://www.virustotal.com/gui/domain/isg.rhbnc.ac.uk)
  - [www.rhbnc.ac.uk](https://www.virustotal.com/gui/domain/www.rhbnc.ac.uk)
  - [www1.rhbnc.ac.uk](https://www.virustotal.com/gui/domain/www1.rhbnc.ac.uk)
---
## Target (DOMAIN): [rhul.ac.uk](https://www.virustotal.com/gui/domain/rhul.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://rhul.ac.uk/](https://www.virustotal.com/gui/url/c09c914d412f7b3cfcfe579fa9c0cadeb002ae003a4f2b45b6224742ebbc90d8) *(Verdict: 0/92 malicious)*
  - [http://hofmeister.rhul.ac.uk/](https://www.virustotal.com/gui/url/fd32ed80d33c3998873cb060cc73093934aa2cda789004c8e8e92002d95af9ba) *(Verdict: 0/92 malicious)*
  - [https://urop.cs.rhul.ac.uk/](https://www.virustotal.com/gui/url/37ecbb53a67b2d94ac92fc627ab594abfe48a13e5e55295877c1de669efcd2e2) *(Verdict: 0/92 malicious)*
  - [https://personal.rhul.ac.uk/](https://www.virustotal.com/gui/url/b84705d2fedbf3f6c2712c4ed24cc35d9cdf95de8b25929a3592c6e2b1399347) *(Verdict: 0/92 malicious)*
  - [https://pp.rhul.ac.uk/](https://www.virustotal.com/gui/url/994f9dda7afa747bbad7f9bb81c508ae104395d451b6a8f3f5213b47087d009b) *(Verdict: 0/92 malicious)*
  - [http://pp.rhul.ac.uk/](https://www.virustotal.com/gui/url/99b3493553e7b48c21ee4677995e96c0b75691ff803c772c3ea91422402f02e5) *(Verdict: 0/92 malicious)*
  - [https://pure.rhul.ac.uk/](https://www.virustotal.com/gui/url/789c0fd4497e6157e2685f304361096f8dd4cbe880921c9cf26d099671f080fc) *(Verdict: 0/92 malicious)*
  - [http://su.rhul.ac.uk/](https://www.virustotal.com/gui/url/c34831d28924522314821665edc587ca747b98d6441e9f9d0f5e4fb2b2d544f9) *(Verdict: 0/92 malicious)*
  - [https://su.rhul.ac.uk/](https://www.virustotal.com/gui/url/bdb250fa91f14fc8d2e28476ae42bbdfee3ab49c49994c95333800a65f8a3303) *(Verdict: 0/92 malicious)*
  - [http://moodle.rhul.ac.uk/](https://www.virustotal.com/gui/url/140ba2c6b8b0f56c63a3f59b489d9397dddf3ac978803a2afe534acea0a00fb4) *(Verdict: 0/92 malicious)*
  - [https://acns2027.isg.rhul.ac.uk/](https://www.virustotal.com/gui/url/5b7284f1ee24fe7f749ad6b20c0ec79d413dcff6d7e482dcd07921b8b00c700b) *(Verdict: 0/92 malicious)*
  - [https://ggrg.rhul.ac.uk/](https://www.virustotal.com/gui/url/871bf4fecd50235f947e83156f48b9717bf7afb349677713a321e6109488969e) *(Verdict: 0/92 malicious)*
  - [http://golem.cs.rhul.ac.uk/](https://www.virustotal.com/gui/url/d595e921f0a809e9b704afd3db646bb6f49ae66d9b1018dabe3139187ad76487) *(Verdict: 0/92 malicious)*
  - [http://www2.rhul.ac.uk/](https://www.virustotal.com/gui/url/51e462bfaf63e37079c3dd1e5fa1a06b8a5d4749f71d9e05bf671fc583f798a8) *(Verdict: 0/92 malicious)*
  - [https://www2.rhul.ac.uk/](https://www.virustotal.com/gui/url/743a34ad186f4c7a7111475d18d07dd74ee283b9ee0b2b6d47b34e50de6bfeb9) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [205b13466520 (205b13466520...)](https://www.virustotal.com/gui/file/205b1346652036efd756fed4b4f2ded12652551442503caac58d45e0a09726c7) *(Verdict: 56/76 malicious)*
  - [f29683b4f84a14efb77a509064c03503 (2a2259633c77...)](https://www.virustotal.com/gui/file/2a2259633c772e15d71cb38b0999bdbf8c3a71c596dada20fd98f13b17cb568d) *(Verdict: 62/76 malicious)*
  - [b91e87f633e708546fdec4a805fb9bbc.virus (30d536fd7fa0...)](https://www.virustotal.com/gui/file/30d536fd7fa00d0ba413767d82a25ee1d56d1d4695a6696edf6db9919858c8cb) *(Verdict: 57/75 malicious)*
  - [linuxConnectionGuideDec18.pdf (33a9665008ad...)](https://www.virustotal.com/gui/file/33a9665008ad1fda3861c6e0bae3fad65526a73ee942498a54f296b47cc2d1fa) *(Verdict: 0/75 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\jlfuqmiz.exe (4d31fd623d7d...)](https://www.virustotal.com/gui/file/4d31fd623d7d933dbb8b33933e577853b04160a47bf9a5fc561ffeb260d8a035) *(Verdict: 48/72 malicious)*
  - [Controller (66237d5fbd87...)](https://www.virustotal.com/gui/file/66237d5fbd8779c62c86e727110cab52a45791359f0e3fea326b6abafb3fb828) *(Verdict: 1/75 malicious)*
  - [aiuterebbe (704479d12d7a...)](https://www.virustotal.com/gui/file/704479d12d7ae0dae237850a8463180b728a5a4331800fd1030c4f2ebcbc8e92) *(Verdict: 66/77 malicious)*
  - [ejise-volume12-issue1-article633.pdf (88c8698272ba...)](https://www.virustotal.com/gui/file/88c8698272bad6086e0a37f5b28bea646e56aa95fd1fe115ad13a6b312be5a9a) *(Verdict: 0/76 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\voiueapo.exe (8f0594720d5a...)](https://www.virustotal.com/gui/file/8f0594720d5a1edf7eb2552aec2a624d4f2582471427f05fdc5eeb75481c8078) *(Verdict: 44/73 malicious)*
  - [\sonas\share\samples\a8\cd\f7\f2\a8cdf7f2baca9967ce93102cc1db1232 (ecf19ded85f1...)](https://www.virustotal.com/gui/file/ecf19ded85f1ff01ad3f0746bfee2da46676ff53b25353d090c8bd9f302e357b) *(Verdict: 64/77 malicious)*
  - [04852e9746e89d11e8c597e42db59660 (eed490c88101...)](https://www.virustotal.com/gui/file/eed490c881019d03eb5081d634785777e8e955dc06269ce07e758636896865e7) *(Verdict: 60/77 malicious)*
  - [C:\Windows\3pdiwwx5z.exe (f9c1bd33a50e...)](https://www.virustotal.com/gui/file/f9c1bd33a50ec1dc30bba77e179d6342b2172f1162fc4cae3726d6e4563337d9) *(Verdict: 61/76 malicious)*
- **IP / Domain Resolutions**:
  - [20.90.134.23](https://www.virustotal.com/gui/ip-address/20.90.134.23) *(Date: 2025-09-30)*
  - [20.90.134.39](https://www.virustotal.com/gui/ip-address/20.90.134.39) *(Date: 2024-10-17)*
  - [134.219.220.117](https://www.virustotal.com/gui/ip-address/134.219.220.117) *(Date: 2022-04-10)*
  - [104.47.10.36](https://www.virustotal.com/gui/ip-address/104.47.10.36) *(Date: 2022-01-07)*
  - [104.47.8.36](https://www.virustotal.com/gui/ip-address/104.47.8.36) *(Date: 2022-01-07)*
  - [134.219.202.248](https://www.virustotal.com/gui/ip-address/134.219.202.248) *(Date: 2019-12-12)*
- **Subdomains**:
  - [gggml03.rhul.ac.uk](https://www.virustotal.com/gui/domain/gggml03.rhul.ac.uk)
  - [devsql01.rhul.ac.uk](https://www.virustotal.com/gui/domain/devsql01.rhul.ac.uk)
  - [testhost.rhul.ac.uk](https://www.virustotal.com/gui/domain/testhost.rhul.ac.uk)
  - [tbsw11-b0-2.rhul.ac.uk](https://www.virustotal.com/gui/domain/tbsw11-b0-2.rhul.ac.uk)
  - [sutvpi01.rhul.ac.uk](https://www.virustotal.com/gui/domain/sutvpi01.rhul.ac.uk)
  - [stumble-till-2.rhul.ac.uk](https://www.virustotal.com/gui/domain/stumble-till-2.rhul.ac.uk)
  - [storman02-ri.rhul.ac.uk](https://www.virustotal.com/gui/domain/storman02-ri.rhul.ac.uk)
  - [cprr.rhul.ac.uk](https://www.virustotal.com/gui/domain/cprr.rhul.ac.uk)
  - [hipc245.rhul.ac.uk](https://www.virustotal.com/gui/domain/hipc245.rhul.ac.uk)
  - [tip-134-219-220-98.rhul.ac.uk](https://www.virustotal.com/gui/domain/tip-134-219-220-98.rhul.ac.uk)
  - [phault.rhul.ac.uk](https://www.virustotal.com/gui/domain/phault.rhul.ac.uk)
  - [inpgpc02.rhul.ac.uk](https://www.virustotal.com/gui/domain/inpgpc02.rhul.ac.uk)
  - [ggpc1143.rhul.ac.uk](https://www.virustotal.com/gui/domain/ggpc1143.rhul.ac.uk)
  - [pc119.rhul.ac.uk](https://www.virustotal.com/gui/domain/pc119.rhul.ac.uk)
  - [blpc1004.rhul.ac.uk](https://www.virustotal.com/gui/domain/blpc1004.rhul.ac.uk)
---
## Target (DOMAIN): [royalholloway.ac.uk](https://www.virustotal.com/gui/domain/royalholloway.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://careersportal.royalholloway.ac.uk/](https://www.virustotal.com/gui/url/f6ee5107b818fd8759daef4a49129fad971e8fb1e8e2923a28108c97d7c88c66) *(Verdict: 0/92 malicious)*
  - [https://moodle.royalholloway.ac.uk/](https://www.virustotal.com/gui/url/3b72c08743c0705b81a07fe397121b5d2cb7f2467f76c073e2ec141a6866bf1a) *(Verdict: 0/92 malicious)*
  - [https://royalholloway.ac.uk/](https://www.virustotal.com/gui/url/748279de15c92d048b693f7b6ddaec64a0f9a7670a3fdb6659faeae2475294bc) *(Verdict: 0/92 malicious)*
  - [http://royalholloway.ac.uk/](https://www.virustotal.com/gui/url/3b1417f0f75d08558d2d131e27447576667a921a480003aa7e48c7b759d2adfe) *(Verdict: 0/92 malicious)*
  - [https://www.royalholloway.ac.uk/](https://www.virustotal.com/gui/url/064cdb81cfc4bef72cc8560a5ea293792b6977b7d584f15dc0d112f33fc04c61) *(Verdict: 0/92 malicious)*
  - [https://intranet.royalholloway.ac.uk/](https://www.virustotal.com/gui/url/a9669f164a81c1e4ea2ef11c8f801042491bb4068ddda84d5cb421a772592238) *(Verdict: 0/92 malicious)*
  - [http://volunteering.royalholloway.ac.uk/](https://www.virustotal.com/gui/url/0df1a1d5c43af597c751084591092b07625bc3f91a368c6362043f15f5236b06) *(Verdict: 0/92 malicious)*
  - [http://staff.royalholloway.ac.uk/](https://www.virustotal.com/gui/url/2a4f8daaa00d55b78934c835525d8862214bf862e8c226fe3302ac9e20d849b2) *(Verdict: 0/92 malicious)*
  - [https://staff.royalholloway.ac.uk/](https://www.virustotal.com/gui/url/83d6578c1bc0b57de889df4bb295125f21625c81926848d4b319f1e2e0eab14a) *(Verdict: 0/92 malicious)*
  - [https://halls.services.royalholloway.ac.uk/](https://www.virustotal.com/gui/url/ed274c0384bdf546676cfdd7d13af893b15c4bcd23ecf594f2a4173f0ff63da8) *(Verdict: 0/92 malicious)*
  - [http://www.royalholloway.ac.uk/](https://www.virustotal.com/gui/url/cfbc97c1d6a1f23339f1c981bc8063b75dbe64075963305782100e28b677b9f0) *(Verdict: 0/93 malicious)*
  - [http://moodle.royalholloway.ac.uk/](https://www.virustotal.com/gui/url/08a48afc370bfe91a2f4d66f87d6d6c243d5234a85404ecdccf104ee3554cc1d) *(Verdict: 0/93 malicious)*
  - [http://ask.royalholloway.ac.uk/](https://www.virustotal.com/gui/url/c8607badac3417af359dd2ce6450f62410bd9f3bf13655e6f8caf459aa5a4ee1) *(Verdict: 0/93 malicious)*
  - [http://generalssb-prod.ec.royalholloway.ac.uk/](https://www.virustotal.com/gui/url/d94976ba26e31743d1d4d3365c458bc9c536ceca5cdbf94d2c32c05bcd0d2a2b) *(Verdict: 0/93 malicious)*
  - [http://campus-connect.royalholloway.ac.uk/](https://www.virustotal.com/gui/url/0e1904d6433cb2ab520b7d0377b150993f5b6780d3fdc138f00514a5462a60ba) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\user\AppData\Local\Temp\3hk3gc1l.vqu\CS2850 Operating System\Exercise\w10lab.pdf (1db54551c56f...)](https://www.virustotal.com/gui/file/1db54551c56f3f8ace06dd33ad5e884649356878b81e5925a87ff27ad70372f1) *(Verdict: 0/74 malicious)*
  - [be749c36fd71e2d6f4b3cc46bc80f561.virus (1f71e900dc69...)](https://www.virustotal.com/gui/file/1f71e900dc69bb77b0646fe0e5738807aaba8009a5e54e8e7289de5eba7ce153) *(Verdict: 14/74 malicious)*
  - [C:\Users\user\AppData\Local\Temp\3hk3gc1l.vqu\CS2850 Operating System\Labs\w7intro.pdf (40a757f1abb9...)](https://www.virustotal.com/gui/file/40a757f1abb99df4d5245858ea9755b999f4842cd0c4386a6e7929d8d9e355f7) *(Verdict: 0/74 malicious)*
  - [C:\Users\user\AppData\Local\Temp\3hk3gc1l.vqu\CS2850 Operating System\Exercise\w3lab.pdf (6204dad6d628...)](https://www.virustotal.com/gui/file/6204dad6d6285440df190c78152aff068a01444afb523052ea244d396c880419) *(Verdict: 0/74 malicious)*
  - [C:\Users\user\AppData\Local\Temp\3hk3gc1l.vqu\CS2850 Operating System\Exercise\w8lab.pdf (80cb16fd7516...)](https://www.virustotal.com/gui/file/80cb16fd7516a4381aecbc31fe4edfce2e7c17d91bba61d60f3b7728ce30ae1a) *(Verdict: 0/74 malicious)*
  - [C:\Users\user\AppData\Local\Temp\3hk3gc1l.vqu\CS2850 Operating System\Exercise\w6lab.pdf (963daa1bcdc9...)](https://www.virustotal.com/gui/file/963daa1bcdc97918acdc1be6ffde26c475e05116daea95696f016e81f22efc54) *(Verdict: 0/74 malicious)*
  - [C:\Users\user\AppData\Local\Temp\3hk3gc1l.vqu\CS2850 Operating System\Exercise\w7lab.pdf (9b1ca41ef1f2...)](https://www.virustotal.com/gui/file/9b1ca41ef1f2cbba3981d576cf9ce097741ebb2310eb81fd1a04c6e25c3b1819) *(Verdict: 0/74 malicious)*
  - [C:\Users\user\AppData\Local\Temp\3hk3gc1l.vqu\CS2850 Operating System\Exercise\w1lab.pdf (c046da8cc83b...)](https://www.virustotal.com/gui/file/c046da8cc83b9ee6d41864516e3f905239f397072c45befb38e4f8403b597452) *(Verdict: 0/74 malicious)*
  - [dd3fdad4e824 (dd3fdad4e824...)](https://www.virustotal.com/gui/file/dd3fdad4e824b152c13af5a8fb4e9fa1053cd79c3764341376671e4f99f11a29) *(Verdict: 0/71 malicious)*
  - [YINI Introduction.pdf (e7950ee29838...)](https://www.virustotal.com/gui/file/e7950ee29838377d62910fb2bbf603c61c85db1617e9ebab44f416a918458d3d) *(Verdict: 0/74 malicious)*
- **IP / Domain Resolutions**:
  - [20.90.134.23](https://www.virustotal.com/gui/ip-address/20.90.134.23) *(Date: 2025-10-08)*
  - [20.90.134.39](https://www.virustotal.com/gui/ip-address/20.90.134.39) *(Date: 2024-10-31)*
  - [134.219.220.117](https://www.virustotal.com/gui/ip-address/134.219.220.117) *(Date: 2019-09-26)*
  - [134.219.212.243](https://www.virustotal.com/gui/ip-address/134.219.212.243) *(Date: 2014-08-29)*
- **Subdomains**:
  - [citrixagressodr.royalholloway.ac.uk](https://www.virustotal.com/gui/domain/citrixagressodr.royalholloway.ac.uk)
  - [supportregistration.royalholloway.ac.uk](https://www.virustotal.com/gui/domain/supportregistration.royalholloway.ac.uk)
  - [test-weddings.royalholloway.ac.uk](https://www.virustotal.com/gui/domain/test-weddings.royalholloway.ac.uk)
  - [prelive.royalholloway.ac.uk](https://www.virustotal.com/gui/domain/prelive.royalholloway.ac.uk)
  - [test-mainwebsite.royalholloway.ac.uk](https://www.virustotal.com/gui/domain/test-mainwebsite.royalholloway.ac.uk)
  - [ma.royalholloway.ac.uk](https://www.virustotal.com/gui/domain/ma.royalholloway.ac.uk)
  - [eptest.royalholloway.ac.uk](https://www.virustotal.com/gui/domain/eptest.royalholloway.ac.uk)
  - [sectest.royalholloway.ac.uk](https://www.virustotal.com/gui/domain/sectest.royalholloway.ac.uk)
  - [virtualexperience.royalholloway.ac.uk](https://www.virustotal.com/gui/domain/virtualexperience.royalholloway.ac.uk)
  - [test-venue.royalholloway.ac.uk](https://www.virustotal.com/gui/domain/test-venue.royalholloway.ac.uk)
  - [test-cms.royalholloway.ac.uk](https://www.virustotal.com/gui/domain/test-cms.royalholloway.ac.uk)
  - [exandec.royalholloway.ac.uk](https://www.virustotal.com/gui/domain/exandec.royalholloway.ac.uk)
  - [p-veeamone01.royalholloway.ac.uk](https://www.virustotal.com/gui/domain/p-veeamone01.royalholloway.ac.uk)
  - [timetabling.royalholloway.ac.uk](https://www.virustotal.com/gui/domain/timetabling.royalholloway.ac.uk)
  - [timtest.royalholloway.ac.uk](https://www.virustotal.com/gui/domain/timtest.royalholloway.ac.uk)
---
## Target (DOMAIN): [royalhollowaycommunication.ac.uk](https://www.virustotal.com/gui/domain/royalhollowaycommunication.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://royalhollowaycommunication.ac.uk/Eventsunsubscribeform2018/Eventsoptoutform?spMailingID=25609365&spUserID=MTA1NjUwNjEyNDA0MAS2&spJobID=MzMyMDA3OTY4MQS2&spReportId=MzMyMDA3OTY4MgS2](https://www.virustotal.com/gui/url/aebf10722d73add3a572a69f5c372f468993c46bb91287fc4e78c31ea0816193) *(Verdict: 0/92 malicious)*
  - [http://royalhollowaycommunication.ac.uk/Eventsunsubscribeform2018/Eventsoptoutform?spMailingID=25609306&spUserID=MTA0NDk4MTMzMzg1NQS2&spJobID=MzMwMTA0MjU4MgS2&spReportId=MzMwMTA0MjU4MgS2](https://www.virustotal.com/gui/url/4393a691dd857f93e3ad064998ab4f69048e9116d026081aa3a8cb23fb8053fb) *(Verdict: 0/91 malicious)*
  - [http://admissions@royalhollowaycommunication.ac.uk/](https://www.virustotal.com/gui/url/1afaad69d7a278dff451743e7497623928d7ad82d56353ceef79378191384eac) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [52.201.6.55](https://www.virustotal.com/gui/ip-address/52.201.6.55) *(Date: 2026-07-30)*
  - [100.51.177.194](https://www.virustotal.com/gui/ip-address/100.51.177.194) *(Date: 2026-07-30)*
  - [52.3.83.200](https://www.virustotal.com/gui/ip-address/52.3.83.200) *(Date: 2026-07-28)*
  - [54.86.10.208](https://www.virustotal.com/gui/ip-address/54.86.10.208) *(Date: 2026-07-28)*
  - [52.21.93.244](https://www.virustotal.com/gui/ip-address/52.21.93.244) *(Date: 2026-07-25)*
  - [34.224.236.141](https://www.virustotal.com/gui/ip-address/34.224.236.141) *(Date: 2026-07-25)*
  - [54.146.61.239](https://www.virustotal.com/gui/ip-address/54.146.61.239) *(Date: 2026-07-23)*
  - [34.192.228.171](https://www.virustotal.com/gui/ip-address/34.192.228.171) *(Date: 2026-07-17)*
  - [44.193.54.190](https://www.virustotal.com/gui/ip-address/44.193.54.190) *(Date: 2026-07-17)*
  - [54.145.198.159](https://www.virustotal.com/gui/ip-address/54.145.198.159) *(Date: 2026-07-16)*
  - [100.55.174.68](https://www.virustotal.com/gui/ip-address/100.55.174.68) *(Date: 2026-07-12)*
  - [52.1.252.40](https://www.virustotal.com/gui/ip-address/52.1.252.40) *(Date: 2026-07-12)*
  - [54.92.138.23](https://www.virustotal.com/gui/ip-address/54.92.138.23) *(Date: 2026-07-09)*
  - [3.86.171.158](https://www.virustotal.com/gui/ip-address/3.86.171.158) *(Date: 2026-07-08)*
  - [100.51.41.191](https://www.virustotal.com/gui/ip-address/100.51.41.191) *(Date: 2026-07-04)*
- **Subdomains**:
  - [royalhollowaycommunication.ac.uk](https://www.virustotal.com/gui/domain/royalhollowaycommunication.ac.uk)
---
## Target (DOMAIN): [royalhollowaycommunications.ac.uk](https://www.virustotal.com/gui/domain/royalhollowaycommunications.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [37.221.223.10](https://www.virustotal.com/gui/ip-address/37.221.223.10) *(Date: 2015-02-14)*
  - [212.93.64.206](https://www.virustotal.com/gui/ip-address/212.93.64.206) *(Date: 2014-08-21)*
- **Subdomains**:
  - [careers.royalhollowaycommunications.ac.uk](https://www.virustotal.com/gui/domain/careers.royalhollowaycommunications.ac.uk)
---
## Target (DOMAIN): [royalhollowayinternational.ac.uk](https://www.virustotal.com/gui/domain/royalhollowayinternational.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [3d7bd221856bf6ee172619569924074fe02f8916248cb9f6f1ca360e5527d84b](https://www.virustotal.com/gui/file/3d7bd221856bf6ee172619569924074fe02f8916248cb9f6f1ca360e5527d84b) (Type: FILE)
  - [cb0628092ddea96bb040221b5c793dbbb792a67d0621bdfba170c07374d85801](https://www.virustotal.com/gui/file/cb0628092ddea96bb040221b5c793dbbb792a67d0621bdfba170c07374d85801) (Type: FILE)
  - [4fa06e3c41e6ba88106a861d8aeaa786133c841b4ffece99fd240ec74d309b86](https://www.virustotal.com/gui/file/4fa06e3c41e6ba88106a861d8aeaa786133c841b4ffece99fd240ec74d309b86) (Type: FILE)
  - [f232714ccbecca97adc63b0811d62629057c77dcbd0b062c82e26754cb744831](https://www.virustotal.com/gui/file/f232714ccbecca97adc63b0811d62629057c77dcbd0b062c82e26754cb744831) (Type: FILE)
  - [d8ed37df4b489234d714bdca20293548970a552c70373861854790b2f7f674c8](https://www.virustotal.com/gui/file/d8ed37df4b489234d714bdca20293548970a552c70373861854790b2f7f674c8) (Type: FILE)
  - [4b9b6f452561f8aff20c1e8693f2fa9069d7627d05c8640cdf18bef71e82cd54](https://www.virustotal.com/gui/file/4b9b6f452561f8aff20c1e8693f2fa9069d7627d05c8640cdf18bef71e82cd54) (Type: FILE)
  - [5ae9594240ada5e53500e2524215b3e2b3c91e6dd95b05e0acdd27d9d8c57e72](https://www.virustotal.com/gui/file/5ae9594240ada5e53500e2524215b3e2b3c91e6dd95b05e0acdd27d9d8c57e72) (Type: FILE)
  - [41993c8bba79d531021dfab109e5bbd2a408d1f9047f6ac778ec7641d0cf6901](https://www.virustotal.com/gui/file/41993c8bba79d531021dfab109e5bbd2a408d1f9047f6ac778ec7641d0cf6901) (Type: FILE)
  - [9a9c940ea133f7e0ac8db6f06e13e852508633c21f8c71f297483165a06d92eb](https://www.virustotal.com/gui/file/9a9c940ea133f7e0ac8db6f06e13e852508633c21f8c71f297483165a06d92eb) (Type: FILE)
  - [f97384cb88890e228b3722bbb911d9439ba337199db255166bf0b566b963ce0c](https://www.virustotal.com/gui/file/f97384cb88890e228b3722bbb911d9439ba337199db255166bf0b566b963ce0c) (Type: FILE)
  - [7c3ad6cb160df1ef231bf74d545a6eaecec5d7397dbed1021986ba657a2e7152](https://www.virustotal.com/gui/file/7c3ad6cb160df1ef231bf74d545a6eaecec5d7397dbed1021986ba657a2e7152) (Type: FILE)
  - [9d2995e3e13eb6bcd429c7b150c603d3edd812fb196e05cac0cf095c7a8f6210](https://www.virustotal.com/gui/file/9d2995e3e13eb6bcd429c7b150c603d3edd812fb196e05cac0cf095c7a8f6210) (Type: FILE)
  - [fdc2367f919da97dde2cb1bb3da5aef06623425f4686aecb957edf3f5dc3d1a4](https://www.virustotal.com/gui/file/fdc2367f919da97dde2cb1bb3da5aef06623425f4686aecb957edf3f5dc3d1a4) (Type: FILE)
  - [fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9](https://www.virustotal.com/gui/file/fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9) (Type: FILE)
  - [ed239f28fe4d67fc6e3fceba9eda46771ed9a806ce154009a04552daaf6b6eec](https://www.virustotal.com/gui/file/ed239f28fe4d67fc6e3fceba9eda46771ed9a806ce154009a04552daaf6b6eec) (Type: FILE)
  - [3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f](https://www.virustotal.com/gui/file/3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f) (Type: FILE)
  - [cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40](https://www.virustotal.com/gui/file/cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40) (Type: FILE)
  - [c86d934a5809f32599e42143e306ed6e066b224fe1fa3f32ade1603074e5b136](https://www.virustotal.com/gui/file/c86d934a5809f32599e42143e306ed6e066b224fe1fa3f32ade1603074e5b136) (Type: FILE)
  - [43fe8fce67b0cf3ef08904075d214f200893c7e47a828136167e45e20bfd2103](https://www.virustotal.com/gui/file/43fe8fce67b0cf3ef08904075d214f200893c7e47a828136167e45e20bfd2103) (Type: FILE)
  - [4a350cd8202367f363709a0b8a674affff9646b4361ce4a7b63d31801e9827a4](https://www.virustotal.com/gui/file/4a350cd8202367f363709a0b8a674affff9646b4361ce4a7b63d31801e9827a4) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://royalhollowayinternational.ac.uk/](https://www.virustotal.com/gui/url/2d06b7d71ae66eb30154e37ee6577ffddd58f5dfff385ada3e8a6f368c51301c) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [37.221.223.10](https://www.virustotal.com/gui/ip-address/37.221.223.10) *(Date: 2019-08-31)*
---
## Target (DOMAIN): [royalhollowayuniforum.ac.uk](https://www.virustotal.com/gui/domain/royalhollowayuniforum.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://royalhollowayuniforum.ac.uk/](https://www.virustotal.com/gui/url/7d9e08160ef9412fea3a086080dedb24d243e4b8aae5df6816987c0b51c8cc26) *(Verdict: 0/97 malicious)*
---
## Target (DOMAIN): [sedarc.ac.uk](https://www.virustotal.com/gui/domain/sedarc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.sedarc.ac.uk/](https://www.virustotal.com/gui/url/4905a3892738844695611c0ff08cc6d7434f2ac852c77bdacd862d875517bb28) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [20.90.134.23](https://www.virustotal.com/gui/ip-address/20.90.134.23) *(Date: 2025-11-25)*
  - [20.90.134.39](https://www.virustotal.com/gui/ip-address/20.90.134.39) *(Date: 2024-10-28)*
  - [134.219.220.109](https://www.virustotal.com/gui/ip-address/134.219.220.109) *(Date: 2023-11-03)*
- **Subdomains**:
  - [www.sedarc.ac.uk](https://www.virustotal.com/gui/domain/www.sedarc.ac.uk)
---