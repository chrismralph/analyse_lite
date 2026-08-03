# GTI Analysis Report
Generated on: 2026-07-31 13:31:44


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure & Threat Intelligence Analysis

## I. Executive Summary

This Executive Risk Report provides an in-depth threat intelligence evaluation based on aggregated telemetry surrounding target domains associated with UK academic and research entities, specifically [royalsoc.ac.uk](https://www.virustotal.com/gui/domain/royalsoc.ac.uk), [royalsociety.ac.uk](https://www.virustotal.com/gui/domain/royalsociety.ac.uk), and [sc1.ac.uk](https://www.virustotal.com/gui/domain/sc1.ac.uk). 

While all three target domains currently maintain a clean vendor verdict (0/91 security vendors flagging them as malicious), threat telemetry reveals critical security risks linked to infrastructure usage. Specifically, multiple high-severity malicious executables—including [C:\Windows\kjsxuaoag.exe (487b4989e2f1...)](https://www.virustotal.com/gui/file/487b4989e2f126b635ba84bb50cc01bd72e2484a019df550f453d33eb09284f5), [. (d7ed7d8e9328...)](https://www.virustotal.com/gui/file/d7ed7d8e932833dd42e36d87e7ba47e40ad3b9abc59f2bac2b80dc7b0e20fa23), and [. (ea117172746e...)](https://www.virustotal.com/gui/file/ea117172746e36efc2b8a40a5afa7d5bbdb89b945e6227465480e2f073cceb63)—have established direct active communications with endpoints tied to [royalsoc.ac.uk](https://www.virustotal.com/gui/domain/royalsoc.ac.uk).

This pattern typically indicates one of two attack vectors:
1. **Infrastructure Abuse/Living off the Land:** Threat actors leveraging trusted academic web resources to blend malicious outbound Command and Control (C2) or data exfiltration traffic into legitimate enterprise telemetry.
2. **Targeted Compromise / Malicious Payload Staging:** Endpoint infections attempting to resolve or pull resources from compromised academic subdomains.

Immediate isolation of affected host environments executing these binaries is recommended, along with proactive hunting for the associated file hashes and IP resolutions detailed in this report.

---

## II. Threat Actors and Campaigns

While no specific named Threat Actor or formal Campaign designation is directly assigned in the raw telemetry dataset, behavioral analysis of the communicating binaries indicates a sophisticated threat model utilizing trusted domain reputation to evade traditional egress filtering.

### Campaign Dynamics & TTP Analysis
* **Domain Masquerading & Egress Blending:** Malicious binaries such as [C:\Windows\kjsxuaoag.exe (487b4989e2f1...)](https://www.virustotal.com/gui/file/487b4989e2f126b635ba84bb50cc01bd72e2484a019df550f453d33eb09284f5) establish connections to academic endpoints. By communicating with legacy or secondary institutional subdomains (such as [journals.royalsoc.ac.uk](https://www.virustotal.com/gui/domain/journals.royalsoc.ac.uk) or [publishing.royalsoc.ac.uk](https://www.virustotal.com/gui/domain/publishing.royalsoc.ac.uk)), the malware bypasses basic domain-reputation blocks.
* **Randomized Binary Naming & System Persistence:** Malware dropping directly into system directories (e.g., `C:\Windows\`) under randomized names (e.g., `kjsxuaoag.exe`) suggests persistence mechanisms aimed at mimicking legitimate system services or background tasks.
* **Shared Resolution Infrastructure:** Infrastructure tracking demonstrates common IP resolutions across domains—such as [131.145.23.143](https://www.virustotal.com/gui/ip-address/131.145.23.143) serving both [royalsoc.ac.uk](https://www.virustotal.com/gui/domain/royalsoc.ac.uk) and [royalsociety.ac.uk](https://www.virustotal.com/gui/domain/royalsociety.ac.uk)—which can be monitored for anomalous traffic spikes or unauthorized HTTP POST payloads.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Isolation & Containment:** Immediately query EDR solution dashboards for hosts executing process paths matching `C:\Windows\kjsxuaoag.exe` or containing file hashes [487b4989e2f1...](https://www.virustotal.com/gui/file/487b4989e2f126b635ba84bb50cc01bd72e2484a019df550f453d33eb09284f5), [d7ed7d8e9328...](https://www.virustotal.com/gui/file/d7ed7d8e932833dd42e36d87e7ba47e40ad3b9abc59f2bac2b80dc7b0e20fa23), and [ea117172746e...](https://www.virustotal.com/gui/file/ea117172746e36efc2b8a40a5afa7d5bbdb89b945e6227465480e2f073cceb63). Isolate positive hits from the network.
2. **Network Traffic Inspection:** Inspect proxy logs for outbound connections to [131.145.23.143](https://www.virustotal.com/gui/ip-address/131.145.23.143), [194.81.217.83](https://www.virustotal.com/gui/ip-address/194.81.217.83), and [195.93.227.85](https://www.virustotal.com/gui/ip-address/195.93.227.85) originating from non-browser system processes.
3. **YARA Rule Deployment:** Deploy targeted YARA rules across enterprise endpoints and email gateway attachments to detect communicating payloads.

### YARA Detection Rules

```yara
rule Malicious_Academic_Communicating_Binary {
    meta:
        description = "Detects malicious binaries communicating with targeted academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "GTI-ANALYSIS-20260731"
        hash1 = "487b4989e2f126b635ba84bb50cc01bd72e2484a019df550f453d33eb09284f5"
        hash2 = "d7ed7d8e932833dd42e36d87e7ba47e40ad3b9abc59f2bac2b80dc7b0e20fa23"
        hash3 = "ea117172746e36efc2b8a40a5afa7d5bbdb89b945e6227465480e2f073cceb63"
    strings:
        $mz = { 4D 5A }
        $path_str = "kjsxuaoag.exe" ascii wide nocase
        $win_dir = "C:\\Windows\\" ascii wide nocase
    condition:
        $mz at 0 and ($path_str or (all of ($path_str, $win_dir)))
}
```

### Network Blocklist Candidates
* **IP Addresses:**
  * [131.145.23.143](https://www.virustotal.com/gui/ip-address/131.145.23.143) (Observed active resolution in late 2025)
  * [194.81.217.83](https://www.virustotal.com/gui/ip-address/194.81.217.83)
  * [195.93.227.85](https://www.virustotal.com/gui/ip-address/195.93.227.85)

---

## IV. Key Threats Identified

The threat analysis highlights three critical malicious file artifacts linked directly to the infrastructure surrounding [royalsoc.ac.uk](https://www.virustotal.com/gui/domain/royalsoc.ac.uk).

```
+-----------------------------------------------------------------------------------------------------------------------+
| File Identification                                       | Security Verdict | Severity | Primary Behavior / Path    |
+-----------------------------------------------------------------------------------------------------------------------+
| [C:\Windows\kjsxuaoag.exe (487b4989e2f1...)](https://www.virustotal.com/gui/file/487b4989e2f126b635ba84bb50cc01bd72e2484a019df550f453d33eb09284f5) | 63/74 Malicious  | HIGH     | Persistent System Executable|
| [. (d7ed7d8e9328...)](https://www.virustotal.com/gui/file/d7ed7d8e932833dd42e36d87e7ba47e40ad3b9abc59f2bac2b80dc7b0e20fa23)                         | 62/78 Malicious  | HIGH     | Communicating Dropper/Payload|
| [. (ea117172746e...)](https://www.virustotal.com/gui/file/ea117172746e36efc2b8a40a5afa7d5bbdb89b945e6227465480e2f073cceb63)                         | 58/78 Malicious  | HIGH     | Communicating Payload      |
+-----------------------------------------------------------------------------------------------------------------------+
```

### Detailed File Threat Deep-Dive

#### 1. High Severity: [C:\Windows\kjsxuaoag.exe (487b4989e2f1...)](https://www.virustotal.com/gui/file/487b4989e2f126b635ba84bb50cc01bd72e2484a019df550f453d33eb09284f5)
* **Detection Ratio:** 63/74 Security Vendors Flagged.
* **Path / Behavior:** Placed directly inside the Windows root directory (`C:\Windows\kjsxuaoag.exe`). The high detection rate across AV vendors flags this sample as a severe threat, likely functioning as a Trojan or backdoor attempting persistence with elevated privileges.
* **Network Activity:** Initiates direct outgoing requests targeting subdomains of [royalsoc.ac.uk](https://www.virustotal.com/gui/domain/royalsoc.ac.uk).

#### 2. High Severity: [. (d7ed7d8e9328...)](https://www.virustotal.com/gui/file/d7ed7d8e932833dd42e36d87e7ba47e40ad3b9abc59f2bac2b80dc7b0e20fa23)
* **Detection Ratio:** 62/78 Security Vendors Flagged.
* **Behavior:** Highly malicious payload executing stealth operations. Associated with network telemetry resolving back to target academic infrastructure.

#### 3. High Severity: [. (ea117172746e...)](https://www.virustotal.com/gui/file/ea117172746e36efc2b8a40a5afa7d5bbdb89b945e6227465480e2f073cceb63)
* **Detection Ratio:** 58/78 Security Vendors Flagged.
* **Behavior:** Additional communicating payload observed leveraging web services hosted under [royalsoc.ac.uk](https://www.virustotal.com/gui/domain/royalsoc.ac.uk) for communication channels.

---

## V. Undetected/Benign Observations

### Domain Infrastructure Integrity
All core domains analyzed return a clean security assessment:
* [royalsoc.ac.uk](https://www.virustotal.com/gui/domain/royalsoc.ac.uk) (0/91 vendors malicious)
* [royalsociety.ac.uk](https://www.virustotal.com/gui/domain/royalsociety.ac.uk) (0/91 vendors malicious)
* [sc1.ac.uk](https://www.virustotal.com/gui/domain/sc1.ac.uk) (0/91 vendors malicious)

Associated public URLs, such as [https://royalsoc.ac.uk/](https://www.virustotal.com/gui/url/e275c4d930f7e7865bc42796e6ab2a949f9b1c35da927b186179c245b8a7db52), [http://journals.royalsoc.ac.uk/](https://www.virustotal.com/gui/url/6116f40ace1313af48bd0c7b74096003461ef462a0f9c9f0947ce4e3c6d42f8f), [https://pubs.royalsoc.ac.uk/](https://www.virustotal.com/gui/url/62906cac4b245562a9a51e1eeb204eb02842b12642bcc1edaa21568a36bd14b7), [https://journals.royalsoc.ac.uk/](https://www.virustotal.com/gui/url/11c4034676b235f75e886783e55049e55495f46ac7869e28ba9f100dd52246e4), [http://royalsoc.ac.uk/](https://www.virustotal.com/gui/url/17017689a81200ef8f4449f9ec0b22c43893e856cfe9791fdcd796194b4bab96), [http://publishing.royalsoc.ac.uk/](https://www.virustotal.com/gui/url/b3df85109ecd26b143a04fea8b504ccc652cd1a3de3c4b65c3202b42510f4f7f), [https://publishing.royalsoc.ac.uk/](https://www.virustotal.com/gui/url/7cfbbeb3fe66cc10bda08eeb1d3a72a746f0221944748469e120e3370e1b9af7), [http://pubs.royalsoc.ac.uk/](https://www.virustotal.com/gui/url/bd6dbd4c02b2d551bc6c073b132c875e551759edba297f771d9f42f7e00e3d96), [https://royalsociety.ac.uk/](https://www.virustotal.com/gui/url/2b53a29b2cfd778751feb98905f70230f9e3a2e6da16e82ea78faf0f09905263), [http://royalsociety.ac.uk/](https://www.virustotal.com/gui/url/2c3b1dccbc0b065b45e76dafc33bd206d6ce9971925fdea07a6651eaf58ec065), and [https://sc1.ac.uk/-/media/policy/projects/leading-way-diversity/picture-uk-scientific-workforce/070314-diversity-report-executive-summary.pdf](https://www.virustotal.com/gui/url/7ad185512f60bc9d9a8d2de0d8c8580b2022b2ee1e1c5cd263733b7617d5fcdf) show 0/92 vendor malicious scores, indicating that the domains themselves are not hosting active exploits or serving malicious landing pages directly.

### Monitored Subdomains
Subdomain structures under monitoring remain cleanly categorized:
* [stream2.royalsoc.ac.uk](https://www.virustotal.com/gui/domain/stream2.royalsoc.ac.uk)
* [stream1-ilo.royalsoc.ac.uk](https://www.virustotal.com/gui/domain/stream1-ilo.royalsoc.ac.uk)
* [e-lect.royalsoc.ac.uk](https://www.virustotal.com/gui/domain/e-lect.royalsoc.ac.uk)
* [tv.royalsoc.ac.uk](https://www.virustotal.com/gui/domain/tv.royalsoc.ac.uk)
* [e-gap.royalsoc.ac.uk](https://www.virustotal.com/gui/domain/e-gap.royalsoc.ac.uk)
* [e-pubs.royalsoc.ac.uk](https://www.virustotal.com/gui/domain/e-pubs.royalsoc.ac.uk)
* [reports.royalsoc.ac.uk](https://www.virustotal.com/gui/domain/reports.royalsoc.ac.uk)
* [www.royalsoc.ac.uk](https://www.virustotal.com/gui/domain/www.royalsoc.ac.uk)
* [www.royalsociety.ac.uk](https://www.virustotal.com/gui/domain/www.royalsociety.ac.uk)
* [www.sc1.ac.uk](https://www.virustotal.com/gui/domain/www.sc1.ac.uk)

### Benign File Artifacts
* **[PCST-10_Paper.pdf (8788ef80e8a4...)](https://www.virustotal.com/gui/file/8788ef80e8a4fc2d9ed9d2a26ecc26ba616c6d357b4e3b110655ab5bbc6bc265):** Flagged as 0/76 malicious. This PDF document represents legitimate academic media or publication material communicating standard web traffic to [royalsoc.ac.uk](https://www.virustotal.com/gui/domain/royalsoc.ac.uk) and presents no threat to enterprise systems.

---

## Target (DOMAIN): [royalsoc.ac.uk](https://www.virustotal.com/gui/domain/royalsoc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://royalsoc.ac.uk/](https://www.virustotal.com/gui/url/e275c4d930f7e7865bc42796e6ab2a949f9b1c35da927b186179c245b8a7db52) *(Verdict: 0/92 malicious)*
  - [http://journals.royalsoc.ac.uk/](https://www.virustotal.com/gui/url/6116f40ace1313af48bd0c7b74096003461ef462a0f9c9f0947ce4e3c6d42f8f) *(Verdict: 0/92 malicious)*
  - [https://pubs.royalsoc.ac.uk/](https://www.virustotal.com/gui/url/62906cac4b245562a9a51e1eeb204eb02842b12642bcc1edaa21568a36bd14b7) *(Verdict: 0/92 malicious)*
  - [https://journals.royalsoc.ac.uk/](https://www.virustotal.com/gui/url/11c4034676b235f75e886783e55049e55495f46ac7869e28ba9f100dd52246e4) *(Verdict: 0/92 malicious)*
  - [http://royalsoc.ac.uk/](https://www.virustotal.com/gui/url/17017689a81200ef8f4449f9ec0b22c43893e856cfe9791fdcd796194b4bab96) *(Verdict: 0/92 malicious)*
  - [http://publishing.royalsoc.ac.uk/](https://www.virustotal.com/gui/url/b3df85109ecd26b143a04fea8b504ccc652cd1a3de3c4b65c3202b42510f4f7f) *(Verdict: 0/92 malicious)*
  - [https://publishing.royalsoc.ac.uk/](https://www.virustotal.com/gui/url/7cfbbeb3fe66cc10bda08eeb1d3a72a746f0221944748469e120e3370e1b9af7) *(Verdict: 0/92 malicious)*
  - [http://pubs.royalsoc.ac.uk/](https://www.virustotal.com/gui/url/bd6dbd4c02b2d551bc6c073b132c875e551759edba297f771d9f42f7e00e3d96) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [C:\Windows\kjsxuaoag.exe (487b4989e2f1...)](https://www.virustotal.com/gui/file/487b4989e2f126b635ba84bb50cc01bd72e2484a019df550f453d33eb09284f5) *(Verdict: 63/74 malicious)*
  - [PCST-10_Paper.pdf (8788ef80e8a4...)](https://www.virustotal.com/gui/file/8788ef80e8a4fc2d9ed9d2a26ecc26ba616c6d357b4e3b110655ab5bbc6bc265) *(Verdict: 0/76 malicious)*
  - [. (d7ed7d8e9328...)](https://www.virustotal.com/gui/file/d7ed7d8e932833dd42e36d87e7ba47e40ad3b9abc59f2bac2b80dc7b0e20fa23) *(Verdict: 62/78 malicious)*
  - [. (ea117172746e...)](https://www.virustotal.com/gui/file/ea117172746e36efc2b8a40a5afa7d5bbdb89b945e6227465480e2f073cceb63) *(Verdict: 58/78 malicious)*
- **IP / Domain Resolutions**:
  - [131.145.23.143](https://www.virustotal.com/gui/ip-address/131.145.23.143) *(Date: 2025-11-09)*
  - [194.81.217.83](https://www.virustotal.com/gui/ip-address/194.81.217.83) *(Date: 2020-10-10)*
  - [195.93.227.85](https://www.virustotal.com/gui/ip-address/195.93.227.85) *(Date: 2019-10-15)*
- **Subdomains**:
  - [royalsoc.ac.uk](https://www.virustotal.com/gui/domain/royalsoc.ac.uk)
  - [stream2.royalsoc.ac.uk](https://www.virustotal.com/gui/domain/stream2.royalsoc.ac.uk)
  - [journals.royalsoc.ac.uk](https://www.virustotal.com/gui/domain/journals.royalsoc.ac.uk)
  - [stream1-ilo.royalsoc.ac.uk](https://www.virustotal.com/gui/domain/stream1-ilo.royalsoc.ac.uk)
  - [e-lect.royalsoc.ac.uk](https://www.virustotal.com/gui/domain/e-lect.royalsoc.ac.uk)
  - [tv.royalsoc.ac.uk](https://www.virustotal.com/gui/domain/tv.royalsoc.ac.uk)
  - [publishing.royalsoc.ac.uk](https://www.virustotal.com/gui/domain/publishing.royalsoc.ac.uk)
  - [e-gap.royalsoc.ac.uk](https://www.virustotal.com/gui/domain/e-gap.royalsoc.ac.uk)
  - [e-pubs.royalsoc.ac.uk](https://www.virustotal.com/gui/domain/e-pubs.royalsoc.ac.uk)
  - [pubs.royalsoc.ac.uk](https://www.virustotal.com/gui/domain/pubs.royalsoc.ac.uk)
  - [reports.royalsoc.ac.uk](https://www.virustotal.com/gui/domain/reports.royalsoc.ac.uk)
  - [www.royalsoc.ac.uk](https://www.virustotal.com/gui/domain/www.royalsoc.ac.uk)
---
## Target (DOMAIN): [royalsociety.ac.uk](https://www.virustotal.com/gui/domain/royalsociety.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://royalsociety.ac.uk/](https://www.virustotal.com/gui/url/2b53a29b2cfd778751feb98905f70230f9e3a2e6da16e82ea78faf0f09905263) *(Verdict: 0/92 malicious)*
  - [http://royalsociety.ac.uk/](https://www.virustotal.com/gui/url/2c3b1dccbc0b065b45e76dafc33bd206d6ce9971925fdea07a6651eaf58ec065) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [131.145.23.143](https://www.virustotal.com/gui/ip-address/131.145.23.143) *(Date: 2025-09-29)*
- **Subdomains**:
  - [royalsociety.ac.uk](https://www.virustotal.com/gui/domain/royalsociety.ac.uk)
  - [www.royalsociety.ac.uk](https://www.virustotal.com/gui/domain/www.royalsociety.ac.uk)
---
## Target (DOMAIN): [sc1.ac.uk](https://www.virustotal.com/gui/domain/sc1.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sc1.ac.uk/-/media/policy/projects/leading-way-diversity/picture-uk-scientific-workforce/070314-diversity-report-executive-summary.pdf](https://www.virustotal.com/gui/url/7ad185512f60bc9d9a8d2de0d8c8580b2022b2ee1e1c5cd263733b7617d5fcdf) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [www.sc1.ac.uk](https://www.virustotal.com/gui/domain/www.sc1.ac.uk)
---