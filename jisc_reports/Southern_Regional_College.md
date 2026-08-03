# GTI Analysis Report
Generated on: 2026-07-31 13:35:45


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for [src.ac.uk](https://www.virustotal.com/gui/domain/src.ac.uk)

---

## I. Executive Summary

An in-depth analysis of aggregated VirusTotal and Google Threat Intelligence (GTI) data was conducted for the target domain **[src.ac.uk](https://www.virustotal.com/gui/domain/src.ac.uk)**, representing an academic domain in the United Kingdom (Southern Regional College). 

Across **91 security vendors**, the domain maintained an overall assessment verdict of **UNDETECTED** with a threat severity rating of **NONE** (0/91 malicious detections). A total of 8 associated web URLs were scanned across up to 98 security vendors, returning zero malicious detections across all endpoints.

While no active malware, malicious files, or malicious flags are associated with **[src.ac.uk](https://www.virustotal.com/gui/domain/src.ac.uk)** in the current dataset, an architectural threat surface analysis reveals several exposed external subdomains. Publicly accessible resources include remote connectivity endpoints, multi-factor authentication services, internal communication tools, and multiple non-production environments (e.g., test, staging, and penetration testing subdomains). While benign, these exposed endpoints present an expanded passive reconnaissance vector that could be targeted by adversary infrastructure, credential harvesters, or external penetration testers.

---

## II. Threat Actors and Campaigns

Based strictly on the telemetry and GTI threat intelligence dataset provided, **no Threat Actors or active Cyber Campaigns** have been associated with **[src.ac.uk](https://www.virustotal.com/gui/domain/src.ac.uk)** or its associated IP infrastructure ([94.237.57.177](https://www.virustotal.com/gui/ip-address/94.237.57.177)).

### Strategic Threat Context
Although no specific threat groups (e.g., APTs or cybercrime syndicates) are currently mapped to this infrastructure:
1. **Academic Targeting Context**: Higher and further education domains in the UK are frequent targets for credential theft, spear-phishing, and social engineering attacks aimed at gaining unauthorized access to educational management systems like *EBS OnTrack* and *Moodle*.
2. **Reconnaissance Vector**: Threat actors routinely monitor public DNS enumerations for subdomains indicating legacy software, test environments, or remote portals (such as [remote.src.ac.uk](https://www.virustotal.com/gui/domain/remote.src.ac.uk) and [mfa.src.ac.uk](https://www.virustotal.com/gui/domain/mfa.src.ac.uk)) to find paths of least resistance.

---

## III. Actionable Summary

### 1. Prioritized Remediation & Defense Steps
* **Reduce Attack Surface for Non-Production Services**: Restrict public access to test and staging domains such as [staging.src.ac.uk](https://www.virustotal.com/gui/domain/staging.src.ac.uk), [ebsontrackprospect-test.src.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-test.src.ac.uk), [ebsontrackteach-test.src.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackteach-test.src.ac.uk), [ebsontrackhub-test.src.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackhub-test.src.ac.uk), and [ebsonewebservices-test.src.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservices-test.src.ac.uk). Ensure these are placed behind internal VPNs or protected via strict IP ACLs.
* **Decommission/Protect Penetration Test Subdomains**: Secure or remove DNS records for dedicated test endpoints such as [ebsontrackteach-pen.src.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackteach-pen.src.ac.uk) and [ebsontrackhub-pen.src.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackhub-pen.src.ac.uk) when active assessments are complete.
* **Enforce MFA and Phishing Defenses**: Ensure portals reachable via [mfa.src.ac.uk](https://www.virustotal.com/gui/domain/mfa.src.ac.uk) and [remote.src.ac.uk](https://www.virustotal.com/gui/domain/remote.src.ac.uk) enforce phishing-resistant multi-factor authentication methods (FIDO2/WebAuthn).
* **Monitor Infrastructure Changes**: Audit external IP resolutions like [94.237.57.177](https://www.virustotal.com/gui/ip-address/94.237.57.177) to ensure server hardening and log monitoring are active.

### 2. Draft YARA Detection Rules
Because no malicious binaries were present in the source dataset, the following proactive YARA rules are engineered to detect potential credential harvesting phishing kits or unauthorized payloads masquerading as legitimate academic portals (such as Moodle or EBS OnTrack logins).

```yara
rule Phish_Academic_Credential_Harvesting_SRC {
    meta:
        description = "Detects phishing templates targeting educational portal logins matching SRC infrastructure patterns"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        target_domain = "src.ac.uk"
    strings:
        $sub1 = "ebsontrackhub" ascii wide nocase
        $sub2 = "moodle3.src.ac.uk" ascii wide nocase
        $sub3 = "mfa.src.ac.uk" ascii wide nocase
        $form1 = "action=\"login.php\"" ascii wide nocase
        $form2 = "type=\"password\"" ascii wide nocase
        $phish_pattern = "Sign in to your account" ascii wide nocase
    condition:
        uint16(0) == 0x213C or uint16(0) == 0x3C21 or 2 of ($sub*) and ($form1 or $form2) and $phish_pattern
}

rule Suspicious_Macro_Masquerading_Academic_Doc {
    meta:
        description = "Detects suspicious office documents referencing academic portal subdomains for lure delivery"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $doc_hdr = { D0 CF 11 E0 A1 B1 1A E1 }
        $url1 = "src.ac.uk" ascii wide nocase
        $url2 = "portals2.src.ac.uk" ascii wide nocase
        $vba_exec = "ShellExec" ascii wide nocase
        $vba_cmd = "cmd.exe /c powershell" ascii wide nocase
    condition:
        $doc_hdr at 0 and any of ($url*) and any of ($vba*)
}
```

### 3. Network Blocklist Candidates
* **Malicious IPs & Domains**: **0** candidates for active threat blocking. Neither [src.ac.uk](https://www.virustotal.com/gui/domain/src.ac.uk) nor its associated IP address [94.237.57.177](https://www.virustotal.com/gui/ip-address/94.237.57.177) display malicious behavior.
* **Monitoring List Candidates** (Include in internal network security monitoring / SIEM watchlists for anomalous egress/ingress activity):
  * Domain: [src.ac.uk](https://www.virustotal.com/gui/domain/src.ac.uk)
  * IP Address: [94.237.57.177](https://www.virustotal.com/gui/ip-address/94.237.57.177)
  * Subdomains: [remote.src.ac.uk](https://www.virustotal.com/gui/domain/remote.src.ac.uk), [mfa.src.ac.uk](https://www.virustotal.com/gui/domain/mfa.src.ac.uk), [fw1.src.ac.uk](https://www.virustotal.com/gui/domain/fw1.src.ac.uk)

---

## IV. Key Threats Identified

The provided telemetry contained zero malicious file hashes or confirmed malware samples. Threat categorization based on severity levels is detailed below:

| Severity Level | Threat Identification | Status / Details |
| :--- | :--- | :--- |
| **Critical Severity** | None Identified | No critical threats or ransomware payloads detected. |
| **High Severity** | None Identified | No malicious binary hashes or C2 interactions observed. |
| **Medium Severity** | None Identified | No adware, riskware, or PUPs reported in telemetry. |
| **Low / Informational** | Operational Exposure | Exposure of testing, staging, and penetration testing endpoints ([staging.src.ac.uk](https://www.virustotal.com/gui/domain/staging.src.ac.uk), [ebsontrackteach-pen.src.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackteach-pen.src.ac.uk)). |

---

## V. Undetected / Benign Observations

All evaluated items within the dataset were confirmed benign or undetected by threat security engines.

### 1. Main Domain & IP Resolutions
* **Target Domain**: [src.ac.uk](https://www.virustotal.com/gui/domain/src.ac.uk) (Verdict: 0/91 malicious vendors - UNDETECTED).
* **IP Resolution**: [94.237.57.177](https://www.virustotal.com/gui/ip-address/94.237.57.177) (Historical resolution observed on 2022-11-13).

### 2. Communicating & Associated URLs
All analyzed URLs returned negative verdicts across security vendors:
* [https://www.src.ac.uk/](https://www.virustotal.com/gui/url/270240b690be646ea7f89d872d99f3f643c8cd27ff2c55d6ec636843061e7e73) *(0/92 malicious)* — Primary institution website.
* [http://src.ac.uk/](https://www.virustotal.com/gui/url/9a0a134b3a88023e1819a0053eddef003c12320822afc270338c7400e497362b) *(0/92 malicious)* — HTTP web service root.
* [https://src.ac.uk/](https://www.virustotal.com/gui/url/2258696d15aa5b0708bab3def65bb0d9d221e821ba94e652f5ce8722eb0138b8) *(0/92 malicious)* — HTTPS root address.
* [http://info@src.ac.uk/](https://www.virustotal.com/gui/url/2e20e8101092d277ea473b20f60bf2a7134aeff0678786d5da4f619eb4600358) *(0/92 malicious)* — Informational/mail URL string.
* [http://finance_src@src.ac.uk/](https://www.virustotal.com/gui/url/c785c171592de81d0ee279d0e39c93e30d34c58021aa574b41e5aac5ab4fc644) *(0/98 malicious)* — Financial contact string endpoint.
* [https://ebsontrackhub.src.ac.uk/](https://www.virustotal.com/gui/url/45c9e6d8224e3cf7376e1cf1cee8a2b5a80126467aa88df7838d2ed6261b53ca) *(0/92 malicious)* — Student & staff educational management portal.
* [https://ebsontrackprospect.src.ac.uk/](https://www.virustotal.com/gui/url/68a1013eeeb43ee473f2f54bc92e0932545c07c93bb39aab150b78d5dd8d09c4) *(0/95 malicious)* — Prospective student admissions service.
* [https://portals2.src.ac.uk/](https://www.virustotal.com/gui/url/eec2c9260562fd21feb88904e27f31694dff4629f3e2eeb46bfc71dffe03f6bd) *(0/92 malicious)* — Secondary institutional portal gateway.

### 3. Subdomain Map & Functional Purpose Analysis
The subdomains identified for [src.ac.uk](https://www.virustotal.com/gui/domain/src.ac.uk) reveal key infrastructure operational categories:

* **Production Academic Services**:
  * [moodle3.src.ac.uk](https://www.virustotal.com/gui/domain/moodle3.src.ac.uk) — Virtual learning management system (Moodle).
  * [ebsontrackhub.src.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackhub.src.ac.uk) — Production student record portal.
* **Authentication, Remote Access & Infrastructure**:
  * [mfa.src.ac.uk](https://www.virustotal.com/gui/domain/mfa.src.ac.uk) — Multi-factor authentication endpoint.
  * [remote.src.ac.uk](https://www.virustotal.com/gui/domain/remote.src.ac.uk) — Remote access gateway (e.g., VPN / RDP portal).
  * [lyncdiscover.src.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.src.ac.uk) — Skype for Business / Lync autodiscover endpoint.
  * [fw1.src.ac.uk](https://www.virustotal.com/gui/domain/fw1.src.ac.uk) — Perimeter firewall endpoint interface.
  * [gz.src.ac.uk](https://www.virustotal.com/gui/domain/gz.src.ac.uk) — Ancillary web service host.
* **Development, Staging & Test Environments**:
  * [staging.src.ac.uk](https://www.virustotal.com/gui/domain/staging.src.ac.uk) — Staging web server.
  * [ebsontrackprospect-test.src.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-test.src.ac.uk) — Admissions portal test instance.
  * [ebsontrackteach-test.src.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackteach-test.src.ac.uk) — Teaching module test instance.
  * [ebsontrackhub-test.src.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackhub-test.src.ac.uk) — Management hub test instance.
  * [ebsonewebservices-test.src.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservices-test.src.ac.uk) — Web API testing instance.
* **Penetration Testing Endpoints**:
  * [ebsontrackteach-pen.src.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackteach-pen.src.ac.uk) — Designated penetration testing teaching endpoint.
  * [ebsontrackhub-pen.src.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackhub-pen.src.ac.uk) — Designated penetration testing hub endpoint.

---

## Target (DOMAIN): [src.ac.uk](https://www.virustotal.com/gui/domain/src.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.src.ac.uk/](https://www.virustotal.com/gui/url/270240b690be646ea7f89d872d99f3f643c8cd27ff2c55d6ec636843061e7e73) *(Verdict: 0/92 malicious)*
  - [http://info@src.ac.uk/](https://www.virustotal.com/gui/url/2e20e8101092d277ea473b20f60bf2a7134aeff0678786d5da4f619eb4600358) *(Verdict: 0/92 malicious)*
  - [http://src.ac.uk/](https://www.virustotal.com/gui/url/9a0a134b3a88023e1819a0053eddef003c12320822afc270338c7400e497362b) *(Verdict: 0/92 malicious)*
  - [https://ebsontrackhub.src.ac.uk/](https://www.virustotal.com/gui/url/45c9e6d8224e3cf7376e1cf1cee8a2b5a80126467aa88df7838d2ed6261b53ca) *(Verdict: 0/92 malicious)*
  - [https://portals2.src.ac.uk/](https://www.virustotal.com/gui/url/eec2c9260562fd21feb88904e27f31694dff4629f3e2eeb46bfc71dffe03f6bd) *(Verdict: 0/92 malicious)*
  - [https://src.ac.uk/](https://www.virustotal.com/gui/url/2258696d15aa5b0708bab3def65bb0d9d221e821ba94e652f5ce8722eb0138b8) *(Verdict: 0/92 malicious)*
  - [https://ebsontrackprospect.src.ac.uk/](https://www.virustotal.com/gui/url/68a1013eeeb43ee473f2f54bc92e0932545c07c93bb39aab150b78d5dd8d09c4) *(Verdict: 0/95 malicious)*
  - [http://finance_src@src.ac.uk/](https://www.virustotal.com/gui/url/c785c171592de81d0ee279d0e39c93e30d34c58021aa574b41e5aac5ab4fc644) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [94.237.57.177](https://www.virustotal.com/gui/ip-address/94.237.57.177) *(Date: 2022-11-13)*
- **Subdomains**:
  - [src.ac.uk](https://www.virustotal.com/gui/domain/src.ac.uk)
  - [ebsontrackprospect-test.src.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-test.src.ac.uk)
  - [staging.src.ac.uk](https://www.virustotal.com/gui/domain/staging.src.ac.uk)
  - [ebsontrackteach-test.src.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackteach-test.src.ac.uk)
  - [ebsontrackhub-test.src.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackhub-test.src.ac.uk)
  - [moodle3.src.ac.uk](https://www.virustotal.com/gui/domain/moodle3.src.ac.uk)
  - [ebsonewebservices-test.src.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservices-test.src.ac.uk)
  - [lyncdiscover.src.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.src.ac.uk)
  - [mfa.src.ac.uk](https://www.virustotal.com/gui/domain/mfa.src.ac.uk)
  - [ebsontrackhub.src.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackhub.src.ac.uk)
  - [fw1.src.ac.uk](https://www.virustotal.com/gui/domain/fw1.src.ac.uk)
  - [ebsontrackteach-pen.src.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackteach-pen.src.ac.uk)
  - [ebsontrackhub-pen.src.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackhub-pen.src.ac.uk)
  - [remote.src.ac.uk](https://www.virustotal.com/gui/domain/remote.src.ac.uk)
  - [gz.src.ac.uk](https://www.virustotal.com/gui/domain/gz.src.ac.uk)
---