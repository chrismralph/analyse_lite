# GTI Analysis Report
Generated on: 2026-07-31 13:31:59


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain target [spjain.ac.uk](https://www.virustotal.com/gui/domain/spjain.ac.uk). Based on aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI) queried as of July 31, 2026, the overall threat assessment verdict for the domain is **UNDETECTED** with a overall **NONE** severity rating. 

Out of 91 security vendor engines evaluated, zero (0) engines flagged [spjain.ac.uk](https://www.virustotal.com/gui/domain/spjain.ac.uk) or its associated endpoints as malicious, suspicious, or compromised. The domain represents legitimate academic infrastructure associated with S P Jain School of Global Management. Associated network artifacts, including resolving IP infrastructure ([199.60.103.28](https://www.virustotal.com/gui/ip-address/199.60.103.28)), subdomains, and communicated HTTP/HTTPS endpoints show no indicators of current compromise, command-and-control (C2) activity, or involvement in threat distribution.

---

## II. Threat Actors and Campaigns

Based on the provided dataset, **no Threat Actors or named malicious Campaigns** were identified or linked to [spjain.ac.uk](https://www.virustotal.com/gui/domain/spjain.ac.uk). 

* **Campaign Analysis**: Telemetry exhibits no activity corresponding to known watering hole operations, credential harvesting campaigns, or active threat vector distribution.
* **Actor Attribution**: Zero vendor signatures, YARA matches, or infrastructure overlaps link [spjain.ac.uk](https://www.virustotal.com/gui/domain/spjain.ac.uk) or its underlying host [199.60.103.28](https://www.virustotal.com/gui/ip-address/199.60.103.28) to tracked Advanced Persistent Threat (APT) groups or cybercrime threat groups.

While academic institutions are historically targets for credential harvesting and phishing attacks, the target domain maintains a clean security posture in current intelligence feeds.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Continuous Infrastructure Monitoring**: Maintain periodic monitoring of DNS resolutions for [spjain.ac.uk](https://www.virustotal.com/gui/domain/spjain.ac.uk) and subdomains like [application.spjain.ac.uk](https://www.virustotal.com/gui/domain/application.spjain.ac.uk) to detect unexpected IP mapping changes or rogue subdomain additions.
2. **Web Application Firewall (WAF) Baseline**: Enforce active HTTPS redirection for HTTP traffic directed at [http://spjain.ac.uk/](https://www.virustotal.com/gui/url/b9c0c8b94f1b561d4f983572b0637fa6ded49061bd896dd78e54f23459014e09) to ensure encrypted interaction with endpoints like [https://www.spjain.ac.uk/](https://www.virustotal.com/gui/url/b491bdcaf7cb3dd8a6287deb6cc5b32df76eafded4aae250032bb5d06411973b).
3. **Subdomain Hijacking Protection**: Perform auditing on subdomains such as [netgatewayldn.spjain.ac.uk](https://www.virustotal.com/gui/domain/netgatewayldn.spjain.ac.uk) to prevent dangling CNAME records.

### Draft YARA Rules

Because no malicious payload files were identified in the telemetry dataset, the following proactive hunting rule is provided to detect potential web shell uploads or suspicious PHP code injection within web server applications hosted on educational domain infrastructure:

```yara
rule Proactive_WebShell_Hunting_Generic {
    meta:
        description = "Proactive detection for potential web shell or malicious PHP script uploads"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $s1 = "eval(base64_decode(" ascii
        $s2 = "system($_POST[" ascii
        $s3 = "passthru($_REQUEST[" ascii
        $s4 = "shell_exec(" ascii
    condition:
        2 of ($s*)
}
```

### Network Monitoring & Watchlist Candidates

The following infrastructure items are currently deemed clean/benign but are recommended for baseline monitoring and inclusion in threat hunting watchlists rather than strict blocking:

* **IP Watchlist Candidate**:
  * [199.60.103.28](https://www.virustotal.com/gui/ip-address/199.60.103.28) (Host IP resolution, recorded 2024-06-29)
* **Domain Watchlist Candidates**:
  * [spjain.ac.uk](https://www.virustotal.com/gui/domain/spjain.ac.uk)
  * [www.spjain.ac.uk](https://www.virustotal.com/gui/domain/www.spjain.ac.uk)
  * [application.spjain.ac.uk](https://www.virustotal.com/gui/domain/application.spjain.ac.uk)
  * [netgatewayldn.spjain.ac.uk](https://www.virustotal.com/gui/domain/netgatewayldn.spjain.ac.uk)

---

## IV. Key Threats Identified

No malicious files, payloads, binaries, or malicious URL endpoints were identified in this telemetry dataset.

| Severity Level | Threat Description / File Hash | Vendor Detection Rate | Context / Impact |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | *None identified* | N/A | No critical files or active exploits observed. |
| **HIGH** | *None identified* | N/A | No malicious binaries or C2 beacons observed. |
| **MEDIUM** | *None identified* | N/A | No potentially unwanted applications or web shells observed. |
| **LOW** | *None identified* | N/A | No low-risk or suspicious indicators observed. |

---

## V. Undetected/Benign Observations

Analysis of benign and undetected elements within the dataset confirms stable security standing for the target ecosystem:

1. **Target Domain Evaluation**:
   * Domain: [spjain.ac.uk](https://www.virustotal.com/gui/domain/spjain.ac.uk)
   * Detection Verdict: 0/91 vendors flagged this asset.
   * Functional Role: Primary domain for institutional presence.

2. **Subdomain Infrastructure**:
   * [www.spjain.ac.uk](https://www.virustotal.com/gui/domain/www.spjain.ac.uk): Public web presence.
   * [application.spjain.ac.uk](https://www.virustotal.com/gui/domain/application.spjain.ac.uk): Academic portal/student application system.
   * [netgatewayldn.spjain.ac.uk](https://www.virustotal.com/gui/domain/netgatewayldn.spjain.ac.uk): Regional gateway host (London branch infrastructure).

3. **Communicated URLs**:
   * [https://www.spjain.ac.uk/](https://www.virustotal.com/gui/url/b491bdcaf7cb3dd8a6287deb6cc5b32df76eafded4aae250032bb5d06411973b) (0/92 malicious verdict)
   * [http://spjain.ac.uk/](https://www.virustotal.com/gui/url/b9c0c8b94f1b561d4f983572b0637fa6ded49061bd896dd78e54f23459014e09) (0/97 malicious verdict)
   * [https://application.spjain.ac.uk/](https://www.virustotal.com/gui/url/473b4bda231ebf29f7016a078fa4d57340c53d338868f3309c0746747e566043) (0/96 malicious verdict)

4. **Network Resolution**:
   * IP Address: [199.60.103.28](https://www.virustotal.com/gui/ip-address/199.60.103.28)
   * Resolution Date: 2024-06-29
   * Evaluation: Standard web hosting resolution exhibiting no malicious hosting correlations.

---

## Target (DOMAIN): [spjain.ac.uk](https://www.virustotal.com/gui/domain/spjain.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.spjain.ac.uk/](https://www.virustotal.com/gui/url/b491bdcaf7cb3dd8a6287deb6cc5b32df76eafded4aae250032bb5d06411973b) *(Verdict: 0/92 malicious)*
  - [http://spjain.ac.uk/](https://www.virustotal.com/gui/url/b9c0c8b94f1b561d4f983572b0637fa6ded49061bd896dd78e54f23459014e09) *(Verdict: 0/97 malicious)*
  - [https://application.spjain.ac.uk/](https://www.virustotal.com/gui/url/473b4bda231ebf29f7016a078fa4d57340c53d338868f3309c0746747e566043) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [199.60.103.28](https://www.virustotal.com/gui/ip-address/199.60.103.28) *(Date: 2024-06-29)*
- **Subdomains**:
  - [netgatewayldn.spjain.ac.uk](https://www.virustotal.com/gui/domain/netgatewayldn.spjain.ac.uk)
  - [application.spjain.ac.uk](https://www.virustotal.com/gui/domain/application.spjain.ac.uk)
  - [www.spjain.ac.uk](https://www.virustotal.com/gui/domain/www.spjain.ac.uk)
---