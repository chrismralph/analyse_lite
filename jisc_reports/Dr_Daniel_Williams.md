# GTI Analysis Report
Generated on: 2026-07-31 13:02:40


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

## I. Executive Summary

A comprehensive threat intelligence review was conducted on the domain target **[dwl.ac.uk](https://www.virustotal.com/gui/domain/dwl.ac.uk)** utilizing aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI). The primary domain target carries an overall security assessment verdict of **UNDETECTED** with **NONE** assigned severity, registering **0/91** malicious detections across participating security vendors.

The infrastructure footprint associated with **[dwl.ac.uk](https://www.virustotal.com/gui/domain/dwl.ac.uk)** reflects a typical academic institutional web environment (Dr. Williams's Library / UK academic domain `.ac.uk`). Analysis of related subdomains, such as **[collections.dwl.ac.uk](https://www.virustotal.com/gui/domain/collections.dwl.ac.uk)** and **[www.dwl.ac.uk](https://www.virustotal.com/gui/domain/www.dwl.ac.uk)**, alongside evaluated network communications, indicates no current indicators of compromise (IoCs), active Command and Control (C2) communications, or malicious web payload delivery. Historical resolution data links the target to IP address **[217.194.210.15](https://www.virustotal.com/gui/ip-address/217.194.210.15)**. At this juncture, the domain presents a minimal security risk profile.

---

## II. Threat Actors and Campaigns

Based on current multi-engine security scanning and threat intelligence correlations:

- **Threat Actors**: No explicit Threat Actors or Advanced Persistent Threat (APT) groups were identified or linked to **[dwl.ac.uk](https://www.virustotal.com/gui/domain/dwl.ac.uk)**, its subdomains, or the IP address **[217.194.210.15](https://www.virustotal.com/gui/ip-address/217.194.210.15)**.
- **Campaigns**: No active or historical cyber adversary campaigns (e.g., active spear-phishing, malvertising, or watering-hole attacks) have been associated with this infrastructure.

The absence of adversarial campaign indicators suggests that the infrastructure has not been compromised or weaponized for external cyber operations based on existing telemetry.

---

## III. Actionable Summary

### Prioritized Remediation & Monitoring Steps
1. **Maintain Baseline Monitoring**: Continually audit domain traffic to **[dwl.ac.uk](https://www.virustotal.com/gui/domain/dwl.ac.uk)** and subdomains **[www.dwl.ac.uk](https://www.virustotal.com/gui/domain/www.dwl.ac.uk)** and **[collections.dwl.ac.uk](https://www.virustotal.com/gui/domain/collections.dwl.ac.uk)** via Secure Web Gateway (SWG) and DNS logging to detect potential future compromise or spoofing attempts.
2. **Web Application Security**: Implement standard web application firewall (WAF) policies for PHP endpoints, specifically monitoring input parameter handling on dynamic endpoints such as `view.php` and `event.php`.
3. **Allowlist / Perimeter Configuration**: Ensure the IP address **[217.194.210.15](https://www.virustotal.com/gui/ip-address/217.194.210.15)** is correctly classified as institutional academic infrastructure rather than a threat vector.

### Draft YARA Rule Syntax
Because no malicious files were detected within the target dataset, the following YARA rule is provided as a proactive threat hunting rule designed to detect potential PHP web shells or compromised dynamic endpoints associated with web infrastructure hosting scenarios:

```yara
rule Hunt_Suspicious_PHP_WebShell_Pattern {
    meta:
        description = "Proactive hunting rule for obfuscated PHP web shell code on dynamic endpoints"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $php_opening = "<?php" ascii wide lower
        $func_eval = "eval(" ascii wide
        $func_base64 = "base64_decode(" ascii wide
        $func_system = "system(" ascii wide
        $func_passthru = "passthru(" ascii wide
        $func_shell_exec = "shell_exec(" ascii wide
    condition:
        $php_opening at 0 and
        (
            ($func_eval and $func_base64) or
            $func_system or
            $func_passthru or
            $func_shell_exec
        )
}
```

### Network Monitoring & Blocklist Candidates
*Note: The following infrastructure indicators registered zero malicious verdicts and should be monitored or added to telemetry allowlists/watchlists rather than hard perimeter blocks.*

* **Domains / Subdomains**:
  - **[dwl.ac.uk](https://www.virustotal.com/gui/domain/dwl.ac.uk)**
  - **[collections.dwl.ac.uk](https://www.virustotal.com/gui/domain/collections.dwl.ac.uk)**
  - **[www.dwl.ac.uk](https://www.virustotal.com/gui/domain/www.dwl.ac.uk)**
* **IP Addresses**:
  - **[217.194.210.15](https://www.virustotal.com/gui/ip-address/217.194.210.15)**

---

## IV. Key Threats Identified

A breakdown of evaluated artifacts categorized by severity:

### Critical Severity Threats
* *No Critical severity malicious payloads, binaries, or C2 infrastructure identified.*

### High Severity Threats
* *No High severity malicious files or dynamic URLs identified.*

### Medium / Low Severity Threats
* *No Medium or Low severity security alerts identified in the analyzed dataset.*

All evaluated samples and URLs registered a benign or undetected clean state across security vendor engines.

---

## V. Undetected / Benign Observations

The evaluated dataset consists entirely of benign or undetected infrastructure components belonging to the academic domain **[dwl.ac.uk](https://www.virustotal.com/gui/domain/dwl.ac.uk)**.

### Analyzed Subdomains
- **[dwl.ac.uk](https://www.virustotal.com/gui/domain/dwl.ac.uk)**: Root academic domain (0/91 vendor detections).
- **[collections.dwl.ac.uk](https://www.virustotal.com/gui/domain/collections.dwl.ac.uk)**: Subdomain hosted for institutional collection archives.
- **[www.dwl.ac.uk](https://www.virustotal.com/gui/domain/www.dwl.ac.uk)**: Primary web portal subdomain.

### Communicating Endpoints & Associated URLs
All observed HTTP/HTTPS URLs yielded clean scan results, typical of standard web server operations:
- **[http://dwl.ac.uk/](https://www.virustotal.com/gui/url/e8a3f99cdd5aa81ff9f6b10fab7d45d8e4d57e9cb9e3b2c4ae29219474692169)** *(Verdict: 0/93 malicious)* — Root HTTP endpoint.
- **[https://dwl.ac.uk/](https://www.virustotal.com/gui/url/0fd0b95a8b68568b409371d97ba9faabb6ae42865c4a0645cb071a45727adc20)** *(Verdict: 0/93 malicious)* — Secure HTTPS root endpoint.
- **[https://dwl.ac.uk/index.php](https://www.virustotal.com/gui/url/a39c205eba9c014a4de6bef00cc3c2f5f3fe77a61391388c122892220494f0e9)** *(Verdict: 0/98 malicious)* — Default PHP portal index.
- **[http://dwl.ac.uk/event.php?event=49](https://www.virustotal.com/gui/url/1cf334dc2bb9956bd16b9773eb12ae90b0762f261c5a311c619467b0e9b358a9)** *(Verdict: 0/96 malicious)* — Event tracking dynamic endpoint.
- **[http://dwl.ac.uk/view.php?page=296](https://www.virustotal.com/gui/url/abb1c37bf926b0ceb2dc2514cef360ab6f5a820ea8f3bbba5626ffb6c5f0e158)** *(Verdict: 0/95 malicious)* — Page rendering endpoint parameter.
- **[http://dwl.ac.uk/view.php?](https://www.virustotal.com/gui/url/52882bb6ea19de65805218293ae41283ad633b9a40373fe88ee31d3e8fbc596e)** *(Verdict: 0/88 malicious)* — Unparameterized page view endpoint.
- **[https://dwl.ac.uk/view.php?page=383](https://www.virustotal.com/gui/url/6edc8d76fefcae291accf3dcc1ceef03ba1cee375833f13101b2dd33d754a8bc)** *(Verdict: 0/93 malicious)* — Additional HTTPS dynamic content page.
- **[36c66ec16d4ace6a1f85b01f63a35f5d103fdd94d2a397b852b98129b9851482](https://www.virustotal.com/gui/url/36c66ec16d4ace6a1f85b01f63a35f5d103fdd94d2a397b852b98129b9851482)** *(Verdict: Undetected)* — Specific resource URL object.

### Infrastructure Resolutions
- **[217.194.210.15](https://www.virustotal.com/gui/ip-address/217.194.210.15)**: Recorded IP resolution dating from 2019-12-11. No suspicious hosting provider anomalies or malicious associations were observed for this IP space.

---

## Target (DOMAIN): [dwl.ac.uk](https://www.virustotal.com/gui/domain/dwl.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://dwl.ac.uk/](https://www.virustotal.com/gui/url/e8a3f99cdd5aa81ff9f6b10fab7d45d8e4d57e9cb9e3b2c4ae29219474692169) *(Verdict: 0/93 malicious)*
  - [https://dwl.ac.uk/index.php](https://www.virustotal.com/gui/url/a39c205eba9c014a4de6bef00cc3c2f5f3fe77a61391388c122892220494f0e9) *(Verdict: 0/98 malicious)*
  - [https://dwl.ac.uk/](https://www.virustotal.com/gui/url/0fd0b95a8b68568b409371d97ba9faabb6ae42865c4a0645cb071a45727adc20) *(Verdict: 0/93 malicious)*
  - [http://dwl.ac.uk/event.php?event=49](https://www.virustotal.com/gui/url/1cf334dc2bb9956bd16b9773eb12ae90b0762f261c5a311c619467b0e9b358a9) *(Verdict: 0/96 malicious)*
  - [http://dwl.ac.uk/view.php?page=296](https://www.virustotal.com/gui/url/abb1c37bf926b0ceb2dc2514cef360ab6f5a820ea8f3bbba5626ffb6c5f0e158) *(Verdict: 0/95 malicious)*
  - [36c66ec16d4ace6a1f85b01f63a35f5d103fdd94d2a397b852b98129b9851482](https://www.virustotal.com/gui/url/36c66ec16d4ace6a1f85b01f63a35f5d103fdd94d2a397b852b98129b9851482) *(Verdict: Undetected)*
  - [http://dwl.ac.uk/view.php?](https://www.virustotal.com/gui/url/52882bb6ea19de65805218293ae41283ad633b9a40373fe88ee31d3e8fbc596e) *(Verdict: 0/88 malicious)*
  - [https://dwl.ac.uk/view.php?page=383](https://www.virustotal.com/gui/url/6edc8d76fefcae291accf3dcc1ceef03ba1cee375833f13101b2dd33d754a8bc) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [217.194.210.15](https://www.virustotal.com/gui/ip-address/217.194.210.15) *(Date: 2019-12-11)*
- **Subdomains**:
  - [dwl.ac.uk](https://www.virustotal.com/gui/domain/dwl.ac.uk)
  - [collections.dwl.ac.uk](https://www.virustotal.com/gui/domain/collections.dwl.ac.uk)
  - [www.dwl.ac.uk](https://www.virustotal.com/gui/domain/www.dwl.ac.uk)
---