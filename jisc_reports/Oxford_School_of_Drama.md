# GTI Analysis Report
Generated on: 2026-07-31 13:26:58


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `oxforddrama.ac.uk`

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence evaluation of the domain [oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/oxforddrama.ac.uk) based on telemetry aggregated from Google Threat Intelligence (GTI) / VirusTotal as of July 31, 2026. 

The primary verdict for [oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/oxforddrama.ac.uk) is **UNDETECTED** (0/91 security vendors flagging malicious activity), assigning the target an overall risk severity assessment of **NONE**. Comprehensive analysis across related communicating infrastructure, domain resolution histories, and public endpoints reveals no direct indicators of malicious compromise, active malware hosting, or Command and Control (C2) operations.

However, operational risk analysis reveals that the target domain exposes several operational service subdomains—including administrative, remote management, and staging environments such as [ssh.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/ssh.oxforddrama.ac.uk), [ftp.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/ftp.oxforddrama.ac.uk), and [staging.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/staging.oxforddrama.ac.uk). Furthermore, historical DNS resolutions show IP shifting over time, moving across [88.208.252.222](https://www.virustotal.com/gui/ip-address/88.208.252.222) (2014), [78.109.167.146](https://www.virustotal.com/gui/ip-address/78.109.167.146) (2019), [185.199.220.56](https://www.virustotal.com/gui/ip-address/185.199.220.56) (2023), and most recently [77.72.2.110](https://www.virustotal.com/gui/ip-address/77.72.2.110) (2025). While benign, these exposed endpoints present an expanded attack surface that requires proactive hygiene and continuous monitoring to mitigate potential future compromise or subdomain takeovers.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry, **no Threat Actors or tracked Campaigns** have been observed targeting, abusing, or associated with [oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/oxforddrama.ac.uk). 

### Strategic Intelligence Analysis
Academic and institutional `.ac.uk` domains are frequently sought after by cybercriminals and Advanced Persistent Threat (APT) groups for:
1. **Phishing & Reputation Abuse:** Utilizing legitimate domain authority to bypass email security gateways and host spear-phishing landing pages.
2. **Subdomain Hijacking:** Exploiting legacy or unmaintained subdomains (such as staging or development portals) to host unauthorized content or redirect users to malicious infrastructure.

While no threat actor signatures (e.g., APT28, Water Hydra, or opportunistic web-shell deployment campaigns) were linked to [oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/oxforddrama.ac.uk), continuous monitoring of administrative subdomains is recommended to prevent unauthorized access.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1. **Attack Surface Reduction & Subdomain Auditing:**
   - Review DNS records for exposed infrastructure, specifically [ssh.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/ssh.oxforddrama.ac.uk), [ftp.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/ftp.oxforddrama.ac.uk), and [staging.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/staging.oxforddrama.ac.uk). Ensure these entry points are shielded behind VPN/Zero Trust Access controls and not publicly reachable over open ports.
2. **CMS Security & Uploads Path Verification:**
   - The platform hosts WordPress asset paths such as [https://oxforddrama.ac.uk/wp-content/uploads/2024/06/SAFEGUARDING-DIGNITY-RESPECT-POLICY.pdf](https://www.virustotal.com/gui/url/4336bf9485e7be507335e1db2c40b291e599a9a13e8d0b0b6c2121a93354aa19). Restrict execution permissions (`php_flag engine off`) within the `/wp-content/uploads/` directory to prevent potential arbitrary code execution via web shell upload.
3. **Mail Gateway Hardening:**
   - Maintain strict SPF, DKIM, and DMARC enforcement across mail servers ([mail.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/mail.oxforddrama.ac.uk), [mailserver.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/mailserver.oxforddrama.ac.uk), [smtp.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/smtp.oxforddrama.ac.uk), and [webmail.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/webmail.oxforddrama.ac.uk)) to prevent domain spoofing.

---

### YARA Rule (Proactive Defensive Detection)

Because zero malicious files or payloads were detected in the telemetry, the following proactive YARA rule is provided to detect generic PHP web shells commonly uploaded to vulnerable WordPress directories (`wp-content/uploads`).

```yara
rule WebShell_Generic_PHP_WordPress_Guard {
    meta:
        description = "Detects generic PHP web shell payloads targeting WordPress uploads directories"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $php_tag = "<?php" ascii
        $func1 = "eval(base64_decode(" ascii
        $func2 = "system($_POST[" ascii
        $func3 = "shell_exec($_REQUEST[" ascii
        $func4 = "passthru($_GET[" ascii
    condition:
        $php_tag at 0 and any of ($func1, $func2, $func3, $func4)
}
```

---

### Network Blocklist Candidates

Currently, **no network infrastructure requires active blocking** as vendor evaluation verdicts are entirely clean. However, security operations teams should log and monitor connections to the host IP infrastructure for anomalous access:

- **Current IP Resolution:**
  - [77.72.2.110](https://www.virustotal.com/gui/ip-address/77.72.2.110) (Resolved 2025-03-21)
- **Historical IP Infrastructure (For Reference):**
  - [185.199.220.56](https://www.virustotal.com/gui/ip-address/185.199.220.56) (Resolved 2023-11-01)
  - [78.109.167.146](https://www.virustotal.com/gui/ip-address/78.109.167.146) (Resolved 2019-06-02)
  - [88.208.252.222](https://www.virustotal.com/gui/ip-address/88.208.252.222) (Resolved 2014-10-10)

---

## IV. Key Threats Identified

No malicious files, malware binaries, or high-severity indicators were identified in the analysis of [oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/oxforddrama.ac.uk).

| Severity Level | Threat / File Name | Hash | Analysis Details |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | None Identified | N/A | No critical-severity malicious files or payloads observed. |
| **HIGH** | None Identified | N/A | No high-severity threats detected in current GTI telemetry. |
| **MEDIUM** | None Identified | N/A | No medium-risk malware or potentially unwanted applications (PUA). |
| **LOW** | None Identified | N/A | No low-severity suspicious artifacts discovered. |

---

## V. Undetected/Benign Observations

All observed infrastructure, URLs, subdomains, and associated IP addresses returned clean verdicts across vendor engines.

### 1. Domain & Infrastructure Assessment
- **Primary Domain:** [oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/oxforddrama.ac.uk)
  - **Verdict:** 0/91 Security Vendors Flagged Malicious.
  - **Status:** UNDETECTED / BENIGN.

- **Active Subdomains Identified:**
  - [oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/oxforddrama.ac.uk)
  - [www.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/www.oxforddrama.ac.uk)
  - [ssh.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/ssh.oxforddrama.ac.uk) *(Remote Management Endpoint)*
  - [ftp.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/ftp.oxforddrama.ac.uk) *(File Transfer Endpoint)*
  - [staging.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/staging.oxforddrama.ac.uk) *(Development/Testing Endpoint)*
  - [webmail.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/webmail.oxforddrama.ac.uk) *(Mail Interface)*
  - [smtp.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/smtp.oxforddrama.ac.uk) *(Mail Transfer Endpoint)*
  - [mail.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/mail.oxforddrama.ac.uk) *(Mail Service)*
  - [mailserver.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/mailserver.oxforddrama.ac.uk) *(Mail Infrastructure)*

### 2. Communicating & Associated URLs
All scanned associated URLs returned clean detection scores (0/87 to 0/97 vendor detections):
- [https://oxforddrama.ac.uk/](https://www.virustotal.com/gui/url/a928061f862ca712a0083e3cc86482f2714dcd5a39c1f945819ed679f30af58d) (0/92)
- [http://oxforddrama.ac.uk/](https://www.virustotal.com/gui/url/4e0fb1738df4198500d5eb824d3b468576e9fb22cec4acfb2df075105593f63a) (0/92)
- [https://oxforddrama.ac.uk/?news=30](https://www.virustotal.com/gui/url/2422b8d61ab81151f2f7f5bb5d8b043f10c9c21e1aaf04719dc245d3ad212553) (0/94)
- [https://oxforddrama.ac.uk/courses/](https://www.virustotal.com/gui/url/2469010f7ffa6ae193f126f7b3170d9739d1eb6cbd2324b7b8670ddba4580568) (0/97)
- [https://oxforddrama.ac.uk/wp-content/uploads/2024/06/SAFEGUARDING-DIGNITY-RESPECT-POLICY.pdf](https://www.virustotal.com/gui/url/4336bf9485e7be507335e1db2c40b291e599a9a13e8d0b0b6c2121a93354aa19) (0/96)
- [https://oxforddrama.ac.uk/about/](https://www.virustotal.com/gui/url/787fa91f509e62e2aea1a4bd31df31c820415282ce1e097ca9a552a447c88ad5) (0/96)
- [https://oxforddrama.ac.uk/news/freddy-carter-chosen-as-one-of-deciders-11-rising-stars-to-watch-for-in-2021/](https://www.virustotal.com/gui/url/dad56630ba99d616a9e48c136bbbfe6f48bca77466c5ee96857fd67bbdf2ef49) (0/91)
- [https://oxforddrama.ac.uk/trustees/ashley-byam-2/](https://www.virustotal.com/gui/url/4ae50b85eb750f1df126450799dac339fb38d86f599ea9196ced0707c91ea938) (0/90)
- [https://oxforddrama.ac.uk/1922/2682341.html](https://www.virustotal.com/gui/url/241c068d213865718dc9193d0da8072587266cc8287561cff58241a3330045c3) (0/91)
- [https://oxforddrama.ac.uk/9211/728154.html](https://www.virustotal.com/gui/url/cf4dae628e3480292de418175ca345370bb432048e710b4edab0017f54356cb1) (0/91)
- [https://oxforddrama.ac.uk/courses/three-year-course/](https://www.virustotal.com/gui/url/74a109a46fc757ab27107d1c325b8c3b4ac9f6e5b486a99e811830ead1ce46bb) (0/91)
- [https://oxforddrama.ac.uk/audition/ashley-byam/](https://www.virustotal.com/gui/url/9ad525d976fd88a19527e49fb09a4fb13de9ce423bd469688c2774af2825dd77) (0/87)
- [https://oxforddrama.ac.uk/graduate/lizzie-annis/](https://www.virustotal.com/gui/url/f84806710c97867127bc55f256a18470eac888d7b1dcc59b62c7a52e3597adfe) (0/95)
- [https://oxforddrama.ac.uk/news/lee-boardman-is-currently-filming-i-bancroft-i-for-itv-encore/](https://www.virustotal.com/gui/url/1e8fe8516d116986a5caee83b86fe412fdccdda7416d9155cb5ef850006258f7) (0/93)
- [https://oxforddrama.ac.uk/student-stories/tanya-reynolds/](https://www.virustotal.com/gui/url/4c1def7c8c52609c10d4b50beb7eb1940c4cb4f9442d99aedcd7799d338f908f) (0/90)

### Conclusion
The target domain [oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/oxforddrama.ac.uk) shows a clean operational standing without malicious indicators. Maintaining robust access management over exposed administrative subdomains will preserve this favorable security posture.

---

## Target (DOMAIN): [oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/oxforddrama.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://oxforddrama.ac.uk/](https://www.virustotal.com/gui/url/a928061f862ca712a0083e3cc86482f2714dcd5a39c1f945819ed679f30af58d) *(Verdict: 0/92 malicious)*
  - [http://oxforddrama.ac.uk/](https://www.virustotal.com/gui/url/4e0fb1738df4198500d5eb824d3b468576e9fb22cec4acfb2df075105593f63a) *(Verdict: 0/92 malicious)*
  - [https://oxforddrama.ac.uk/?news=30](https://www.virustotal.com/gui/url/2422b8d61ab81151f2f7f5bb5d8b043f10c9c21e1aaf04719dc245d3ad212553) *(Verdict: 0/94 malicious)*
  - [https://oxforddrama.ac.uk/courses/](https://www.virustotal.com/gui/url/2469010f7ffa6ae193f126f7b3170d9739d1eb6cbd2324b7b8670ddba4580568) *(Verdict: 0/97 malicious)*
  - [https://oxforddrama.ac.uk/wp-content/uploads/2024/06/SAFEGUARDING-DIGNITY-RESPECT-POLICY.pdf](https://www.virustotal.com/gui/url/4336bf9485e7be507335e1db2c40b291e599a9a13e8d0b0b6c2121a93354aa19) *(Verdict: 0/96 malicious)*
  - [https://oxforddrama.ac.uk/about/](https://www.virustotal.com/gui/url/787fa91f509e62e2aea1a4bd31df31c820415282ce1e097ca9a552a447c88ad5) *(Verdict: 0/96 malicious)*
  - [https://oxforddrama.ac.uk/news/freddy-carter-chosen-as-one-of-deciders-11-rising-stars-to-watch-for-in-2021/](https://www.virustotal.com/gui/url/dad56630ba99d616a9e48c136bbbfe6f48bca77466c5ee96857fd67bbdf2ef49) *(Verdict: 0/91 malicious)*
  - [https://oxforddrama.ac.uk/trustees/ashley-byam-2/](https://www.virustotal.com/gui/url/4ae50b85eb750f1df126450799dac339fb38d86f599ea9196ced0707c91ea938) *(Verdict: 0/90 malicious)*
  - [https://oxforddrama.ac.uk/1922/2682341.html](https://www.virustotal.com/gui/url/241c068d213865718dc9193d0da8072587266cc8287561cff58241a3330045c3) *(Verdict: 0/91 malicious)*
  - [https://oxforddrama.ac.uk/9211/728154.html](https://www.virustotal.com/gui/url/cf4dae628e3480292de418175ca345370bb432048e710b4edab0017f54356cb1) *(Verdict: 0/91 malicious)*
  - [https://oxforddrama.ac.uk/courses/three-year-course/](https://www.virustotal.com/gui/url/74a109a46fc757ab27107d1c325b8c3b4ac9f6e5b486a99e811830ead1ce46bb) *(Verdict: 0/91 malicious)*
  - [https://oxforddrama.ac.uk/audition/ashley-byam/](https://www.virustotal.com/gui/url/9ad525d976fd88a19527e49fb09a4fb13de9ce423bd469688c2774af2825dd77) *(Verdict: 0/87 malicious)*
  - [https://oxforddrama.ac.uk/graduate/lizzie-annis/](https://www.virustotal.com/gui/url/f84806710c97867127bc55f256a18470eac888d7b1dcc59b62c7a52e3597adfe) *(Verdict: 0/95 malicious)*
  - [https://oxforddrama.ac.uk/news/lee-boardman-is-currently-filming-i-bancroft-i-for-itv-encore/](https://www.virustotal.com/gui/url/1e8fe8516d116986a5caee83b86fe412fdccdda7416d9155cb5ef850006258f7) *(Verdict: 0/93 malicious)*
  - [https://oxforddrama.ac.uk/student-stories/tanya-reynolds/](https://www.virustotal.com/gui/url/4c1def7c8c52609c10d4b50beb7eb1940c4cb4f9442d99aedcd7799d338f908f) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [77.72.2.110](https://www.virustotal.com/gui/ip-address/77.72.2.110) *(Date: 2025-03-21)*
  - [185.199.220.56](https://www.virustotal.com/gui/ip-address/185.199.220.56) *(Date: 2023-11-01)*
  - [78.109.167.146](https://www.virustotal.com/gui/ip-address/78.109.167.146) *(Date: 2019-06-02)*
  - [88.208.252.222](https://www.virustotal.com/gui/ip-address/88.208.252.222) *(Date: 2014-10-10)*
- **Subdomains**:
  - [oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/oxforddrama.ac.uk)
  - [ssh.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/ssh.oxforddrama.ac.uk)
  - [ftp.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/ftp.oxforddrama.ac.uk)
  - [staging.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/staging.oxforddrama.ac.uk)
  - [webmail.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/webmail.oxforddrama.ac.uk)
  - [smtp.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/smtp.oxforddrama.ac.uk)
  - [mail.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/mail.oxforddrama.ac.uk)
  - [mailserver.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/mailserver.oxforddrama.ac.uk)
  - [www.oxforddrama.ac.uk](https://www.virustotal.com/gui/domain/www.oxforddrama.ac.uk)
---