# GTI Analysis Report
Generated on: 2026-07-31 13:29:52


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Attack Surface Analysis

**Target Domain:** [rosemount.ac.uk](https://www.virustotal.com/gui/domain/rosemount.ac.uk)  
**Date of Assessment:** July 31, 2026  
**Assessment Status:** UNDETECTED (0/91 Security Vendor Detections)  
**Overall Threat Severity:** NONE / INFORMATIONAL (Attack Surface Exposure Risk)

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted for the domain [rosemount.ac.uk](https://www.virustotal.com/gui/domain/rosemount.ac.uk). Across 91 security vendors monitored via VirusTotal/GTI, zero security vendors flagged the domain as malicious, yielding a verdict of **UNDETECTED** and a severity rating of **NONE**. 

The aggregated dataset reveals a legitimate academic/educational web infrastructure hosting standard public service pages (e.g., childcare, training, family support, job postings). However, passive reconnaissance of associated subdomains and historical IP resolutions reveals an extensive mail and remote access infrastructure—including Zimbra webmail ([zimbra.rosemount.ac.uk](https://www.virustotal.com/gui/domain/zimbra.rosemount.ac.uk)), Barracuda security appliances ([barracuda.rosemount.ac.uk](https://www.virustotal.com/gui/domain/barracuda.rosemount.ac.uk)), authenticated SMTP services ([smtpauth.rosemount.ac.uk](https://www.virustotal.com/gui/domain/smtpauth.rosemount.ac.uk)), and legacy FTP services ([ftp.rosemount.ac.uk](https://www.virustotal.com/gui/domain/ftp.rosemount.ac.uk)).

While no active malware samples, command-and-control (C2) operations, or phishing campaigns directly originate from this infrastructure according to current vendor signatures, the exposed mail endpoints present a moderate passive attack surface that warrants defensive monitoring and hardening.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, **no explicit Threat Actors** (such as Advanced Persistent Threat groups or ransomware operators) are attributed to or linked with [rosemount.ac.uk](https://www.virustotal.com/gui/domain/rosemount.ac.uk) in the provided intelligence feeds. 

### Campaign Analysis
There are **no active malicious campaigns** associated with this domain. Historical URL telemetry demonstrates standard HTTP/HTTPS traffic targeting public informational web directories, with zero vendor detections across all tested resources.

### Attack Surface & Vulnerability Context
Although no threat actor activity is directly observed, academic infrastructure containing platforms such as Zimbra ([zimbra.rosemount.ac.uk](https://www.virustotal.com/gui/domain/zimbra.rosemount.ac.uk)) and Barracuda Email Security Gateways ([barracuda.rosemount.ac.uk](https://www.virustotal.com/gui/domain/barracuda.rosemount.ac.uk)) are frequently targeted by threat actors (e.g., threat actors abusing unpatched Zimbra vulnerabilities or exploiting public-facing FTP servers like [ftp.rosemount.ac.uk](https://www.virustotal.com/gui/domain/ftp.rosemount.ac.uk)). Continuous vulnerability scanning and patch management must be enforced across these exposed subdomains.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1. **Service Audit and Exposure Reduction:**
   - Review public access to legacy protocol services such as [ftp.rosemount.ac.uk](https://www.virustotal.com/gui/domain/ftp.rosemount.ac.uk). Ensure FTP endpoints enforce TLS (FTPS) or migrate entirely to modern SFTP behind strict access control lists (ACLs).
   - Audit webmail and authentication subdomains including [zimbra.rosemount.ac.uk](https://www.virustotal.com/gui/domain/zimbra.rosemount.ac.uk) and [smtpauth.rosemount.ac.uk](https://www.virustotal.com/gui/domain/smtpauth.rosemount.ac.uk) to ensure Multi-Factor Authentication (MFA) is strictly enforced for all user accounts.

2. **Patch Management & Appliance Security:**
   - Validate firmware and software patch levels on security gateways like [barracuda.rosemount.ac.uk](https://www.virustotal.com/gui/domain/barracuda.rosemount.ac.uk) and webmail portals like [zimbra.rosemount.ac.uk](https://www.virustotal.com/gui/domain/zimbra.rosemount.ac.uk) to mitigate known remote code execution (RCE) and authentication bypass vulnerabilities.

3. **Email Security Alignment:**
   - Audit SPF, DKIM, and DMARC policies for all email-related subdomains, such as [mail01.rosemount.ac.uk](https://www.virustotal.com/gui/domain/mail01.rosemount.ac.uk), [mail3.rosemount.ac.uk](https://www.virustotal.com/gui/domain/mail3.rosemount.ac.uk), [mail8.rosemount.ac.uk](https://www.virustotal.com/gui/domain/mail8.rosemount.ac.uk), [mailer.rosemount.ac.uk](https://www.virustotal.com/gui/domain/mailer.rosemount.ac.uk), [vmail.rosemount.ac.uk](https://www.virustotal.com/gui/domain/vmail.rosemount.ac.uk), [hermes.rosemount.ac.uk](https://www.virustotal.com/gui/domain/hermes.rosemount.ac.uk), and [spam.rosemount.ac.uk](https://www.virustotal.com/gui/domain/spam.rosemount.ac.uk), to prevent spoofing and domain misuse.

### Draft YARA Rule
The following YARA rule can be deployed within email gateways, web proxies, and Endpoint Detection and Response (EDR) solutions to detect potential brand impersonation, phishing artifacts, or unauthorized reference to the organizational infrastructure:

```yara
rule Detect_Rosemount_Infrastructure_References {
    meta:
        description = "Detects references to Rosemount domain and email infrastructure in suspicious files or web content"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        reference = "GTI Attack Surface Audit"
    strings:
        $domain = "rosemount.ac.uk" ascii wide nocase
        $sub_zimbra = "zimbra.rosemount.ac.uk" ascii wide nocase
        $sub_smtp = "smtpauth.rosemount.ac.uk" ascii wide nocase
        $sub_barracuda = "barracuda.rosemount.ac.uk" ascii wide nocase
        $sub_ftp = "ftp.rosemount.ac.uk" ascii wide nocase
    condition:
        $domain and 1 of ($sub_*)
}
```

### Network Monitoring & Blocklist Candidates
*Note: Because no domain or IP address in the current dataset has been convicted of malicious activity by security vendors, these IPs and domains are provided as **monitoring candidates** for network telemetry rather than immediate blocking.*

#### Domain Infrastructure Candidates
- [rosemount.ac.uk](https://www.virustotal.com/gui/domain/rosemount.ac.uk)
- [smtpauth.rosemount.ac.uk](https://www.virustotal.com/gui/domain/smtpauth.rosemount.ac.uk)
- [mail3.rosemount.ac.uk](https://www.virustotal.com/gui/domain/mail3.rosemount.ac.uk)
- [spam.rosemount.ac.uk](https://www.virustotal.com/gui/domain/spam.rosemount.ac.uk)
- [mailer.rosemount.ac.uk](https://www.virustotal.com/gui/domain/mailer.rosemount.ac.uk)
- [hermes.rosemount.ac.uk](https://www.virustotal.com/gui/domain/hermes.rosemount.ac.uk)
- [mail01.rosemount.ac.uk](https://www.virustotal.com/gui/domain/mail01.rosemount.ac.uk)
- [barracuda.rosemount.ac.uk](https://www.virustotal.com/gui/domain/barracuda.rosemount.ac.uk)
- [server2.rosemount.ac.uk](https://www.virustotal.com/gui/domain/server2.rosemount.ac.uk)
- [zimbra.rosemount.ac.uk](https://www.virustotal.com/gui/domain/zimbra.rosemount.ac.uk)
- [ftp.rosemount.ac.uk](https://www.virustotal.com/gui/domain/ftp.rosemount.ac.uk)
- [server1.rosemount.ac.uk](https://www.virustotal.com/gui/domain/server1.rosemount.ac.uk)
- [mail8.rosemount.ac.uk](https://www.virustotal.com/gui/domain/mail8.rosemount.ac.uk)
- [vmail.rosemount.ac.uk](https://www.virustotal.com/gui/domain/vmail.rosemount.ac.uk)
- [ns2.rosemount.ac.uk](https://www.virustotal.com/gui/domain/ns2.rosemount.ac.uk)

#### IP Address Resolutions
- [185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186)
- [185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171)
- [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107)
- [192.0.78.24](https://www.virustotal.com/gui/ip-address/192.0.78.24)
- [192.0.78.25](https://www.virustotal.com/gui/ip-address/192.0.78.25)

---

## IV. Key Threats Identified

### Malicious File Analysis
- **Critical Severity:** None identified.
- **High Severity:** None identified.
- **Medium Severity:** None identified.
- **Low Severity:** None identified.

*Explicit Finding:* No standalone malicious binaries, executable files, or infected payload hashes were detected in the dataset associated with [rosemount.ac.uk](https://www.virustotal.com/gui/domain/rosemount.ac.uk).

### Infrastructure Exposure Threats (Informational Risk)
Although no file-based threats exist, the public availability of key subdomains presents operational vectors that require threat monitoring:

1. **Collaboration & Webmail Portals:**
   - Subdomain: [zimbra.rosemount.ac.uk](https://www.virustotal.com/gui/domain/zimbra.rosemount.ac.uk)
   - Risk: Webmail systems are common targets for credential harvesting, brute-force attacks, and spear-phishing campaigns.

2. **Email Gateway & Security Appliance:**
   - Subdomain: [barracuda.rosemount.ac.uk](https://www.virustotal.com/gui/domain/barracuda.rosemount.ac.uk)
   - Risk: Publicly facing administrative or service interfaces for security appliances require strict access management to prevent exploitation.

3. **Authenticated Relay & File Transfer:**
   - Subdomains: [smtpauth.rosemount.ac.uk](https://www.virustotal.com/gui/domain/smtpauth.rosemount.ac.uk), [ftp.rosemount.ac.uk](https://www.virustotal.com/gui/domain/ftp.rosemount.ac.uk)
   - Risk: Unencrypted or weakly authenticated file transfer/mail transmission endpoints can lead to credential theft or relay abuse.

---

## V. Undetected/Benign Observations

Analysis of all associated web resources indicates legitimate benign operations. All monitored URLs yielded a 0 detection score across vendors:

### Analyzed Web Endpoints & URLs
- [http://www.rosemount.ac.uk/](https://www.virustotal.com/gui/url/01898ec56f9d0e20f41f82f80275c781dbc748434ae12061ce3aa34d1975219e) (0/97 malicious) – Standard HTTP web entrance.
- [e332a2588fc9e49e566e49bdc9476539db90c81d395b0e5a5137b5867699f413](https://www.virustotal.com/gui/url/e332a2588fc9e49e566e49bdc9476539db90c81d395b0e5a5137b5867699f413) (Undetected) – Clean URL resource object.
- [https://rosemount.ac.uk/](https://www.virustotal.com/gui/url/c808480b68aa741f820624292055d0f2879544f0190c3f6a1e5a016909715de4) (0/88 malicious) – Main HTTPS portal.
- [https://rosemount.ac.uk/training/](https://www.virustotal.com/gui/url/97dd6129345a646d27f9700032f9c0e70cbb4ae185436ef0db3d91b7e9cc90f9) (0/93 malicious) – Institutional training page.
- [https://rosemount.ac.uk/childcare/](https://www.virustotal.com/gui/url/cc1ac7b5523c9d73b765b0c9a4b4958eec4a368e1feeea70b806955f67f71b9c) (0/93 malicious) – Community childcare services page.
- [https://rosemount.ac.uk/family-support/young-parents-project/](https://www.virustotal.com/gui/url/449e45bc1d075c7228774a46f18eb2455ac26f7365171c9173c2b6e5daed94d6) (0/90 malicious) – Family support project web path.
- [https://rosemount.ac.uk/contact-us/](https://www.virustotal.com/gui/url/a41dfeb68bf1b495cd35d1c616dfc4491db08cc77e9e03bc1a2d8f04634d4c48) (0/89 malicious) – Organization contact page.
- [https://rosemount.ac.uk/news/jobs/](https://www.virustotal.com/gui/url/b856a8af35a04c459cd67c2d5aa8422c0e0f058eda09ff3f8dde68038ce014c3) (0/87 malicious) – Employment opportunities directory.
- [http://rosemount.ac.uk/](https://www.virustotal.com/gui/url/924e257ccf864b50b28019c5708afa07f4fbb275908b2c2e49158b00114c66c4) (0/71 malicious) – Root HTTP path.

### Historical IP Address Resolutions
The domain resolves to hosting infrastructure including:
- Cloud/WAF/Web Hosting IPs: [185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186), [185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171), and [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107) (recorded 2022-10-12).
- Legacy Resolutions: [192.0.78.24](https://www.virustotal.com/gui/ip-address/192.0.78.24) and [192.0.78.25](https://www.virustotal.com/gui/ip-address/192.0.78.25) (recorded 2019-11-27).

### Operational Infrastructure Subdomains
The subdomains [server1.rosemount.ac.uk](https://www.virustotal.com/gui/domain/server1.rosemount.ac.uk), [server2.rosemount.ac.uk](https://www.virustotal.com/gui/domain/server2.rosemount.ac.uk), and [ns2.rosemount.ac.uk](https://www.virustotal.com/gui/domain/ns2.rosemount.ac.uk) represent standard internal server designations and secondary domain name server (DNS) delegation infrastructure. No malicious behavior or reputation anomalies are observed across any of these nodes.

---

## Target (DOMAIN): [rosemount.ac.uk](https://www.virustotal.com/gui/domain/rosemount.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.rosemount.ac.uk/](https://www.virustotal.com/gui/url/01898ec56f9d0e20f41f82f80275c781dbc748434ae12061ce3aa34d1975219e) *(Verdict: 0/97 malicious)*
  - [e332a2588fc9e49e566e49bdc9476539db90c81d395b0e5a5137b5867699f413](https://www.virustotal.com/gui/url/e332a2588fc9e49e566e49bdc9476539db90c81d395b0e5a5137b5867699f413) *(Verdict: Undetected)*
  - [https://rosemount.ac.uk/](https://www.virustotal.com/gui/url/c808480b68aa741f820624292055d0f2879544f0190c3f6a1e5a016909715de4) *(Verdict: 0/88 malicious)*
  - [https://rosemount.ac.uk/training/](https://www.virustotal.com/gui/url/97dd6129345a646d27f9700032f9c0e70cbb4ae185436ef0db3d91b7e9cc90f9) *(Verdict: 0/93 malicious)*
  - [https://rosemount.ac.uk/childcare/](https://www.virustotal.com/gui/url/cc1ac7b5523c9d73b765b0c9a4b4958eec4a368e1feeea70b806955f67f71b9c) *(Verdict: 0/93 malicious)*
  - [https://rosemount.ac.uk/family-support/young-parents-project/](https://www.virustotal.com/gui/url/449e45bc1d075c7228774a46f18eb2455ac26f7365171c9173c2b6e5daed94d6) *(Verdict: 0/90 malicious)*
  - [https://rosemount.ac.uk/contact-us/](https://www.virustotal.com/gui/url/a41dfeb68bf1b495cd35d1c616dfc4491db08cc77e9e03bc1a2d8f04634d4c48) *(Verdict: 0/89 malicious)*
  - [https://rosemount.ac.uk/news/jobs/](https://www.virustotal.com/gui/url/b856a8af35a04c459cd67c2d5aa8422c0e0f058eda09ff3f8dde68038ce014c3) *(Verdict: 0/87 malicious)*
  - [http://rosemount.ac.uk/](https://www.virustotal.com/gui/url/924e257ccf864b50b28019c5708afa07f4fbb275908b2c2e49158b00114c66c4) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186) *(Date: 2022-10-12)*
  - [185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171) *(Date: 2022-10-12)*
  - [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107) *(Date: 2022-10-12)*
  - [192.0.78.24](https://www.virustotal.com/gui/ip-address/192.0.78.24) *(Date: 2019-11-27)*
  - [192.0.78.25](https://www.virustotal.com/gui/ip-address/192.0.78.25) *(Date: 2019-11-27)*
- **Subdomains**:
  - [rosemount.ac.uk](https://www.virustotal.com/gui/domain/rosemount.ac.uk)
  - [smtpauth.rosemount.ac.uk](https://www.virustotal.com/gui/domain/smtpauth.rosemount.ac.uk)
  - [mail3.rosemount.ac.uk](https://www.virustotal.com/gui/domain/mail3.rosemount.ac.uk)
  - [spam.rosemount.ac.uk](https://www.virustotal.com/gui/domain/spam.rosemount.ac.uk)
  - [mailer.rosemount.ac.uk](https://www.virustotal.com/gui/domain/mailer.rosemount.ac.uk)
  - [hermes.rosemount.ac.uk](https://www.virustotal.com/gui/domain/hermes.rosemount.ac.uk)
  - [mail01.rosemount.ac.uk](https://www.virustotal.com/gui/domain/mail01.rosemount.ac.uk)
  - [barracuda.rosemount.ac.uk](https://www.virustotal.com/gui/domain/barracuda.rosemount.ac.uk)
  - [server2.rosemount.ac.uk](https://www.virustotal.com/gui/domain/server2.rosemount.ac.uk)
  - [zimbra.rosemount.ac.uk](https://www.virustotal.com/gui/domain/zimbra.rosemount.ac.uk)
  - [ftp.rosemount.ac.uk](https://www.virustotal.com/gui/domain/ftp.rosemount.ac.uk)
  - [server1.rosemount.ac.uk](https://www.virustotal.com/gui/domain/server1.rosemount.ac.uk)
  - [mail8.rosemount.ac.uk](https://www.virustotal.com/gui/domain/mail8.rosemount.ac.uk)
  - [vmail.rosemount.ac.uk](https://www.virustotal.com/gui/domain/vmail.rosemount.ac.uk)
  - [ns2.rosemount.ac.uk](https://www.virustotal.com/gui/domain/ns2.rosemount.ac.uk)
---