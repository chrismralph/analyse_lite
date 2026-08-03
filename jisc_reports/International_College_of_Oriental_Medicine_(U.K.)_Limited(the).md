# GTI Analysis Report
Generated on: 2026-07-31 13:11:45


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence analysis of the target domain [orientalmed.ac.uk](https://www.virustotal.com/gui/domain/orientalmed.ac.uk) based on aggregated data from VirusTotal / Google Threat Intelligence (GTI).

The overall assessment verdict for [orientalmed.ac.uk](https://www.virustotal.com/gui/domain/orientalmed.ac.uk) is **UNDETECTED** with a threat severity rating of **NONE**. Out of 91 security vendors evaluated, zero (0/91) flagged the primary domain as malicious or suspicious. Analysis of associated infrastructure reveals that the domain is tied to an academic/institutional provider (International College of Oriental Medicine) utilizing standard web hosting and Content Delivery Network (CDN) services provided by Cloudflare. 

Historically, the domain resolved to standalone IP infrastructure, such as [185.26.149.20](https://www.virustotal.com/gui/ip-address/185.26.149.20) in 2014 and [91.197.230.196](https://www.virustotal.com/gui/ip-address/91.197.230.196) in 2019, before transitioning behind Cloudflare reverse proxy IPs like [104.27.172.232](https://www.virustotal.com/gui/ip-address/104.27.172.232), [104.27.173.232](https://www.virustotal.com/gui/ip-address/104.27.173.232), [172.67.162.212](https://www.virustotal.com/gui/ip-address/172.67.162.212), and [104.21.82.195](https://www.virustotal.com/gui/ip-address/104.21.82.195). Across all evaluated endpoints, subdomains, and associated web URLs, no malicious indicators, malware delivery mechanisms, or active command-and-control (C2) signatures were detected.

---

## II. Threat Actors and Campaigns

Based on the provided threat intelligence dataset, **no specific Threat Actors or cyberespionage/cybercrime Campaigns** are currently linked to [orientalmed.ac.uk](https://www.virustotal.com/gui/domain/orientalmed.ac.uk). 

Key analysis observations regarding threat actor activity:
- **No Attribution to Known Advanced Persistent Threats (APTs)**: Neither GTI telemetry nor security vendor scans attribute any historical or current infrastructure associated with [orientalmed.ac.uk](https://www.virustotal.com/gui/domain/orientalmed.ac.uk) to identified threat groups.
- **Absence of Malicious Exploitation**: Associated URLs and subdomains show no evidence of watering-hole attacks, credential harvesting landing pages, or malicious redirection scripts commonly deployed in targeted academic sector campaigns.
- **Benign Operational Footprint**: Infrastructure layout reflects standard administrative services (e.g., mail, cPanel, calendar sync) without malicious overlap or hosting co-tenancy risks.

---

## III. Actionable Summary

Although no active threats were identified in this evaluation, maintaining robust hygiene across public-facing institutional web assets and administrative endpoints is critical to preventing opportunistic targeting.

### Recommended Remediation & Hardening Steps
1. **Administrative Access Security**: Enforce Multi-Factor Authentication (MFA) and IP restriction policies on sensitive access interfaces such as [cpanel.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/cpanel.orientalmed.ac.uk), [webmail.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/webmail.orientalmed.ac.uk), and [remote.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/remote.orientalmed.ac.uk).
2. **CDN & Web Application Firewall (WAF)**: Maintain active Cloudflare proxying across all public subdomains to obfuscate origin server IP addresses and protect against volumetric DDoS and application-layer attacks.
3. **Attack Surface Reduction**: Regularly audit subdomains such as [webdisk.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/webdisk.orientalmed.ac.uk) and legacy/event subdomains such as [icom2023.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/icom2023.orientalmed.ac.uk) to ensure obsolete services are decommissioned.

### YARA Rule Syntax
Below is a proactive detection rule designed for threat hunting across web servers to identify unauthorized web shell deployment or webshell script execution attempts targeting web management portals:

```yara
rule WebShell_Generic_PHP_Execution_Hunting {
    meta:
        description = "Proactive detection rule for generic PHP web shells on hosting servers"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $php_tag = "<?php" ascii wide
        $s1 = "passthru(" ascii wide
        $s2 = "shell_exec(" ascii wide
        $s3 = "system(" ascii wide
        $s4 = "eval(base64_decode(" ascii wide
        $s5 = "proc_open(" ascii wide
    condition:
        $php_tag at 0 and 2 of ($s*)
}
```

### Network Blocklist Candidates
- **Domains / Hostnames**: *None.* All subdomains associated with [orientalmed.ac.uk](https://www.virustotal.com/gui/domain/orientalmed.ac.uk) are clean and verified as legitimate infrastructure. Blocking them is **not recommended** as it would cause self-inflicted operational denial of service.
- **IP Addresses**: *None.* The resolved IP addresses—including Cloudflare shared proxies [104.21.82.195](https://www.virustotal.com/gui/ip-address/104.21.82.195) and [172.67.162.212](https://www.virustotal.com/gui/ip-address/172.67.162.212)—are non-malicious shared resources. Blocking these IP addresses would risk disrupting legitimate third-party web traffic.

---

## IV. Key Threats Identified

A rigorous analysis of all files, URLs, and network entities was conducted. Threats are categorized by severity below:

### Critical Severity Threats
*No items identified.*

### High Severity Threats
*No items identified.*

### Medium Severity Threats
*No items identified.*

### Low Severity Threats / Exposure Vectors
While no direct malware or malicious payloads were identified in the dataset, the public domain name system (DNS) footprint reveals multiple exposed management endpoints that could represent potential attack vectors if left unmonitored:
- **Remote Access Services**: Domain endpoints such as [remote.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/remote.orientalmed.ac.uk) and [webdisk.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/webdisk.orientalmed.ac.uk) present potential exposure vectors for brute-force attacks or credential stuffing.
- **Web Control Panels**: The presence of exposed management utilities like [cpanel.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/cpanel.orientalmed.ac.uk) makes service endpoints targets for automated vulnerability scanning.

---

## V. Undetected/Benign Observations

All sampled endpoints and underlying infrastructure associated with [orientalmed.ac.uk](https://www.virustotal.com/gui/domain/orientalmed.ac.uk) returned benign results (0 positive detections across all security engine evaluations).

### Analyzed Associated Web Resources (0 Verdict Malicious)
The following URLs were evaluated and confirmed benign, representing standard academic content, organizational profiles, course listings, and public web pages:
- [https://orientalmed.ac.uk/](https://www.virustotal.com/gui/url/0b40fad7d907f11a3812e00818fbf66e8360ce9cee3c75478d64e901602fa12e) *(Verdict: 0/92 malicious)*
- [http://orientalmed.ac.uk/](https://www.virustotal.com/gui/url/e77e761e2e3e349db887b361af06db5b38d298ab6da6bc0ff1f71e36402339ef) *(Verdict: 0/92 malicious)*
- [https://orientalmed.ac.uk/chinese-face-reading](https://www.virustotal.com/gui/url/f3907b10acb3cd6a1b043a870fee8ab3c9cec5c33a18d23891e9925fbadd2bec) *(Verdict: 0/92 malicious)*
- [https://orientalmed.ac.uk/college/staff/](https://www.virustotal.com/gui/url/8a06c389e3201dc65fe3a58642d16082174cf8d34782ddcdcd1b453dfffcae58) *(Verdict: 0/92 malicious)*
- [https://orientalmed.ac.uk/college/history/](https://www.virustotal.com/gui/url/738a37aa8f1fb57d801f0559f606f581858af4c4f778db01a37b37ad85ff474a) *(Verdict: 0/90 malicious)*
- [https://orientalmed.ac.uk/a-beautiful-new-print-of-the-neijing-tu/](https://www.virustotal.com/gui/url/006220a6d8ec0459fccca88980be03aae1444d94e908828e8ee7e8f19da5df49) *(Verdict: 0/90 malicious)*
- [https://orientalmed.ac.uk/the-five-personality-types-by-galit-hughes/](https://www.virustotal.com/gui/url/211fb7d4725b360516f6996f73fe97d08ea8c64603dce06d18b6da5ec9069062) *(Verdict: 0/90 malicious)*
- [https://orientalmed.ac.uk/icomclinic/2020/05/12/tom-ings/](https://www.virustotal.com/gui/url/49d50b74b3f1cf6c427e638b2fb89d5eb6c8d5e70d221b3fc7b78bdc35a62610) *(Verdict: 0/90 malicious)*
- [https://orientalmed.ac.uk/icomclinic](https://www.virustotal.com/gui/url/1180d1b9dae203bcdeab178bec460bf1c558c2bd437e4dc0556e5a324dd78500) *(Verdict: 0/93 malicious)*
- [https://orientalmed.ac.uk/icomclinic/tag/micro-needle-therapy/](https://www.virustotal.com/gui/url/9a8499908b7634184699c92b92bad8fdb9519d75b47a43ba0de743eb458d23fb) *(Verdict: 0/88 malicious)*
- [https://orientalmed.ac.uk/icomclinic/2020/05/11/sarah-major/](https://www.virustotal.com/gui/url/0fc306b69567e50d324e97590c896340ee0bd2111345b6f543dd041e552dbb07) *(Verdict: 0/88 malicious)*
- [https://orientalmed.ac.uk/product/interpreting-the-zangfu-%E8%87%9F%E8%85%91-organs-of-chinese-medicine-3-spleen-and-fu-organs-14-6-2020/](https://www.virustotal.com/gui/url/37254a0a57a45e67a51fd15d751e9eb06197cffd969b4d33d16bb41c983bffca) *(Verdict: 0/79 malicious)*

### Observed Infrastructure Subdomains
The subdomains map strictly to standard organizational software utilities (cPanel hosting stack, email, autodiscover protocols, library access, and client bookings):
- Main Web & Portal Services: [www.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/www.orientalmed.ac.uk), [bookings.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/bookings.orientalmed.ac.uk), [mylibrary.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/mylibrary.orientalmed.ac.uk), [icom2023.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/icom2023.orientalmed.ac.uk)
- Messaging & Client Autoconfiguration: [mail.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/mail.orientalmed.ac.uk), [webmail.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/webmail.orientalmed.ac.uk), [autoconfig.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.orientalmed.ac.uk), [autodiscover.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.orientalmed.ac.uk)
- Server & cPanel Control Features: [cpanel.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/cpanel.orientalmed.ac.uk), [cpcontacts.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.orientalmed.ac.uk), [cpcalendars.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.orientalmed.ac.uk), [webdisk.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/webdisk.orientalmed.ac.uk), [remote.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/remote.orientalmed.ac.uk)

### Historical IP Resolution Summary
- **Cloudflare Proxy IPs (Active/Recent)**: [104.21.82.195](https://www.virustotal.com/gui/ip-address/104.21.82.195) (2021), [172.67.162.212](https://www.virustotal.com/gui/ip-address/172.67.162.212) (2020), [104.27.172.232](https://www.virustotal.com/gui/ip-address/104.27.172.232) (2019), [104.27.173.232](https://www.virustotal.com/gui/ip-address/104.27.173.232) (2019)
- **Legacy Hosting Origin IPs**: [91.197.230.196](https://www.virustotal.com/gui/ip-address/91.197.230.196) (2019), [185.26.149.20](https://www.virustotal.com/gui/ip-address/185.26.149.20) (2014)

---

## Target (DOMAIN): [orientalmed.ac.uk](https://www.virustotal.com/gui/domain/orientalmed.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://orientalmed.ac.uk/chinese-face-reading](https://www.virustotal.com/gui/url/f3907b10acb3cd6a1b043a870fee8ab3c9cec5c33a18d23891e9925fbadd2bec) *(Verdict: 0/92 malicious)*
  - [http://orientalmed.ac.uk/](https://www.virustotal.com/gui/url/e77e761e2e3e349db887b361af06db5b38d298ab6da6bc0ff1f71e36402339ef) *(Verdict: 0/92 malicious)*
  - [https://orientalmed.ac.uk/](https://www.virustotal.com/gui/url/0b40fad7d907f11a3812e00818fbf66e8360ce9cee3c75478d64e901602fa12e) *(Verdict: 0/92 malicious)*
  - [https://orientalmed.ac.uk/college/staff/](https://www.virustotal.com/gui/url/8a06c389e3201dc65fe3a58642d16082174cf8d34782ddcdcd1b453dfffcae58) *(Verdict: 0/92 malicious)*
  - [https://orientalmed.ac.uk/college/history/](https://www.virustotal.com/gui/url/738a37aa8f1fb57d801f0559f606f581858af4c4f778db01a37b37ad85ff474a) *(Verdict: 0/90 malicious)*
  - [https://orientalmed.ac.uk/a-beautiful-new-print-of-the-neijing-tu/](https://www.virustotal.com/gui/url/006220a6d8ec0459fccca88980be03aae1444d94e908828e8ee7e8f19da5df49) *(Verdict: 0/90 malicious)*
  - [https://orientalmed.ac.uk/the-five-personality-types-by-galit-hughes/](https://www.virustotal.com/gui/url/211fb7d4725b360516f6996f73fe97d08ea8c64603dce06d18b6da5ec9069062) *(Verdict: 0/90 malicious)*
  - [https://orientalmed.ac.uk/icomclinic/2020/05/12/tom-ings/](https://www.virustotal.com/gui/url/49d50b74b3f1cf6c427e638b2fb89d5eb6c8d5e70d221b3fc7b78bdc35a62610) *(Verdict: 0/90 malicious)*
  - [https://orientalmed.ac.uk/icomclinic](https://www.virustotal.com/gui/url/1180d1b9dae203bcdeab178bec460bf1c558c2bd437e4dc0556e5a324dd78500) *(Verdict: 0/93 malicious)*
  - [https://orientalmed.ac.uk/icomclinic/tag/micro-needle-therapy/](https://www.virustotal.com/gui/url/9a8499908b7634184699c92b92bad8fdb9519d75b47a43ba0de743eb458d23fb) *(Verdict: 0/88 malicious)*
  - [https://orientalmed.ac.uk/icomclinic/2020/05/11/sarah-major/](https://www.virustotal.com/gui/url/0fc306b69567e50d324e97590c896340ee0bd2111345b6f543dd041e552dbb07) *(Verdict: 0/88 malicious)*
  - [https://orientalmed.ac.uk/product/interpreting-the-zangfu-%E8%87%9F%E8%85%91-organs-of-chinese-medicine-3-spleen-and-fu-organs-14-6-2020/](https://www.virustotal.com/gui/url/37254a0a57a45e67a51fd15d751e9eb06197cffd969b4d33d16bb41c983bffca) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.82.195](https://www.virustotal.com/gui/ip-address/104.21.82.195) *(Date: 2021-03-14)*
  - [172.67.162.212](https://www.virustotal.com/gui/ip-address/172.67.162.212) *(Date: 2020-07-29)*
  - [104.27.172.232](https://www.virustotal.com/gui/ip-address/104.27.172.232) *(Date: 2019-10-19)*
  - [104.27.173.232](https://www.virustotal.com/gui/ip-address/104.27.173.232) *(Date: 2019-10-19)*
  - [91.197.230.196](https://www.virustotal.com/gui/ip-address/91.197.230.196) *(Date: 2019-09-24)*
  - [185.26.149.20](https://www.virustotal.com/gui/ip-address/185.26.149.20) *(Date: 2014-09-17)*
- **Subdomains**:
  - [autoconfig.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.orientalmed.ac.uk)
  - [bookings.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/bookings.orientalmed.ac.uk)
  - [icom2023.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/icom2023.orientalmed.ac.uk)
  - [orientalmed.ac.uk](https://www.virustotal.com/gui/domain/orientalmed.ac.uk)
  - [autodiscover.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.orientalmed.ac.uk)
  - [cpanel.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/cpanel.orientalmed.ac.uk)
  - [mail.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/mail.orientalmed.ac.uk)
  - [mylibrary.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/mylibrary.orientalmed.ac.uk)
  - [remote.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/remote.orientalmed.ac.uk)
  - [webmail.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/webmail.orientalmed.ac.uk)
  - [www.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/www.orientalmed.ac.uk)
  - [cpcontacts.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.orientalmed.ac.uk)
  - [cpcalendars.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.orientalmed.ac.uk)
  - [webdisk.orientalmed.ac.uk](https://www.virustotal.com/gui/domain/webdisk.orientalmed.ac.uk)
---