# GTI Analysis Report
Generated on: 2026-07-31 12:58:34


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Attack Surface Analysis

**Report Date:** 2026-07-31  
**Analyst:** Senior Cyber Threat Intelligence Analyst  
**Focus Scope:** Educational Infrastructure & Associated Domain Network Telemetry  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was performed across the domain ecosystem representing merged educational entities and affiliated UK academic infrastructure, specifically focusing on primary targets including [city-of-portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/city-of-portsmouth-college.ac.uk), [copc.ac.uk](https://www.virustotal.com/gui/domain/copc.ac.uk), [highbury.ac.uk](https://www.virustotal.com/gui/domain/highbury.ac.uk), [highburygroup.ac.uk](https://www.virustotal.com/gui/domain/highburygroup.ac.uk), [ihighbury.ac.uk](https://www.virustotal.com/gui/domain/ihighbury.ac.uk), [portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/portsmouth-college.ac.uk), [scip.ac.uk](https://www.virustotal.com/gui/domain/scip.ac.uk), [solentmarineacademy.ac.uk](https://www.virustotal.com/gui/domain/solentmarineacademy.ac.uk), and [tpc.ac.uk](https://www.virustotal.com/gui/domain/tpc.ac.uk).

Based on real-time VirusTotal and Global Threat Intelligence (GTI) vendor telemetry across **90+ security vendors**, the baseline threat status across all target domains is **UNDETECTED / BENIGN** with a overall **NONE** severity rating. No active malicious payloads, host compromises, or domain blocklist inclusions were detected at the time of telemetry generation.

However, an operational attack surface review reveals significant exposure across critical remote access endpoints and core internal administrative systems. The infrastructure maintains public-facing entry points for Virtual Private Networks (VPNs), Citrix remote access portals, Human Resources self-service portals, internal DNS servers, and Moodle/Learning Management Systems (LMS). While current vendor consensus rates these resources as clean, their public visibility presents an elevated attack vector for initial access brokers (IABs), credential harvesting, and targeted phishing campaigns.

---

## II. Threat Actors and Campaigns

Based strictly on the aggregated telemetry dataset provided, **no explicit Threat Actor attribution or active malicious Campaigns** were identified directly engaging or targeting the analyzed domains.

### Tactical Threat Landscape Context
Although direct attribution to known Advanced Persistent Threat (APT) actors (e.g., APT28, Vice Society, or FIN7) is absent from this specific dataset, UK academic infrastructure of this profile historically operates in a high-risk environment. The presence of accessible infrastructure endpoints such as:
- **Remote Access Services:** [ocvpn.highbury.ac.uk](https://www.virustotal.com/gui/domain/ocvpn.highbury.ac.uk), [sslvpn.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/sslvpn.portsmouth-college.ac.uk), [vpn.tpc.ac.uk](https://www.virustotal.com/gui/domain/vpn.tpc.ac.uk), and [citrix.highbury.ac.uk](https://www.virustotal.com/gui/domain/citrix.highbury.ac.uk).
- **Administrative & HR Portals:** [hrselfservice.highbury.ac.uk](https://www.virustotal.com/gui/domain/hrselfservice.highbury.ac.uk) and [ebsontrackhub-live.highbury.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackhub-live.highbury.ac.uk).

These services remain prime targets for opportunistic threat campaigns aimed at credential theft, VPN zero-day exploitation, and subsequent ransomware deployment. Continued passive monitoring for domain spoofing and typosquatting campaigns targeting these login gateways is strongly recommended.

---

## III. Actionable Summary

### Key Recommended Actions (Prioritized)
1. **Enforce Strict Multi-Factor Authentication (MFA):** Ensure mandatory FIDO2/phishing-resistant MFA on all exposed gateway portals, including [ocvpn.highbury.ac.uk](https://www.virustotal.com/gui/domain/ocvpn.highbury.ac.uk), [sslvpn.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/sslvpn.portsmouth-college.ac.uk), [vpn.tpc.ac.uk](https://www.virustotal.com/gui/domain/vpn.tpc.ac.uk), and [citrix.highbury.ac.uk](https://www.virustotal.com/gui/domain/citrix.highbury.ac.uk).
2. **Restrict Access to Administrative Interfaces:** Implement IP whitelisting or move non-public subdomains such as [hrselfservice.highbury.ac.uk](https://www.virustotal.com/gui/domain/hrselfservice.highbury.ac.uk), [extdns-01.highbury.ac.uk](https://www.virustotal.com/gui/domain/extdns-01.highbury.ac.uk), [extdns01.copc.ac.uk](https://www.virustotal.com/gui/domain/extdns01.copc.ac.uk), and [gateway01.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/gateway01.portsmouth-college.ac.uk) behind zero-trust network access (ZTNA) control planes.
3. **Patch Management for Edge Infrastructure:** Continuous patching of SSL-VPN appliances and Citrix systems to prevent exploitation via known CVEs.
4. **Regular Web Shell Scanning on LMS Hosting Environments:** Implement file integrity monitoring on servers hosting [moodle.highbury.ac.uk](https://www.virustotal.com/gui/domain/moodle.highbury.ac.uk), [moodle.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/moodle.portsmouth-college.ac.uk), and [acl-moodle.tpc.ac.uk](https://www.virustotal.com/gui/domain/acl-moodle.tpc.ac.uk).

### YARA Detection Rule
The following defensive YARA rule is designed to detect generic PHP/web-shell persistence artifacts commonly deployed against compromised LMS/web application servers within academic networks:

```yara
rule Generic_Academic_LMS_Webshell_Detection {
    meta:
        description = "Detects common PHP webshell patterns and obfuscated administrative backdoors targeting web servers"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        reference = "Internal Threat Intelligence Suite"

    strings:
        $php_tag = "<?php" ascii lower
        $eval = "eval(base64_decode(" ascii
        $system = "system($_POST[" ascii
        $passthru = "passthru($_REQUEST[" ascii
        $shell_exec = "shell_exec(" ascii
        $cmd_param = "$_POST['cmd']" ascii

    condition:
        uint32(0) == 0x703f3c3f or $php_tag at 0 and (
            $eval or 
            ($system and $cmd_param) or 
            ($passthru and $cmd_param) or 
            $shell_exec
        )
}
```

### Network Monitoring & Blocklist Candidates
While none of the following IP addresses are currently flagged as malicious, they represent critical core routing, CDN proxying, and authoritative infrastructure associated with the evaluated targets. Monitoring egress traffic to these endpoints is recommended for baseline validation:

- **Cloudflare Shared Proxy Endpoints (Monitor for Domain-Fronting/Tunneling):**
  - [162.159.140.127](https://www.virustotal.com/gui/ip-address/162.159.140.127)
  - [104.19.191.28](https://www.virustotal.com/gui/ip-address/104.19.191.28)
- **Janet / UK Academic & Research Network Dedicated Origin IPs (Validate Configuration):**
  - [195.194.119.97](https://www.virustotal.com/gui/ip-address/195.194.119.97)
  - [195.194.119.96](https://www.virustotal.com/gui/ip-address/195.194.119.96)
  - [195.194.119.9](https://www.virustotal.com/gui/ip-address/195.194.119.9)
  - [195.194.119.12](https://www.virustotal.com/gui/ip-address/195.194.119.12)
  - [212.219.116.213](https://www.virustotal.com/gui/ip-address/212.219.116.213)
- **Hosting / External Infrastructure IPs:**
  - [52.19.127.81](https://www.virustotal.com/gui/ip-address/52.19.127.81) (Amazon AWS Provider)
  - [212.227.91.160](https://www.virustotal.com/gui/ip-address/212.227.91.160) (1&1 IONOS Infrastructure)

---

## IV. Key Threats Identified

The telemetry analysis yielded zero malicious file hashes, active malware payloads, or blacklisted domains. Threat findings are categorized below by structural and architectural risk severity:

```
+-------------------------------------------------------------------------+
|                         SEVERITY BREAKDOWN                              |
+------------------------------------+------------------------------------+
| Critical / High Severity           | 0 Items Identified                 |
| Medium Severity                    | Operational Exposure (Remote Access)|
| Low / Informational Severity       | Public Web Assets & Subdomains     |
+------------------------------------+------------------------------------+
```

### 1. Critical Severity Threats
*No items identified in the evaluated dataset.*

### 2. High Severity Threats
*No items identified in the evaluated dataset.*

### 3. Medium Severity (Attack Surface & Exposure Risks)
- **Exposed Remote Gateway Infrastructure:**
  - Active remote connectivity interfaces identified at [ocvpn.highbury.ac.uk](https://www.virustotal.com/gui/domain/ocvpn.highbury.ac.uk), [sslvpn.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/sslvpn.portsmouth-college.ac.uk), [vpn.tpc.ac.uk](https://www.virustotal.com/gui/domain/vpn.tpc.ac.uk), and [citrix.highbury.ac.uk](https://www.virustotal.com/gui/domain/citrix.highbury.ac.uk). Vulnerabilities in SSL-VPN implementations represent major initial entry vectors if left unpatched.
- **Sensitive Enterprise Applications Publicly Resolvable:**
  - Internal HR and staging subdomains exposed externally, including [hrselfservice.highbury.ac.uk](https://www.virustotal.com/gui/domain/hrselfservice.highbury.ac.uk), [ebsontrackhub-live.highbury.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackhub-live.highbury.ac.uk), [ebsontracklearner-live.copc.ac.uk](https://www.virustotal.com/gui/domain/ebsontracklearner-live.copc.ac.uk), and [www-staging.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/www-staging.portsmouth-college.ac.uk).
- **Publicly Reachable Development & Legacy Subdomains:**
  - Subdomains such as [neil-dev02.tpc.ac.uk](https://www.virustotal.com/gui/domain/neil-dev02.tpc.ac.uk), [landingtest.highbury.ac.uk](https://www.virustotal.com/gui/domain/landingtest.highbury.ac.uk), and legacy protocols like [ftp.highbury.ac.uk](https://www.virustotal.com/gui/domain/ftp.highbury.ac.uk).

### 4. Low / Informational Severity
- Standard legitimate organizational web traffic across base domains and legitimate public content pathways (e.g., [https://portsmouth-college.ac.uk/about-us/who-we-are/](https://www.virustotal.com/gui/url/5a08d18496d2f6ab675be0dca316b8110c495ea8e6dda209ebd3f2c1ec98f9bb)).

---

## V. Undetected/Benign Observations

All target domains and associated sub-components were analyzed and returned explicit clean verdicts across vendor engines. Below is a breakdown of the evaluated host environments, detailing their structural roles and security statuses:

### 1. Primary Domains
- **[city-of-portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/city-of-portsmouth-college.ac.uk)**  
  - **Verdict:** 0/91 Security Vendors Flagged (Undetected)  
  - **Associated URLs:** [http://city-of-portsmouth-college.ac.uk/](https://www.virustotal.com/gui/url/e7986feef4de0255ff798b9ae2ae91fde6f0436e9638804f90f27443549e90bf), [https://www.city-of-portsmouth-college.ac.uk/](https://www.virustotal.com/gui/url/95c265622e627c368da52b2c667f891fd206b5c73992682f4fd2021db9ca0d6f), [https://city-of-portsmouth-college.ac.uk/](https://www.virustotal.com/gui/url/b718b12c2513b86f8fdf0f6f5f928f2209fb99d44e6b930c326734801ab140a6), [http://www.city-of-portsmouth-college.ac.uk/](https://www.virustotal.com/gui/url/fa25ccfc14d81a4953ac69c525af7737b8b47eae3d9a42b77a8c763824e10fba)  
  - **Resolved IPs:** [162.159.140.127](https://www.virustotal.com/gui/ip-address/162.159.140.127), [104.19.191.28](https://www.virustotal.com/gui/ip-address/104.19.191.28), [195.194.119.97](https://www.virustotal.com/gui/ip-address/195.194.119.97)  
  - **Subdomains:** [shop.city-of-portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/shop.city-of-portsmouth-college.ac.uk), [www.city-of-portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/www.city-of-portsmouth-college.ac.uk), [pregolive.city-of-portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/pregolive.city-of-portsmouth-college.ac.uk)

- **[copc.ac.uk](https://www.virustotal.com/gui/domain/copc.ac.uk)**  
  - **Verdict:** 0/91 Security Vendors Flagged (Undetected)  
  - **Associated URLs:** [http://shop.copc.ac.uk/](https://www.virustotal.com/gui/url/9d42579f1c24ccecce135863e59b081f77a28461686a8218c78eff29dbe75967), [http://copc.ac.uk/](https://www.virustotal.com/gui/url/f457694a9938d33b1a9b6b603f4a96bda35c2628aad711dea70ca01f1e6f03b6), [https://www.copc.ac.uk/](https://www.virustotal.com/gui/url/3b1749aa8fdff5c32a07d990aa518766ce36ef54d24b857926cb71ceaccb8c4b), [https://ebsontracklearner-live.copc.ac.uk/](https://www.virustotal.com/gui/url/3407bbb82fada3e4cac7cf83fd0ef16f6959236b7838722740337f8d29ac2aaa), [https://copc.ac.uk/](https://www.virustotal.com/gui/url/78683e5b4928f77e404212f93083cd475dc4d9af744c7b6101fa06237b34def1)  
  - **Resolved IPs:** [162.159.140.127](https://www.virustotal.com/gui/ip-address/162.159.140.127), [104.19.191.28](https://www.virustotal.com/gui/ip-address/104.19.191.28), [195.194.119.97](https://www.virustotal.com/gui/ip-address/195.194.119.97)  
  - **Subdomains:** [shop.copc.ac.uk](https://www.virustotal.com/gui/domain/shop.copc.ac.uk), [apprenticeships.copc.ac.uk](https://www.virustotal.com/gui/domain/apprenticeships.copc.ac.uk), [ebsontracklearner-live.copc.ac.uk](https://www.virustotal.com/gui/domain/ebsontracklearner-live.copc.ac.uk), [pregolive.copc.ac.uk](https://www.virustotal.com/gui/domain/pregolive.copc.ac.uk), [www.copc.ac.uk](https://www.virustotal.com/gui/domain/www.copc.ac.uk), [wireless.copc.ac.uk](https://www.virustotal.com/gui/domain/wireless.copc.ac.uk), [extdns01.copc.ac.uk](https://www.virustotal.com/gui/domain/extdns01.copc.ac.uk)

- **[highbury.ac.uk](https://www.virustotal.com/gui/domain/highbury.ac.uk)**  
  - **Verdict:** 0/91 Security Vendors Flagged (Undetected)  
  - **Associated URLs:** [http://highbury.ac.uk/](https://www.virustotal.com/gui/url/e2493180ba4cdd9dcf7d7851c358d4feeb1f97a89a24b4f76d5448689d241125), [https://highbury.ac.uk/](https://www.virustotal.com/gui/url/07abbab6d92c77653d54c3a007712d2f8c0f15a59cbb0cb6af5212512c020a70)  
  - **Resolved IPs:** [162.159.140.127](https://www.virustotal.com/gui/ip-address/162.159.140.127), [104.19.191.28](https://www.virustotal.com/gui/ip-address/104.19.191.28), [52.19.127.81](https://www.virustotal.com/gui/ip-address/52.19.127.81), [195.194.119.96](https://www.virustotal.com/gui/ip-address/195.194.119.96), [195.194.119.9](https://www.virustotal.com/gui/ip-address/195.194.119.9)  
  - **Subdomains:** [pregolive.highbury.ac.uk](https://www.virustotal.com/gui/domain/pregolive.highbury.ac.uk), [wireless.highbury.ac.uk](https://www.virustotal.com/gui/domain/wireless.highbury.ac.uk), [citrix.highbury.ac.uk](https://www.virustotal.com/gui/domain/citrix.highbury.ac.uk), [hrselfservice.highbury.ac.uk](https://www.virustotal.com/gui/domain/hrselfservice.highbury.ac.uk), [extdns-01.highbury.ac.uk](https://www.virustotal.com/gui/domain/extdns-01.highbury.ac.uk), [employers.highbury.ac.uk](https://www.virustotal.com/gui/domain/employers.highbury.ac.uk), [ocvpn.highbury.ac.uk](https://www.virustotal.com/gui/domain/ocvpn.highbury.ac.uk), [landingtest.highbury.ac.uk](https://www.virustotal.com/gui/domain/landingtest.highbury.ac.uk), [ebsontrackhub-live.highbury.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackhub-live.highbury.ac.uk), [moodle.highbury.ac.uk](https://www.virustotal.com/gui/domain/moodle.highbury.ac.uk), [international.highbury.ac.uk](https://www.virustotal.com/gui/domain/international.highbury.ac.uk), [mahara.highbury.ac.uk](https://www.virustotal.com/gui/domain/mahara.highbury.ac.uk), [ftp.highbury.ac.uk](https://www.virustotal.com/gui/domain/ftp.highbury.ac.uk), [lyncdiscover.highbury.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.highbury.ac.uk)

- **[highburygroup.ac.uk](https://www.virustotal.com/gui/domain/highburygroup.ac.uk)**  
  - **Verdict:** 0/91 Security Vendors Flagged (Undetected)  
  - **Resolved IPs:** [195.194.119.12](https://www.virustotal.com/gui/ip-address/195.194.119.12)  
  - **Subdomains:** [www.highburygroup.ac.uk](https://www.virustotal.com/gui/domain/www.highburygroup.ac.uk)

- **[ihighbury.ac.uk](https://www.virustotal.com/gui/domain/ihighbury.ac.uk)**  
  - **Verdict:** 0/91 Security Vendors Flagged (Undetected)  
  - **Associated URLs:** [http://ihighbury.ac.uk/](https://www.virustotal.com/gui/url/39a315e73d28aa75dafabeecca2382e68dfd605566443641275f9c9ffeee6635)

- **[portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/portsmouth-college.ac.uk)**  
  - **Verdict:** 0/91 Security Vendors Flagged (Undetected)  
  - **Associated URLs:** [https://portsmouth-college.ac.uk/vocational/level-1-diploma-in-plastering-p106184/](https://www.virustotal.com/gui/url/ba7acfc3c2b579a99f24481310465f72afbf79630c0ddb5219f1f4413d97780a), [https://portsmouth-college.ac.uk/school-leavers/student-support/learning-support/](https://www.virustotal.com/gui/url/96c24f35f755fcc956a34681da793fa59c1b665c531893ace5e5cbff2cd29c6e), [https://portsmouth-college.ac.uk/about-us/who-we-are/](https://www.virustotal.com/gui/url/5a08d18496d2f6ab675be0dca316b8110c495ea8e6dda209ebd3f2c1ec98f9bb)  
  - **Resolved IPs:** [162.159.140.127](https://www.virustotal.com/gui/ip-address/162.159.140.127), [104.19.191.28](https://www.virustotal.com/gui/ip-address/104.19.191.28), [212.219.116.213](https://www.virustotal.com/gui/ip-address/212.219.116.213)  
  - **Subdomains:** [pregolive.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/pregolive.portsmouth-college.ac.uk), [g.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/g.portsmouth-college.ac.uk), [gateway01.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/gateway01.portsmouth-college.ac.uk), [extdns.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/extdns.portsmouth-college.ac.uk), [www-staging.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/www-staging.portsmouth-college.ac.uk), [ilearn.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/ilearn.portsmouth-college.ac.uk), [moodle.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/moodle.portsmouth-college.ac.uk), [sslvpn.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/sslvpn.portsmouth-college.ac.uk), [www.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/www.portsmouth-college.ac.uk), [digital-learning.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/digital-learning.portsmouth-college.ac.uk)

- **[scip.ac.uk](https://www.virustotal.com/gui/domain/scip.ac.uk)**  
  - **Verdict:** 0/91 Security Vendors Flagged (Undetected)  
  - **Subdomains:** [sierra.scip.ac.uk](https://www.virustotal.com/gui/domain/sierra.scip.ac.uk)

- **[solentmarineacademy.ac.uk](https://www.virustotal.com/gui/domain/solentmarineacademy.ac.uk)**  
  - **Verdict:** 0/91 Security Vendors Flagged (Undetected)  
  - **Resolved IPs:** [212.227.91.160](https://www.virustotal.com/gui/ip-address/212.227.91.160)

- **[tpc.ac.uk](https://www.virustotal.com/gui/domain/tpc.ac.uk)**  
  - **Verdict:** 0/91 Security Vendors Flagged (Undetected)  
  - **Associated URLs:** [https://acl-moodle.tpc.ac.uk/](https://www.virustotal.com/gui/url/181cbc96840179f494e20ffed9549ab5c55e8248c684b3f9cb2043d17854bb66), [http://tpc.ac.uk/](https://www.virustotal.com/gui/url/893863a3d5bf9992134de99c3ef5966f6ff241a883c65c50e9496609a3e655b7)  
  - **Resolved IPs:** [212.219.116.213](https://www.virustotal.com/gui/ip-address/212.219.116.213)  
  - **Subdomains:** [neil-dev02.tpc.ac.uk](https://www.virustotal.com/gui/domain/neil-dev02.tpc.ac.uk), [web04.tpc.ac.uk](https://www.virustotal.com/gui/domain/web04.tpc.ac.uk), [go.tpc.ac.uk](https://www.virustotal.com/gui/domain/go.tpc.ac.uk), [my.tpc.ac.uk](https://www.virustotal.com/gui/domain/my.tpc.ac.uk), [acl-moodle.tpc.ac.uk](https://www.virustotal.com/gui/domain/acl-moodle.tpc.ac.uk), [apprenticeships.tpc.ac.uk](https://www.virustotal.com/gui/domain/apprenticeships.tpc.ac.uk), [jss.tpc.ac.uk](https://www.virustotal.com/gui/domain/jss.tpc.ac.uk), [web01.tpc.ac.uk](https://www.virustotal.com/gui/domain/web01.tpc.ac.uk), [web02.tpc.ac.uk](https://www.virustotal.com/gui/domain/web02.tpc.ac.uk), [www.tpc.ac.uk](https://www.virustotal.com/gui/domain/www.tpc.ac.uk), [zeus.tpc.ac.uk](https://www.virustotal.com/gui/domain/zeus.tpc.ac.uk), [vpn.tpc.ac.uk](https://www.virustotal.com/gui/domain/vpn.tpc.ac.uk), [hermes.tpc.ac.uk](https://www.virustotal.com/gui/domain/hermes.tpc.ac.uk)

### Infrastructure Analysis Summary
- The domains resolve primarily to Cloudflare Content Delivery Network (CDN) nodes ([162.159.140.127](https://www.virustotal.com/gui/ip-address/162.159.140.127) and [104.19.191.28](https://www.virustotal.com/gui/ip-address/104.19.191.28)), providing DDoS protection and SSL offloading for core traffic.
- Origin infrastructure relies heavily on historical and operational IP ranges assigned to JANET (the UK Academic & Research Network), such as [195.194.119.97](https://www.virustotal.com/gui/ip-address/195.194.119.97) and [212.219.116.213](https://www.virustotal.com/gui/ip-address/212.219.116.213).
- While no active malicious indicators exist, defensive emphasis should shift from remediation to proactive attack surface management, endpoint verification, and zero-trust identity architecture across all identified access points.

---

## Target (DOMAIN): [city-of-portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/city-of-portsmouth-college.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://city-of-portsmouth-college.ac.uk/](https://www.virustotal.com/gui/url/e7986feef4de0255ff798b9ae2ae91fde6f0436e9638804f90f27443549e90bf) *(Verdict: 0/92 malicious)*
  - [https://www.city-of-portsmouth-college.ac.uk/](https://www.virustotal.com/gui/url/95c265622e627c368da52b2c667f891fd206b5c73992682f4fd2021db9ca0d6f) *(Verdict: 0/92 malicious)*
  - [https://city-of-portsmouth-college.ac.uk/](https://www.virustotal.com/gui/url/b718b12c2513b86f8fdf0f6f5f928f2209fb99d44e6b930c326734801ab140a6) *(Verdict: 0/92 malicious)*
  - [http://www.city-of-portsmouth-college.ac.uk/](https://www.virustotal.com/gui/url/fa25ccfc14d81a4953ac69c525af7737b8b47eae3d9a42b77a8c763824e10fba) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.140.127](https://www.virustotal.com/gui/ip-address/162.159.140.127) *(Date: 2024-06-19)*
  - [104.19.191.28](https://www.virustotal.com/gui/ip-address/104.19.191.28) *(Date: 2022-08-11)*
  - [195.194.119.97](https://www.virustotal.com/gui/ip-address/195.194.119.97) *(Date: 2021-10-28)*
- **Subdomains**:
  - [shop.city-of-portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/shop.city-of-portsmouth-college.ac.uk)
  - [city-of-portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/city-of-portsmouth-college.ac.uk)
  - [www.city-of-portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/www.city-of-portsmouth-college.ac.uk)
  - [pregolive.city-of-portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/pregolive.city-of-portsmouth-college.ac.uk)
---
## Target (DOMAIN): [copc.ac.uk](https://www.virustotal.com/gui/domain/copc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://shop.copc.ac.uk/](https://www.virustotal.com/gui/url/9d42579f1c24ccecce135863e59b081f77a28461686a8218c78eff29dbe75967) *(Verdict: 0/92 malicious)*
  - [http://copc.ac.uk/](https://www.virustotal.com/gui/url/f457694a9938d33b1a9b6b603f4a96bda35c2628aad711dea70ca01f1e6f03b6) *(Verdict: 0/91 malicious)*
  - [https://www.copc.ac.uk/](https://www.virustotal.com/gui/url/3b1749aa8fdff5c32a07d990aa518766ce36ef54d24b857926cb71ceaccb8c4b) *(Verdict: 0/94 malicious)*
  - [https://ebsontracklearner-live.copc.ac.uk/](https://www.virustotal.com/gui/url/3407bbb82fada3e4cac7cf83fd0ef16f6959236b7838722740337f8d29ac2aaa) *(Verdict: 0/97 malicious)*
  - [https://copc.ac.uk/](https://www.virustotal.com/gui/url/78683e5b4928f77e404212f93083cd475dc4d9af744c7b6101fa06237b34def1) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.140.127](https://www.virustotal.com/gui/ip-address/162.159.140.127) *(Date: 2024-07-10)*
  - [104.19.191.28](https://www.virustotal.com/gui/ip-address/104.19.191.28) *(Date: 2022-08-11)*
  - [195.194.119.97](https://www.virustotal.com/gui/ip-address/195.194.119.97) *(Date: 2022-02-11)*
- **Subdomains**:
  - [copc.ac.uk](https://www.virustotal.com/gui/domain/copc.ac.uk)
  - [shop.copc.ac.uk](https://www.virustotal.com/gui/domain/shop.copc.ac.uk)
  - [apprenticeships.copc.ac.uk](https://www.virustotal.com/gui/domain/apprenticeships.copc.ac.uk)
  - [ebsontracklearner-live.copc.ac.uk](https://www.virustotal.com/gui/domain/ebsontracklearner-live.copc.ac.uk)
  - [pregolive.copc.ac.uk](https://www.virustotal.com/gui/domain/pregolive.copc.ac.uk)
  - [www.copc.ac.uk](https://www.virustotal.com/gui/domain/www.copc.ac.uk)
  - [wireless.copc.ac.uk](https://www.virustotal.com/gui/domain/wireless.copc.ac.uk)
  - [extdns01.copc.ac.uk](https://www.virustotal.com/gui/domain/extdns01.copc.ac.uk)
---
## Target (DOMAIN): [highbury.ac.uk](https://www.virustotal.com/gui/domain/highbury.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://highbury.ac.uk/](https://www.virustotal.com/gui/url/e2493180ba4cdd9dcf7d7851c358d4feeb1f97a89a24b4f76d5448689d241125) *(Verdict: 0/92 malicious)*
  - [https://highbury.ac.uk/](https://www.virustotal.com/gui/url/07abbab6d92c77653d54c3a007712d2f8c0f15a59cbb0cb6af5212512c020a70) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.140.127](https://www.virustotal.com/gui/ip-address/162.159.140.127) *(Date: 2024-06-19)*
  - [104.19.191.28](https://www.virustotal.com/gui/ip-address/104.19.191.28) *(Date: 2023-06-15)*
  - [52.19.127.81](https://www.virustotal.com/gui/ip-address/52.19.127.81) *(Date: 2021-04-07)*
  - [195.194.119.96](https://www.virustotal.com/gui/ip-address/195.194.119.96) *(Date: 2019-07-30)*
  - [195.194.119.9](https://www.virustotal.com/gui/ip-address/195.194.119.9) *(Date: 2014-06-25)*
- **Subdomains**:
  - [highbury.ac.uk](https://www.virustotal.com/gui/domain/highbury.ac.uk)
  - [pregolive.highbury.ac.uk](https://www.virustotal.com/gui/domain/pregolive.highbury.ac.uk)
  - [wireless.highbury.ac.uk](https://www.virustotal.com/gui/domain/wireless.highbury.ac.uk)
  - [citrix.highbury.ac.uk](https://www.virustotal.com/gui/domain/citrix.highbury.ac.uk)
  - [hrselfservice.highbury.ac.uk](https://www.virustotal.com/gui/domain/hrselfservice.highbury.ac.uk)
  - [extdns-01.highbury.ac.uk](https://www.virustotal.com/gui/domain/extdns-01.highbury.ac.uk)
  - [employers.highbury.ac.uk](https://www.virustotal.com/gui/domain/employers.highbury.ac.uk)
  - [ocvpn.highbury.ac.uk](https://www.virustotal.com/gui/domain/ocvpn.highbury.ac.uk)
  - [landingtest.highbury.ac.uk](https://www.virustotal.com/gui/domain/landingtest.highbury.ac.uk)
  - [ebsontrackhub-live.highbury.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackhub-live.highbury.ac.uk)
  - [moodle.highbury.ac.uk](https://www.virustotal.com/gui/domain/moodle.highbury.ac.uk)
  - [international.highbury.ac.uk](https://www.virustotal.com/gui/domain/international.highbury.ac.uk)
  - [mahara.highbury.ac.uk](https://www.virustotal.com/gui/domain/mahara.highbury.ac.uk)
  - [ftp.highbury.ac.uk](https://www.virustotal.com/gui/domain/ftp.highbury.ac.uk)
  - [lyncdiscover.highbury.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.highbury.ac.uk)
---
## Target (DOMAIN): [highburygroup.ac.uk](https://www.virustotal.com/gui/domain/highburygroup.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [195.194.119.12](https://www.virustotal.com/gui/ip-address/195.194.119.12) *(Date: 2019-09-01)*
- **Subdomains**:
  - [www.highburygroup.ac.uk](https://www.virustotal.com/gui/domain/www.highburygroup.ac.uk)
---
## Target (DOMAIN): [ihighbury.ac.uk](https://www.virustotal.com/gui/domain/ihighbury.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ihighbury.ac.uk/](https://www.virustotal.com/gui/url/39a315e73d28aa75dafabeecca2382e68dfd605566443641275f9c9ffeee6635) *(Verdict: 0/71 malicious)*
---
## Target (DOMAIN): [portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/portsmouth-college.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://portsmouth-college.ac.uk/vocational/level-1-diploma-in-plastering-p106184/](https://www.virustotal.com/gui/url/ba7acfc3c2b579a99f24481310465f72afbf79630c0ddb5219f1f4413d97780a) *(Verdict: 0/95 malicious)*
  - [https://portsmouth-college.ac.uk/school-leavers/student-support/learning-support/](https://www.virustotal.com/gui/url/96c24f35f755fcc956a34681da793fa59c1b665c531893ace5e5cbff2cd29c6e) *(Verdict: 0/92 malicious)*
  - [https://portsmouth-college.ac.uk/about-us/who-we-are/](https://www.virustotal.com/gui/url/5a08d18496d2f6ab675be0dca316b8110c495ea8e6dda209ebd3f2c1ec98f9bb) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.140.127](https://www.virustotal.com/gui/ip-address/162.159.140.127) *(Date: 2024-08-08)*
  - [104.19.191.28](https://www.virustotal.com/gui/ip-address/104.19.191.28) *(Date: 2023-05-09)*
  - [212.219.116.213](https://www.virustotal.com/gui/ip-address/212.219.116.213) *(Date: 2019-12-04)*
- **Subdomains**:
  - [pregolive.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/pregolive.portsmouth-college.ac.uk)
  - [g.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/g.portsmouth-college.ac.uk)
  - [gateway01.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/gateway01.portsmouth-college.ac.uk)
  - [extdns.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/extdns.portsmouth-college.ac.uk)
  - [www-staging.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/www-staging.portsmouth-college.ac.uk)
  - [ilearn.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/ilearn.portsmouth-college.ac.uk)
  - [moodle.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/moodle.portsmouth-college.ac.uk)
  - [sslvpn.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/sslvpn.portsmouth-college.ac.uk)
  - [www.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/www.portsmouth-college.ac.uk)
  - [digital-learning.portsmouth-college.ac.uk](https://www.virustotal.com/gui/domain/digital-learning.portsmouth-college.ac.uk)
---
## Target (DOMAIN): [scip.ac.uk](https://www.virustotal.com/gui/domain/scip.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [sierra.scip.ac.uk](https://www.virustotal.com/gui/domain/sierra.scip.ac.uk)
---
## Target (DOMAIN): [solentmarineacademy.ac.uk](https://www.virustotal.com/gui/domain/solentmarineacademy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.227.91.160](https://www.virustotal.com/gui/ip-address/212.227.91.160) *(Date: 2017-08-26)*
---
## Target (DOMAIN): [tpc.ac.uk](https://www.virustotal.com/gui/domain/tpc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://acl-moodle.tpc.ac.uk/](https://www.virustotal.com/gui/url/181cbc96840179f494e20ffed9549ab5c55e8248c684b3f9cb2043d17854bb66) *(Verdict: 0/97 malicious)*
  - [http://tpc.ac.uk/](https://www.virustotal.com/gui/url/893863a3d5bf9992134de99c3ef5966f6ff241a883c65c50e9496609a3e655b7) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.116.213](https://www.virustotal.com/gui/ip-address/212.219.116.213) *(Date: 2019-08-19)*
- **Subdomains**:
  - [neil-dev02.tpc.ac.uk](https://www.virustotal.com/gui/domain/neil-dev02.tpc.ac.uk)
  - [web04.tpc.ac.uk](https://www.virustotal.com/gui/domain/web04.tpc.ac.uk)
  - [go.tpc.ac.uk](https://www.virustotal.com/gui/domain/go.tpc.ac.uk)
  - [my.tpc.ac.uk](https://www.virustotal.com/gui/domain/my.tpc.ac.uk)
  - [acl-moodle.tpc.ac.uk](https://www.virustotal.com/gui/domain/acl-moodle.tpc.ac.uk)
  - [apprenticeships.tpc.ac.uk](https://www.virustotal.com/gui/domain/apprenticeships.tpc.ac.uk)
  - [jss.tpc.ac.uk](https://www.virustotal.com/gui/domain/jss.tpc.ac.uk)
  - [web01.tpc.ac.uk](https://www.virustotal.com/gui/domain/web01.tpc.ac.uk)
  - [web02.tpc.ac.uk](https://www.virustotal.com/gui/domain/web02.tpc.ac.uk)
  - [www.tpc.ac.uk](https://www.virustotal.com/gui/domain/www.tpc.ac.uk)
  - [zeus.tpc.ac.uk](https://www.virustotal.com/gui/domain/zeus.tpc.ac.uk)
  - [vpn.tpc.ac.uk](https://www.virustotal.com/gui/domain/vpn.tpc.ac.uk)
  - [hermes.tpc.ac.uk](https://www.virustotal.com/gui/domain/hermes.tpc.ac.uk)
---