# GTI Analysis Report
Generated on: 2026-07-31 12:58:22


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

This Executive Risk Report presents an in-depth threat intelligence evaluation focused on the domain infrastructure of **[citylit.ac.uk](https://www.virustotal.com/gui/domain/citylit.ac.uk)** based on aggregated VirusTotal/GTI threat data collected on July 31, 2026. 

The evaluation indicates a **CLEAN / UNDETECTED** security posture with a **NONE** overall risk verdict (0/91 security vendors flagged the target domain). A comprehensive inspection of associated web endpoints, subdomains, and historical DNS resolution records revealed no malicious activities, active compromises, or active threat campaigns targeting or originating from this infrastructure. 

Key infrastructure characteristics observed include:
* **Web Services & Reachability**: All associated web endpoints—including core HTTP/HTTPS entry points, communication redirectors, and mail gateways—have zero vendor detections across evaluated security solutions.
* **Hosting Infrastructure**: Modern IP resolutions indicate the domain relies on high-availability content delivery network (CDN) services (Fastly IP range `151.101.x.x`), while historical resolutions reflect legacy enterprise infrastructure hosting.
* **Attack Surface Overview**: Subdomain enumeration reveals standard educational and enterprise infrastructure components, including administrative gateways, staging environments (e.g., Magento/cloud staging), identity federation systems, and remote access endpoints.

While no immediate threats were identified, the exposed attack surface (particularly remote access VPNs, staging environments, and legacy IP associations) warrants proactive monitoring and hygiene controls.

---

## II. Threat Actors and Campaigns

Based on current GTI analysis and threat landscape telemetry:

* **Identified Threat Actors**: **None**. There are no threat actor attribution flags, known APT footprints, or malware family signatures linked to [citylit.ac.uk](https://www.virustotal.com/gui/domain/citylit.ac.uk) or its sub-infrastructure.
* **Active Campaigns**: **None**. No malicious campaigns, phishing operations, or C2 orchestration activities were detected in connection with any of the analyzed endpoints, subdomains, or IP addresses.

Although no threat actors are actively associated with this dataset, organizational infrastructure features subdomains such as [runcornvpn.citylit.ac.uk](https://www.virustotal.com/gui/domain/runcornvpn.citylit.ac.uk) and [gatekeeper.citylit.ac.uk](https://www.virustotal.com/gui/domain/gatekeeper.citylit.ac.uk) which frequently serve as reconnaissance targets for initial access brokers (IABs). Continuous surveillance is recommended.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Attack Surface Reduction & Exposure Assessment**:
   * Inspect exposure on public staging domains such as [mcstaging2.citylit.ac.uk](https://www.virustotal.com/gui/domain/mcstaging2.citylit.ac.uk) and [mcstaging3.citylit.ac.uk](https://www.virustotal.com/gui/domain/mcstaging3.citylit.ac.uk). Staging environments should be kept behind strict IP access control lists (ACLs) or authentication barriers to prevent unauthorized access or credential leaks.
   * Secure access portals like [runcornvpn.citylit.ac.uk](https://www.virustotal.com/gui/domain/runcornvpn.citylit.ac.uk), [gatekeeper.citylit.ac.uk](https://www.virustotal.com/gui/domain/gatekeeper.citylit.ac.uk), and [federation.citylit.ac.uk](https://www.virustotal.com/gui/domain/federation.citylit.ac.uk) using Multi-Factor Authentication (MFA) and zero-trust conditional access policies.

2. **Legacy Infrastructure Auditing**:
   * Validate and decommission unused historical IP bindings such as [194.83.68.104](https://www.virustotal.com/gui/ip-address/194.83.68.104) and [80.76.192.0](https://www.virustotal.com/gui/ip-address/80.76.192.0) if no longer owned or utilized, mitigating risks associated with IP hijacking or dangling DNS records.

3. **Email Security & Brand Protection**:
   * Enforce strict SPF, DKIM, and DMARC enforcement policies (`p=reject`) across mail servers including [mail.citylit.ac.uk](https://www.virustotal.com/gui/url/d4e5ff177cc3a5a441b5342ccdbebb5bb70e894c051c5256a427308b79f68695) and communication subdomains like [url2858.comms.citylit.ac.uk](https://www.virustotal.com/gui/url/63a732b024bf71be4a77de777cfa92ddc574c597e0089f71f0b80081f488d4ef).

---

### Detection Artifacts & YARA Rules Syntax

To hunt for potential brand imposter web pages or phishing landing pages attempting to clone official [citylit.ac.uk](https://www.virustotal.com/gui/domain/citylit.ac.uk) infrastructure, the following YARA rule syntax is provided:

```yara
rule Web_Phish_CityLit_Brand_Impersonation {
    meta:
        author = "Senior Threat Intelligence Analyst"
        description = "Detects HTML/JS resources spoofing City Lit infrastructure or login portals"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Threat Intelligence Threat Engine"
    strings:
        $domain1 = "citylit.ac.uk" ascii wide nocase
        $sub1 = "federation.citylit.ac.uk" ascii wide nocase
        $sub2 = "gatekeeper.citylit.ac.uk" ascii wide nocase
        $sub3 = "runcornvpn.citylit.ac.uk" ascii wide nocase
        $html_title = "<title>City Lit" ascii wide nocase
    condition:
        $html_title and any of ($domain1, $sub1, $sub2, $sub3)
}
```

---

### Network Monitoring Targets

While no IPs or domains are currently flagged as malicious, the following infrastructure components should be monitored in security telemetry (SIEM/EDR/NDR) for anomalous access patterns:

#### Monitored Network Gateways & CDN Nodes
* [151.101.193.124](https://www.virustotal.com/gui/ip-address/151.101.193.124)
* [151.101.65.124](https://www.virustotal.com/gui/ip-address/151.101.65.124)
* [151.101.1.124](https://www.virustotal.com/gui/ip-address/151.101.1.124)
* [151.101.129.124](https://www.virustotal.com/gui/ip-address/151.101.129.124)
* [34.246.100.204](https://www.virustotal.com/gui/ip-address/34.246.100.204)
* [66.155.30.126](https://www.virustotal.com/gui/ip-address/66.155.30.126)
* [80.76.192.0](https://www.virustotal.com/gui/ip-address/80.76.192.0)
* [194.83.68.104](https://www.virustotal.com/gui/ip-address/194.83.68.104)

#### Monitored Administrative & Internal Infrastructure Domains
* [runcornvpn.citylit.ac.uk](https://www.virustotal.com/gui/domain/runcornvpn.citylit.ac.uk)
* [gatekeeper.citylit.ac.uk](https://www.virustotal.com/gui/domain/gatekeeper.citylit.ac.uk)
* [federation.citylit.ac.uk](https://www.virustotal.com/gui/domain/federation.citylit.ac.uk)
* [mcstaging2.citylit.ac.uk](https://www.virustotal.com/gui/domain/mcstaging2.citylit.ac.uk)
* [mcstaging3.citylit.ac.uk](https://www.virustotal.com/gui/domain/mcstaging3.citylit.ac.uk)

---

## IV. Key Threats Identified

A detailed analysis of all telemetry components submitted demonstrates **0 active threats**. Categorized by threat severity:

| Severity Level | Threat / File Identified | Status / Analysis |
| :--- | :--- | :--- |
| **CRITICAL** | None | No critical severity malicious files, command-and-control IPs, or exploits detected. |
| **HIGH** | None | No high severity payloads, ransomware indicators, or trojans associated with the dataset. |
| **MEDIUM** | None | No medium risk potentially unwanted applications (PUAs) or suspicious redirectors observed. |
| **LOW / INFORMATIONAL** | Exposed Administrative Attack Surface | Minor risk associated with exposure of staging and VPN endpoints (e.g., [runcornvpn.citylit.ac.uk](https://www.virustotal.com/gui/domain/runcornvpn.citylit.ac.uk) and [mcstaging3.citylit.ac.uk](https://www.virustotal.com/gui/domain/mcstaging3.citylit.ac.uk)). |

---

## V. Undetected/Benign Observations

All endpoints, subdomains, and IP resolutions evaluated returned **UNDETECTED / BENIGN** verdicts. Below is an analytical breakdown of these clean assets:

### Evaluated Web Resources & URLs
All associated web assets demonstrate clean reputation profiles across security vendors:
* **Primary Web Entry Points**: [https://citylit.ac.uk/](https://www.virustotal.com/gui/url/1f53bfe343626f7e21dbc68b66cebd7750a91c5ef0452bf240b2397f62305cb9) (0/92), [http://citylit.ac.uk/](https://www.virustotal.com/gui/url/b1898444258340af9438013e661807a69c6b935afd18a608f396dfa3e578eccc) (0/92), [http://www.citylit.ac.uk/](https://www.virustotal.com/gui/url/04c752a33f809223a95bc4c8394666bab4dd285def9c90b9b6d5dec0c33bedee) (0/91), and [https://www.citylit.ac.uk/](https://www.virustotal.com/gui/url/3a1d5dcfb3b3b52a2b23f1c30415055e2c77a834e8bc76f6ee90a0c7be4d1bd0) (0/93) represent standard web application gateways.
* **Support & Help Portals**: [https://help.citylit.ac.uk/](https://www.virustotal.com/gui/url/9e7f80d7e56d98b25f8cac2b45d26a5b2fbf33eeca7bd8556a367bde81fed573) (0/92), [http://help.citylit.ac.uk/](https://www.virustotal.com/gui/url/19942b670da3d5f44bd74aca063413406a88dded0763a59ba169ec2ce405b778) (0/92), and [https://www.help.citylit.ac.uk/](https://www.virustotal.com/gui/url/5dcd85f7914cbadbedfa643c8989c22f2a2efe6b453843479a53ae436d136c2b) (0/97) service customer and student desk tickets safely.
* **Mail & Communication Endpoints**: [https://mail.citylit.ac.uk/](https://www.virustotal.com/gui/url/d4e5ff177cc3a5a441b5342ccdbebb5bb70e894c051c5256a427308b79f68695) (0/95), [http://mail.citylit.ac.uk/](https://www.virustotal.com/gui/url/f26de77d7aac8c8cd1c8b240c45ac8575753c0f05cf5781eb54487fe8b70be34) (0/97), and tracking endpoint [http://url2858.comms.citylit.ac.uk/](https://www.virustotal.com/gui/url/63a732b024bf71be4a77de777cfa92ddc574c597e0089f71f0b80081f488d4ef) (0/97) handle organization messaging cleanly.
* **User/Email Query Syntax**: The string [http://muhammad.khan@citylit.ac.uk/](https://www.virustotal.com/gui/url/6a90d0e22f5a9896886924559ede74e70cb1e381566d93c54831ce8fc2229c9a) (0/96) represents a legacy formatted URI query string without malicious content.

### Infrastructure & Subdomain Categorization
Analysis of the 15 discovered subdomains indicates standard enterprise software stack divisions:
* **E-Commerce & Staging Platforms**: [mcprod.citylit.ac.uk](https://www.virustotal.com/gui/domain/mcprod.citylit.ac.uk), [mcstaging2.citylit.ac.uk](https://www.virustotal.com/gui/domain/mcstaging2.citylit.ac.uk), [mcstaging3.citylit.ac.uk](https://www.virustotal.com/gui/domain/mcstaging3.citylit.ac.uk), [pre.citylit.ac.uk](https://www.virustotal.com/gui/domain/pre.citylit.ac.uk), and [checkout.citylit.ac.uk](https://www.virustotal.com/gui/domain/checkout.citylit.ac.uk) host core content management and course enrollment tools.
* **Authentication & Remote Gateways**: [federation.citylit.ac.uk](https://www.virustotal.com/gui/domain/federation.citylit.ac.uk) (SSO/Identity), [gatekeeper.citylit.ac.uk](https://www.virustotal.com/gui/domain/gatekeeper.citylit.ac.uk), [gw.citylit.ac.uk](https://www.virustotal.com/gui/domain/gw.citylit.ac.uk), and [runcornvpn.citylit.ac.uk](https://www.virustotal.com/gui/domain/runcornvpn.citylit.ac.uk) service internal enterprise perimeter connectivity.
* **Operational & Institutional Portals**: [hr.citylit.ac.uk](https://www.virustotal.com/gui/domain/hr.citylit.ac.uk), [fineart.citylit.ac.uk](https://www.virustotal.com/gui/domain/fineart.citylit.ac.uk), [heritage.citylit.ac.uk](https://www.virustotal.com/gui/domain/heritage.citylit.ac.uk), [email.citylit.ac.uk](https://www.virustotal.com/gui/domain/email.citylit.ac.uk), [start.citylit.ac.uk](https://www.virustotal.com/gui/domain/start.citylit.ac.uk), and [google.citylit.ac.uk](https://www.virustotal.com/gui/domain/google.citylit.ac.uk).

### IP Address History
* **Modern CDN Infrastructure (2021)**: Active resolutions to Fastly CDN nodes—[151.101.193.124](https://www.virustotal.com/gui/ip-address/151.101.193.124), [151.101.65.124](https://www.virustotal.com/gui/ip-address/151.101.65.124), [151.101.1.124](https://www.virustotal.com/gui/ip-address/151.101.1.124), and [151.101.129.124](https://www.virustotal.com/gui/ip-address/151.101.129.124)—provide DDoS mitigation and edge performance.
* **Legacy IP Allocations (2014–2019)**: Historical bindings to AWS/Cloud infrastructure ([34.246.100.204](https://www.virustotal.com/gui/ip-address/34.246.100.204), [66.155.30.126](https://www.virustotal.com/gui/ip-address/66.155.30.126)) and UK academic/ISP IP blocks ([80.76.192.0](https://www.virustotal.com/gui/ip-address/80.76.192.0), [194.83.68.104](https://www.virustotal.com/gui/ip-address/194.83.68.104)) show no negative reputation artifacts.

---

## Target (DOMAIN): [citylit.ac.uk](https://www.virustotal.com/gui/domain/citylit.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://citylit.ac.uk/](https://www.virustotal.com/gui/url/1f53bfe343626f7e21dbc68b66cebd7750a91c5ef0452bf240b2397f62305cb9) *(Verdict: 0/92 malicious)*
  - [http://citylit.ac.uk/](https://www.virustotal.com/gui/url/b1898444258340af9438013e661807a69c6b935afd18a608f396dfa3e578eccc) *(Verdict: 0/92 malicious)*
  - [http://www.citylit.ac.uk/](https://www.virustotal.com/gui/url/04c752a33f809223a95bc4c8394666bab4dd285def9c90b9b6d5dec0c33bedee) *(Verdict: 0/91 malicious)*
  - [https://help.citylit.ac.uk/](https://www.virustotal.com/gui/url/9e7f80d7e56d98b25f8cac2b45d26a5b2fbf33eeca7bd8556a367bde81fed573) *(Verdict: 0/92 malicious)*
  - [http://help.citylit.ac.uk/](https://www.virustotal.com/gui/url/19942b670da3d5f44bd74aca063413406a88dded0763a59ba169ec2ce405b778) *(Verdict: 0/92 malicious)*
  - [https://www.citylit.ac.uk/](https://www.virustotal.com/gui/url/3a1d5dcfb3b3b52a2b23f1c30415055e2c77a834e8bc76f6ee90a0c7be4d1bd0) *(Verdict: 0/93 malicious)*
  - [https://mail.citylit.ac.uk/](https://www.virustotal.com/gui/url/d4e5ff177cc3a5a441b5342ccdbebb5bb70e894c051c5256a427308b79f68695) *(Verdict: 0/95 malicious)*
  - [http://url2858.comms.citylit.ac.uk/](https://www.virustotal.com/gui/url/63a732b024bf71be4a77de777cfa92ddc574c597e0089f71f0b80081f488d4ef) *(Verdict: 0/97 malicious)*
  - [https://www.help.citylit.ac.uk/](https://www.virustotal.com/gui/url/5dcd85f7914cbadbedfa643c8989c22f2a2efe6b453843479a53ae436d136c2b) *(Verdict: 0/97 malicious)*
  - [http://mail.citylit.ac.uk/](https://www.virustotal.com/gui/url/f26de77d7aac8c8cd1c8b240c45ac8575753c0f05cf5781eb54487fe8b70be34) *(Verdict: 0/97 malicious)*
  - [http://muhammad.khan@citylit.ac.uk/](https://www.virustotal.com/gui/url/6a90d0e22f5a9896886924559ede74e70cb1e381566d93c54831ce8fc2229c9a) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [151.101.193.124](https://www.virustotal.com/gui/ip-address/151.101.193.124) *(Date: 2021-04-05)*
  - [151.101.65.124](https://www.virustotal.com/gui/ip-address/151.101.65.124) *(Date: 2021-04-05)*
  - [151.101.1.124](https://www.virustotal.com/gui/ip-address/151.101.1.124) *(Date: 2021-04-05)*
  - [151.101.129.124](https://www.virustotal.com/gui/ip-address/151.101.129.124) *(Date: 2021-04-05)*
  - [34.246.100.204](https://www.virustotal.com/gui/ip-address/34.246.100.204) *(Date: 2019-11-05)*
  - [66.155.30.126](https://www.virustotal.com/gui/ip-address/66.155.30.126) *(Date: 2018-05-29)*
  - [80.76.192.0](https://www.virustotal.com/gui/ip-address/80.76.192.0) *(Date: 2014-08-31)*
  - [194.83.68.104](https://www.virustotal.com/gui/ip-address/194.83.68.104) *(Date: 2014-04-09)*
- **Subdomains**:
  - [mcstaging3.citylit.ac.uk](https://www.virustotal.com/gui/domain/mcstaging3.citylit.ac.uk)
  - [mcstaging2.citylit.ac.uk](https://www.virustotal.com/gui/domain/mcstaging2.citylit.ac.uk)
  - [checkout.citylit.ac.uk](https://www.virustotal.com/gui/domain/checkout.citylit.ac.uk)
  - [fineart.citylit.ac.uk](https://www.virustotal.com/gui/domain/fineart.citylit.ac.uk)
  - [pre.citylit.ac.uk](https://www.virustotal.com/gui/domain/pre.citylit.ac.uk)
  - [google.citylit.ac.uk](https://www.virustotal.com/gui/domain/google.citylit.ac.uk)
  - [start.citylit.ac.uk](https://www.virustotal.com/gui/domain/start.citylit.ac.uk)
  - [email.citylit.ac.uk](https://www.virustotal.com/gui/domain/email.citylit.ac.uk)
  - [gw.citylit.ac.uk](https://www.virustotal.com/gui/domain/gw.citylit.ac.uk)
  - [runcornvpn.citylit.ac.uk](https://www.virustotal.com/gui/domain/runcornvpn.citylit.ac.uk)
  - [hr.citylit.ac.uk](https://www.virustotal.com/gui/domain/hr.citylit.ac.uk)
  - [mcprod.citylit.ac.uk](https://www.virustotal.com/gui/domain/mcprod.citylit.ac.uk)
  - [federation.citylit.ac.uk](https://www.virustotal.com/gui/domain/federation.citylit.ac.uk)
  - [gatekeeper.citylit.ac.uk](https://www.virustotal.com/gui/domain/gatekeeper.citylit.ac.uk)
  - [heritage.citylit.ac.uk](https://www.virustotal.com/gui/domain/heritage.citylit.ac.uk)
---