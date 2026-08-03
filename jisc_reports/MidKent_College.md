# GTI Analysis Report
Generated on: 2026-07-31 13:19:26


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Date of Analysis:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Source Telemetry:** VirusTotal / Google Threat Intelligence (GTI) Aggregated Data

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on July 31, 2026, evaluating aggregated telemetry associated with the academic web infrastructure of MidKent College and affiliated educational entities, specifically focusing on primary targets [medwayartschool.ac.uk](https://www.virustotal.com/gui/domain/medwayartschool.ac.uk) and [midkent.ac.uk](https://www.virustotal.com/gui/domain/midkent.ac.uk).

### Key Findings
1. **Clean Reputation & Zero Malicious Detections:** Both primary domain assets—[medwayartschool.ac.uk](https://www.virustotal.com/gui/domain/medwayartschool.ac.uk) and [midkent.ac.uk](https://www.virustotal.com/gui/domain/midkent.ac.uk)—maintain a completely benign status across vendor security engines (`0/91` vendors flagging malicious activity; Overall Verdict: **UNDETECTED**, Severity: **NONE**).
2. **Infrastructure Overlap:** Historical domain resolution telemetry reveals direct infrastructural convergence between [medwayartschool.ac.uk](https://www.virustotal.com/gui/domain/medwayartschool.ac.uk) and [midkent.ac.uk](https://www.virustotal.com/gui/domain/midkent.ac.uk). Both root assets resolved to the IP address [103.77.224.43](https://www.virustotal.com/gui/ip-address/103.77.224.43) in November 2023, reflecting unified web hosting administration across the institution’s regional entities.
3. **Attack Surface & Operational Risk Exposure:** Despite zero active malware detections across associated URLs and subdomains, the external threat surface contains multiple critical entry points. These include public-facing authentication gateways ([https://vpn.midkent.ac.uk/](https://www.virustotal.com/gui/url/aeda660f6ee32f637b7e2aff25c330b3169c235051febff302f9b216df4a54b1) and [remoteapp.midkent.ac.uk](https://www.virustotal.com/gui/domain/remoteapp.midkent.ac.uk)), learning management systems ([https://moodle.midkent.ac.uk/](https://www.virustotal.com/gui/url/3e0be931963626eadd80625dda1a978df19784cc089c7c548c7ad2966e44b253)), financial processing applications ([https://ipay.midkent.ac.uk/](https://www.virustotal.com/gui/url/9a64ad8a83b4874499c0959862661d169b52dab543f0e267550568c558e50219)), and unencrypted cleartext HTTP endpoints (e.g., [http://s-dpme1.midkent.ac.uk/](https://www.virustotal.com/gui/url/5ea2c5fd8a098dc440e7e7fffb8064d292b161800435a27ec98e4ab9c427d018) and [http://s-dpma1.midkent.ac.uk/](https://www.virustotal.com/gui/url/6fb83c6c1a4f19aae87013f31503332c56c21000dac1d288d2c7cfd98125ab2e)).

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
No explicit threat actor attribution or Advanced Persistent Threat (APT) group association was identified in the provided GTI dataset for either [medwayartschool.ac.uk](https://www.virustotal.com/gui/domain/medwayartschool.ac.uk) or [midkent.ac.uk](https://www.virustotal.com/gui/domain/midkent.ac.uk). None of the security engines or threat feed telemetry link these domains or IPs to known adversary infrastructure.

### Campaign & Sector Risk Context
While no active malicious campaigns were detected in this snapshot, higher education institutions in the UK represent high-value targets for Initial Access Brokers (IABs), phishing campaigns, and ransomware operators. 
- **Infrastructure Migration Lineage:** Strategic evaluation of domain resolution records shows historical hosting transitions for [midkent.ac.uk](https://www.virustotal.com/gui/domain/midkent.ac.uk) spanning [194.80.121.0](https://www.virustotal.com/gui/ip-address/194.80.121.0) (March 2014), [212.110.172.43](https://www.virustotal.com/gui/ip-address/212.110.172.43) (October 2014), [194.80.121.20](https://www.virustotal.com/gui/ip-address/194.80.121.20) (August 2019), [194.80.121.30](https://www.virustotal.com/gui/ip-address/194.80.121.30) (December 2019), and most recently [103.77.224.43](https://www.virustotal.com/gui/ip-address/103.77.224.43) (November 2023).
- **Targeting Vectors:** Exposed portals like [https://vpn.midkent.ac.uk/](https://www.virustotal.com/gui/url/aeda660f6ee32f637b7e2aff25c330b3169c235051febff302f9b216df4a54b1) and remote access systems like [remoteapp.midkent.ac.uk](https://www.virustotal.com/gui/domain/remoteapp.midkent.ac.uk) are frequently scanned by automated adversary scripts searching for unpatched vulnerabilities (e.g., SSL-VPN exploits) or weak user credentials.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Enforce HTTPS and HSTS Configuration (High Priority):**
   - Eliminate cleartext HTTP endpoints such as [http://s-dpme1.midkent.ac.uk/](https://www.virustotal.com/gui/url/5ea2c5fd8a098dc440e7e7fffb8064d292b161800435a27ec98e4ab9c427d018), [http://s-dpma1.midkent.ac.uk/](https://www.virustotal.com/gui/url/6fb83c6c1a4f19aae87013f31503332c56c21000dac1d288d2c7cfd98125ab2e), [http://www.midkent.ac.uk/](https://www.virustotal.com/gui/url/0684853ed981e43a3e1cd57647c41b25b7fa7192d88d146c1b92a3046b1ecd7e), and [http://midkent.ac.uk/](https://www.virustotal.com/gui/url/0145c1082cc3ffbf489eb703c811723343a7faa9144073d2933845056d035e2d).
   - Implement mandatory HTTP Strict Transport Security (HSTS) headers to prevent adversary-in-the-middle (MitM) credential interception.

2. **Harden External Remote Access Gateways (High Priority):**
   - Require Multi-Factor Authentication (MFA) and conditional access rules for [https://vpn.midkent.ac.uk/](https://www.virustotal.com/gui/url/aeda660f6ee32f637b7e2aff25c330b3169c235051febff302f9b216df4a54b1) and [remoteapp.midkent.ac.uk](https://www.virustotal.com/gui/domain/remoteapp.midkent.ac.uk).
   - Enforce IP rate limiting and geo-blocking controls where applicable.

3. **Subdomain Governance & DMZ Asset Isolation (Medium Priority):**
   - Conduct an asset audit on internal/DMZ subdomains visible to the public internet, including [s-dmzapp1.midkent.ac.uk](https://www.virustotal.com/gui/domain/s-dmzapp1.midkent.ac.uk) and [promonother.midkent.ac.uk](https://www.virustotal.com/gui/domain/promonother.midkent.ac.uk). Ensure these are placed behind access control lists (ACLs) or corporate Web Application Firewalls (WAF).
   - Clean up expired event and enrolment subdomains such as [enrolments2425.midkent.ac.uk](https://www.virustotal.com/gui/domain/enrolments2425.midkent.ac.uk) to prevent subdomain hijacking (subdomain takeover attacks).

---

### Proactive Threat Hunting YARA Rules

Although no malicious payload binaries were present in the source dataset, the following detection rule has been drafted for deployment on web servers (e.g., Moodle web roots, IIS environments, and DMZ application servers) to hunt for common web shells and backdoor scripts targeting educational portals:

```yara
rule Academic_Web_Portal_Webshell_Hunting {
    meta:
        description = "Detects web shell implants and unauthorized script execution signatures on academic web servers"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
    strings:
        $php_eval = "eval(base64_decode(" ascii wide case_insensitive
        $php_system = "system($_" ascii wide case_insensitive
        $php_passthru = "passthru($_" ascii wide case_insensitive
        $cmd_shell = "cmd.exe /c" ascii wide case_insensitive
        $bash_shell = "/bin/sh -i" ascii wide case_insensitive
        $asp_shell = "WScript.Shell" ascii wide case_insensitive
    condition:
        any of ($php_eval, $php_system, $php_passthru, $cmd_shell, $bash_shell, $asp_shell)
}
```

---

### Network Blocklist Candidates

**Note on Verdicts:** Currently, **zero** IP addresses or domains in the dataset are malicious blocklist candidates, as all evaluated assets maintain a **0-detection benign status** across 90+ security engines.

For firewall whitelist baselining and network monitoring, the relevant IP addresses and domains under observation include:

* **Monitored IP Addresses:**
  - [103.77.224.43](https://www.virustotal.com/gui/ip-address/103.77.224.43) (Active shared resolution IP for Medway & MidKent)
  - [194.80.121.30](https://www.virustotal.com/gui/ip-address/194.80.121.30) (Historical IP)
  - [194.80.121.20](https://www.virustotal.com/gui/ip-address/194.80.121.20) (Historical IP)
  - [212.110.172.43](https://www.virustotal.com/gui/ip-address/212.110.172.43) (Historical IP)
  - [194.80.121.0](https://www.virustotal.com/gui/ip-address/194.80.121.0) (Historical Subnet IP)

* **Monitored Academic Domains:**
  - [medwayartschool.ac.uk](https://www.virustotal.com/gui/domain/medwayartschool.ac.uk)
  - [midkent.ac.uk](https://www.virustotal.com/gui/domain/midkent.ac.uk)

---

## IV. Key Threats Identified

A breakdown of findings categorized by risk level:

### Critical & High Severity Threats
* **None Identified:** No malicious binaries, malware hashes, or compromised URLs were detected in the dataset (`0` active threats across all vendor checks).

### Medium Severity Exposure (Attack Surface Vulnerabilities)
1. **Unencrypted HTTP Services:**
   - [http://s-dpme1.midkent.ac.uk/](https://www.virustotal.com/gui/url/5ea2c5fd8a098dc440e7e7fffb8064d292b161800435a27ec98e4ab9c427d018) (`0/96` vendor flags)
   - [http://s-dpma1.midkent.ac.uk/](https://www.virustotal.com/gui/url/6fb83c6c1a4f19aae87013f31503332c56c21000dac1d288d2c7cfd98125ab2e) (`0/96` vendor flags)
   - [http://www.midkent.ac.uk/](https://www.virustotal.com/gui/url/0684853ed981e43a3e1cd57647c41b25b7fa7192d88d146c1b92a3046b1ecd7e) (`0/95` vendor flags)
   - [http://midkent.ac.uk/](https://www.virustotal.com/gui/url/0145c1082cc3ffbf489eb703c811723343a7faa9144073d2933845056d035e2d) (`0/92` vendor flags)
   *Risk:* Plaintext transmission increases exposure to local network eavesdropping or session hijacking.

2. **Exposed Administrative & Access Infrastructure:**
   - [https://vpn.midkent.ac.uk/](https://www.virustotal.com/gui/url/aeda660f6ee32f637b7e2aff25c330b3169c235051febff302f9b216df4a54b1) (`0/98` vendor flags)
   - [remoteapp.midkent.ac.uk](https://www.virustotal.com/gui/domain/remoteapp.midkent.ac.uk)
   *Risk:* Direct entry points for perimeter breaches if authentication controls or patching lag behind emerging vulnerabilities.

### Low Severity / Informational Exposure
1. **Student & Public Administrative Gateways:**
   - Learning Platform: [https://moodle.midkent.ac.uk/](https://www.virustotal.com/gui/url/3e0be931963626eadd80625dda1a978df19784cc089c7c548c7ad2966e44b253) (`0/97` vendor flags)
   - Student Portal: [https://portal.midkent.ac.uk/](https://www.virustotal.com/gui/url/0c4c15b48cc87ee4b09b2c779953eb10c76b5717406ed9d9178d6b471833332f) (`0/97` vendor flags) and [https://portal2.midkent.ac.uk/](https://www.virustotal.com/gui/url/368ae2bb71a2448e9884ff6f77f529bfc119c0286d91d75a91b4aa7c9ddd284d) (`0/98` vendor flags)
   - Online Payments: [https://ipay.midkent.ac.uk/](https://www.virustotal.com/gui/url/9a64ad8a83b4874499c0959862661d169b52dab543f0e267550568c558e50219) (`0/97` vendor flags)
   - API Gateways: [https://proapi.midkent.ac.uk/](https://www.virustotal.com/gui/url/9813cd2ee77a81cf489efe33550d56f512ec25a3d650e8db9ce474a9ec5de4b6) (`0/94` vendor flags)

---

## V. Undetected/Benign Observations

All target domains, subdomains, URLs, and IP resolutions present in the dataset returned clean verdicts across VirusTotal scanning engines. Below is the full audit of verified benign infrastructure and its operational role:

### Primary Domains & Infrastructure
- [medwayartschool.ac.uk](https://www.virustotal.com/gui/domain/medwayartschool.ac.uk) — Verdict: `0/91` (Undetected). Primary domain for Medway School of Art.
  - Subdomain: [www.medwayartschool.ac.uk](https://www.virustotal.com/gui/domain/www.medwayartschool.ac.uk)
  - Resolved IP: [103.77.224.43](https://www.virustotal.com/gui/ip-address/103.77.224.43) *(Resolved Nov 26, 2023)*
- [midkent.ac.uk](https://www.virustotal.com/gui/domain/midkent.ac.uk) — Verdict: `0/91` (Undetected). Primary domain for MidKent College.

### Associated Web Services & Functional Subdomains
* **Core Web Assets:**
  - [https://midkent.ac.uk/](https://www.virustotal.com/gui/url/1d5af7a828e03f56a852a74efe095991c724398a49916c83eeec68092145bba6) (`0/92`)
  - [https://www.midkent.ac.uk/](https://www.virustotal.com/gui/url/2c2405b8a52724275d011dc15b6a069ab51947f1465de22d920fd196208058da) (`0/92`)
  - [yourlocalcollege.midkent.ac.uk](https://www.virustotal.com/gui/domain/yourlocalcollege.midkent.ac.uk)
  - [enquiry.midkent.ac.uk](https://www.virustotal.com/gui/domain/enquiry.midkent.ac.uk)

* **Enrolment & Student Services:**
  - [https://enrolments2526.midkent.ac.uk/](https://www.virustotal.com/gui/url/0c9ed8987f07f6ff17919313947400381b5a0b4bbbbe7e1098331c055a3d987b) (`0/97`)
  - [enrolments2627.midkent.ac.uk](https://www.virustotal.com/gui/domain/enrolments2627.midkent.ac.uk)
  - [enrolments2425.midkent.ac.uk](https://www.virustotal.com/gui/domain/enrolments2425.midkent.ac.uk)
  - [enrolments.midkent.ac.uk](https://www.virustotal.com/gui/domain/enrolments.midkent.ac.uk)
  - [parentsevening.midkent.ac.uk](https://www.virustotal.com/gui/domain/parentsevening.midkent.ac.uk)
  - [balancechecker.midkent.ac.uk](https://www.virustotal.com/gui/domain/balancechecker.midkent.ac.uk)

* **Internal Infrastructure & Monitoring:**
  - [https://promonother.midkent.ac.uk/](https://www.virustotal.com/gui/url/bc2a05b820d3810df6fee961bd7020fa5ee9b34dfb22b3dcc5d24cab8d272743) (`0/92`)
  - [promonother.midkent.ac.uk](https://www.virustotal.com/gui/domain/promonother.midkent.ac.uk)
  - [servicedesk.midkent.ac.uk](https://www.virustotal.com/gui/domain/servicedesk.midkent.ac.uk)
  - [planetestream.midkent.ac.uk](https://www.virustotal.com/gui/domain/planetestream.midkent.ac.uk)
  - [reports.midkent.ac.uk](https://www.virustotal.com/gui/domain/reports.midkent.ac.uk)
  - [s-dmzapp1.midkent.ac.uk](https://www.virustotal.com/gui/domain/s-dmzapp1.midkent.ac.uk)

### Historical IP Resolution Infrastructure
- [103.77.224.43](https://www.virustotal.com/gui/ip-address/103.77.224.43) *(Nov 12, 2023)*
- [194.80.121.30](https://www.virustotal.com/gui/ip-address/194.80.121.30) *(Dec 09, 2019)*
- [194.80.121.20](https://www.virustotal.com/gui/ip-address/194.80.121.20) *(Aug 13, 2019)*
- [212.110.172.43](https://www.virustotal.com/gui/ip-address/212.110.172.43) *(Oct 27, 2014)*
- [194.80.121.0](https://www.virustotal.com/gui/ip-address/194.80.121.0) *(Mar 23, 2014)*

**Conclusion:** All evaluated assets exhibit a healthy security baseline without indications of current malicious compromise. Maintaining SSL enforcement and applying robust MFA to perimeter services represent the primary actionable priorities.

---

## Target (DOMAIN): [medwayartschool.ac.uk](https://www.virustotal.com/gui/domain/medwayartschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [103.77.224.43](https://www.virustotal.com/gui/ip-address/103.77.224.43) *(Date: 2023-11-26)*
- **Subdomains**:
  - [www.medwayartschool.ac.uk](https://www.virustotal.com/gui/domain/www.medwayartschool.ac.uk)
---
## Target (DOMAIN): [midkent.ac.uk](https://www.virustotal.com/gui/domain/midkent.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://midkent.ac.uk/](https://www.virustotal.com/gui/url/1d5af7a828e03f56a852a74efe095991c724398a49916c83eeec68092145bba6) *(Verdict: 0/92 malicious)*
  - [https://www.midkent.ac.uk/](https://www.virustotal.com/gui/url/2c2405b8a52724275d011dc15b6a069ab51947f1465de22d920fd196208058da) *(Verdict: 0/92 malicious)*
  - [https://promonother.midkent.ac.uk/](https://www.virustotal.com/gui/url/bc2a05b820d3810df6fee961bd7020fa5ee9b34dfb22b3dcc5d24cab8d272743) *(Verdict: 0/92 malicious)*
  - [http://www.midkent.ac.uk/](https://www.virustotal.com/gui/url/0684853ed981e43a3e1cd57647c41b25b7fa7192d88d146c1b92a3046b1ecd7e) *(Verdict: 0/95 malicious)*
  - [https://proapi.midkent.ac.uk/](https://www.virustotal.com/gui/url/9813cd2ee77a81cf489efe33550d56f512ec25a3d650e8db9ce474a9ec5de4b6) *(Verdict: 0/94 malicious)*
  - [https://vpn.midkent.ac.uk/](https://www.virustotal.com/gui/url/aeda660f6ee32f637b7e2aff25c330b3169c235051febff302f9b216df4a54b1) *(Verdict: 0/98 malicious)*
  - [https://portal2.midkent.ac.uk/](https://www.virustotal.com/gui/url/368ae2bb71a2448e9884ff6f77f529bfc119c0286d91d75a91b4aa7c9ddd284d) *(Verdict: 0/98 malicious)*
  - [http://midkent.ac.uk/](https://www.virustotal.com/gui/url/0145c1082cc3ffbf489eb703c811723343a7faa9144073d2933845056d035e2d) *(Verdict: 0/92 malicious)*
  - [https://ipay.midkent.ac.uk/](https://www.virustotal.com/gui/url/9a64ad8a83b4874499c0959862661d169b52dab543f0e267550568c558e50219) *(Verdict: 0/97 malicious)*
  - [https://enrolments2526.midkent.ac.uk/](https://www.virustotal.com/gui/url/0c9ed8987f07f6ff17919313947400381b5a0b4bbbbe7e1098331c055a3d987b) *(Verdict: 0/97 malicious)*
  - [https://moodle.midkent.ac.uk/](https://www.virustotal.com/gui/url/3e0be931963626eadd80625dda1a978df19784cc089c7c548c7ad2966e44b253) *(Verdict: 0/97 malicious)*
  - [https://portal.midkent.ac.uk/](https://www.virustotal.com/gui/url/0c4c15b48cc87ee4b09b2c779953eb10c76b5717406ed9d9178d6b471833332f) *(Verdict: 0/97 malicious)*
  - [http://s-dpme1.midkent.ac.uk/](https://www.virustotal.com/gui/url/5ea2c5fd8a098dc440e7e7fffb8064d292b161800435a27ec98e4ab9c427d018) *(Verdict: 0/96 malicious)*
  - [http://s-dpma1.midkent.ac.uk/](https://www.virustotal.com/gui/url/6fb83c6c1a4f19aae87013f31503332c56c21000dac1d288d2c7cfd98125ab2e) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [103.77.224.43](https://www.virustotal.com/gui/ip-address/103.77.224.43) *(Date: 2023-11-12)*
  - [194.80.121.30](https://www.virustotal.com/gui/ip-address/194.80.121.30) *(Date: 2019-12-09)*
  - [194.80.121.20](https://www.virustotal.com/gui/ip-address/194.80.121.20) *(Date: 2019-08-13)*
  - [212.110.172.43](https://www.virustotal.com/gui/ip-address/212.110.172.43) *(Date: 2014-10-27)*
  - [194.80.121.0](https://www.virustotal.com/gui/ip-address/194.80.121.0) *(Date: 2014-03-23)*
- **Subdomains**:
  - [enrolments2627.midkent.ac.uk](https://www.virustotal.com/gui/domain/enrolments2627.midkent.ac.uk)
  - [promonother.midkent.ac.uk](https://www.virustotal.com/gui/domain/promonother.midkent.ac.uk)
  - [midkent.ac.uk](https://www.virustotal.com/gui/domain/midkent.ac.uk)
  - [servicedesk.midkent.ac.uk](https://www.virustotal.com/gui/domain/servicedesk.midkent.ac.uk)
  - [balancechecker.midkent.ac.uk](https://www.virustotal.com/gui/domain/balancechecker.midkent.ac.uk)
  - [enrolments2425.midkent.ac.uk](https://www.virustotal.com/gui/domain/enrolments2425.midkent.ac.uk)
  - [planetestream.midkent.ac.uk](https://www.virustotal.com/gui/domain/planetestream.midkent.ac.uk)
  - [portal2.midkent.ac.uk](https://www.virustotal.com/gui/domain/portal2.midkent.ac.uk)
  - [remoteapp.midkent.ac.uk](https://www.virustotal.com/gui/domain/remoteapp.midkent.ac.uk)
  - [enquiry.midkent.ac.uk](https://www.virustotal.com/gui/domain/enquiry.midkent.ac.uk)
  - [reports.midkent.ac.uk](https://www.virustotal.com/gui/domain/reports.midkent.ac.uk)
  - [parentsevening.midkent.ac.uk](https://www.virustotal.com/gui/domain/parentsevening.midkent.ac.uk)
  - [yourlocalcollege.midkent.ac.uk](https://www.virustotal.com/gui/domain/yourlocalcollege.midkent.ac.uk)
  - [enrolments.midkent.ac.uk](https://www.virustotal.com/gui/domain/enrolments.midkent.ac.uk)
  - [s-dmzapp1.midkent.ac.uk](https://www.virustotal.com/gui/domain/s-dmzapp1.midkent.ac.uk)
---