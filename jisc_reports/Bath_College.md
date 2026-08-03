# GTI Analysis Report
Generated on: 2026-07-31 12:50:06


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Domain & Infrastructure Threat Analysis

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence evaluation based on aggregated telemetry generated on **2026-07-31**. The analysis assesses the posture and risk landscape associated with four UK academic domain assets:
* [bathcoll.ac.uk](https://www.virustotal.com/gui/domain/bathcoll.ac.uk)
* [bathcollege.ac.uk](https://www.virustotal.com/gui/domain/bathcollege.ac.uk)
* [citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/citybathcoll.ac.uk)
* [nortcoll.ac.uk](https://www.virustotal.com/gui/domain/nortcoll.ac.uk)

Across all target assets, multi-engine vendor analysis yielded an overall assessment verdict of **UNDETECTED** with **0/91** security vendor detections and a calculated severity of **NONE**. Associated web endpoints—including associated URLs such as [https://www.bathcollege.ac.uk/](https://www.virustotal.com/gui/url/c822469fb8d072bd16fcbd803ba9f1c044f45536b0ee920fe15cde2a877b7f74), [https://apply.bathcollege.ac.uk/](https://www.virustotal.com/gui/url/b2b6f86651f9a277f59a16f269bd64d8e765f3e1c43b46e64a3585673e95a5dd), and [http://citybathcoll.ac.uk/](https://www.virustotal.com/gui/url/e85fe2bd01673c784e7f113ebe59f95dd5e23c3f0f89054f0872766a29400f29)—likewise demonstrated zero malicious detection flags across up to 98 security engines.

Despite the absence of active malicious activity or payloads, examination of the underlying infrastructure reveals significant surface area exposure. Historical IP resolutions span addresses such as [198.202.211.1](https://www.virustotal.com/gui/ip-address/198.202.211.1), [99.83.190.102](https://www.virustotal.com/gui/ip-address/99.83.190.102), [75.2.70.75](https://www.virustotal.com/gui/ip-address/75.2.70.75), and [31.210.130.88](https://www.virustotal.com/gui/ip-address/31.210.130.88). Furthermore, extensive subdomain enumerations reveal public exposure of identity provider portals ([idp.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/idp.nortcoll.ac.uk)), single sign-on endpoints ([prosolution-sso.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/prosolution-sso.bathcollege.ac.uk)), VPN gateways ([nrcvpn.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/nrcvpn.nortcoll.ac.uk)), payroll processing environments ([payroll.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/payroll.bathcollege.ac.uk)), and legacy Learning Management Systems ([moodle1920.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/moodle1920.bathcollege.ac.uk)).

---

## II. Threat Actors and Campaigns

Based on the provided dataset, **no Threat Actors or known malicious Campaigns are directly associated with or actively compromising** these targets. 

### Strategic Risk Assessment & Exposure Analysis
Although no active adversary campaigns were identified in the GTI telemetry:
1. **Targeting of Academic Infrastructure**: Academic institutions (`.ac.uk`) are high-value targets for Initial Access Brokers (IABs), Advanced Persistent Threat (APT) groups, and ransomware syndicates seeking access to research data, personal identifiable information (PII), and financial systems.
2. **Exposed Operational Surface**: The presence of remote access interfaces such as [nrcvpn.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/nrcvpn.nortcoll.ac.uk) and [gateway.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/gateway.nortcoll.ac.uk), alongside identity infrastructure like [idp.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/idp.nortcoll.ac.uk) and [prosolution-sso.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/prosolution-sso.bathcollege.ac.uk), presents high-value entry points for credential harvester campaigns or brute-force/password-spraying operations.
3. **Legacy Infrastructure Exposure**: Outdated system footprints like [moodle1920.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/moodle1920.bathcollege.ac.uk) (representing a 2019–2020 academic deployment) present potential unpatched vulnerability surfaces susceptible to exploit kits if left online without maintenance.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Enforce Robust Multi-Factor Authentication (MFA)**: Ensure phishing-resistant MFA (FIDO2/WebAuthn) is mandatory across all external authentication interfaces, specifically [idp.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/idp.nortcoll.ac.uk), [prosolution-sso.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/prosolution-sso.bathcollege.ac.uk), and remote access points like [nrcvpn.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/nrcvpn.nortcoll.ac.uk).
2. **Decommission Legacy Systems**: Audit and decommission unmaintained legacy hostnames and services, particularly [moodle1920.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/moodle1920.bathcollege.ac.uk) and unused subdomains like [alumni2.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/alumni2.bathcollege.ac.uk).
3. **Restrict Access to Internal Administrative Services**: Restrict public internet access to administrative hostnames—such as [payroll.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/payroll.bathcollege.ac.uk) and [staffchangeit.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/staffchangeit.bathcollege.ac.uk)—behind IP allowlisting or internal VPN access only.
4. **Deploy Continuous Attack Surface Management (ASM)**: Implement automated sub-domain discovery and monitoring to prevent domain takeover attacks on unlinked or legacy IP resolutions such as [31.210.130.88](https://www.virustotal.com/gui/ip-address/31.210.130.88).

### Proactive Threat Hunting Rules (YARA)
Because no malicious binaries or file payloads were identified within the target dataset, the following detection rule is formatted for proactive threat hunting to detect unauthorized web application cloning or phishing landing pages targeting these specific institutional assets:

```yara
rule Hunt_Academic_Phishing_Landing_Pages {
    meta:
        description = "Proactive detection for credential harvesting pages spoofing specific academic infrastructure targets"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "GTI-Analysis-20260731"
    strings:
        $domain1 = "bathcollege.ac.uk" ascii wide nocase
        $domain2 = "citybathcoll.ac.uk" ascii wide nocase
        $domain3 = "nortcoll.ac.uk" ascii wide nocase

        $form_pass = "type=\"password\"" ascii wide nocase
        $form_login = "login" ascii wide nocase
        $input_usr = "username" ascii wide nocase
    condition:
        (any of ($domain*)) and ($form_pass and ($form_login or $input_usr))
}
```

### Network Blocklist Candidates
*Note: Because all queried target domains and IP resolutions represent legitimate educational infrastructure and have scored 0 malicious flags across all security vendors, **no active blocking** is recommended. Placing these operational assets on a blocklist would result in critical service disruption for academic users. Instead, these indicators should be placed on an **internal observation/monitoring watchlist**.*

* **Infrastructure Watchlist (IPs)**:
  * [198.202.211.1](https://www.virustotal.com/gui/ip-address/198.202.211.1)
  * [99.83.190.102](https://www.virustotal.com/gui/ip-address/99.83.190.102)
  * [75.2.70.75](https://www.virustotal.com/gui/ip-address/75.2.70.75)
  * [31.210.130.88](https://www.virustotal.com/gui/ip-address/31.210.130.88)
* **Domain Watchlist**:
  * [bathcoll.ac.uk](https://www.virustotal.com/gui/domain/bathcoll.ac.uk)
  * [bathcollege.ac.uk](https://www.virustotal.com/gui/domain/bathcollege.ac.uk)
  * [citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/citybathcoll.ac.uk)
  * [nortcoll.ac.uk](https://www.virustotal.com/gui/domain/nortcoll.ac.uk)

---

## IV. Key Threats Identified

The dataset was evaluated for malicious file indicators, C2 communications, and domain threats. Findings are categorized below by severity:

### Critical Severity Threats
* **None Observed**: No file hashes, active malware payloads, ransomware signatures, or exploit kit dynamics were identified in the telemetry.

### High Severity Threats
* **None Observed**: Zero security vendors flagged any target domains or associated URLs as malicious.

### Medium Severity Threats
* **Attack Surface & Entry Point Exposure**: Public exposure of sensitive administrative and network entry gateways increases vulnerability to external exploitation:
  * **Authentication & VPN Endpoints**: [nrcvpn.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/nrcvpn.nortcoll.ac.uk), [gateway.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/gateway.nortcoll.ac.uk), [idp.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/idp.nortcoll.ac.uk), [prosolution-sso.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/prosolution-sso.bathcollege.ac.uk), and [gp-svc.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/gp-svc.bathcollege.ac.uk).
  * **Administrative & Enterprise Subdomains**: [payroll.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/payroll.bathcollege.ac.uk), [itservices.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/itservices.bathcollege.ac.uk), [staffportal.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/staffportal.citybathcoll.ac.uk), and [email.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/email.citybathcoll.ac.uk).

### Low Severity / Informational Threats
* **Legacy Domain Resolutions & Shared Hosting Footprints**:
  * Historical resolution data indicates shared infrastructure usage. For example, [31.210.130.88](https://www.virustotal.com/gui/ip-address/31.210.130.88) resolved both [bathcollege.ac.uk](https://www.virustotal.com/gui/domain/bathcollege.ac.uk) (2019-11-22) and [citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/citybathcoll.ac.uk) (2019-10-27). Stale DNS pointers should be reviewed to prevent DNS hijacking or sub-domain takeover risks.

---

## V. Undetected/Benign Observations

All assessed assets returned clean security evaluations. A breakdown of the undetected target domains, associated URLs, and active subdomains demonstrates legitimate educational operations:

### 1. [bathcoll.ac.uk](https://www.virustotal.com/gui/domain/bathcoll.ac.uk)
* **Verdict**: 0/91 security vendors flagged (UNDETECTED).
* **Role**: Primary institutional alias/redirect domain.

### 2. [bathcollege.ac.uk](https://www.virustotal.com/gui/domain/bathcollege.ac.uk)
* **Verdict**: 0/91 security vendors flagged (UNDETECTED).
* **Associated Clean URLs**:
  * [https://www.bathcollege.ac.uk/](https://www.virustotal.com/gui/url/c822469fb8d072bd16fcbd803ba9f1c044f45536b0ee920fe15cde2a877b7f74) (0/92 malicious)
  * [https://bathcollege.ac.uk/](https://www.virustotal.com/gui/url/464bf80054100edd9985afcd647cbc87a9a9ae1f059f60e90d250c351220c11d) (0/92 malicious)
  * [https://apply.bathcollege.ac.uk/](https://www.virustotal.com/gui/url/b2b6f86651f9a277f59a16f269bd64d8e765f3e1c43b46e64a3585673e95a5dd) (0/95 malicious)
  * [http://video.bathcollege.ac.uk/](https://www.virustotal.com/gui/url/dc6c45d318bc57b56855002270c538c363026993ae4ed6ecef1667ec6ab80b9e) (0/98 malicious)
  * [https://video.bathcollege.ac.uk/](https://www.virustotal.com/gui/url/d14623a56806255e013533a79049a486adce07848034b74342bbeee33ca5b478) (0/97 malicious)
  * [http://bathcollege.ac.uk/](https://www.virustotal.com/gui/url/ada0bc0db09b86691e860beee188e089f972445cd3a4deae6b21cc7bba9ab72b) (0/92 malicious)
  * [https://bathcollege.ac.uk/acl](https://www.virustotal.com/gui/url/e6b1224aabf2795080224d264b3d88f546c2ed9dde3bdd85050b864e4f14a44b) (0/93 malicious)
* **IP Resolutions**:
  * [198.202.211.1](https://www.virustotal.com/gui/ip-address/198.202.211.1) (Resolved 2025-11-14)
  * [99.83.190.102](https://www.virustotal.com/gui/ip-address/99.83.190.102) (Resolved 2025-10-01)
  * [75.2.70.75](https://www.virustotal.com/gui/ip-address/75.2.70.75) (Resolved 2025-07-03)
  * [31.210.130.88](https://www.virustotal.com/gui/ip-address/31.210.130.88) (Resolved 2019-11-22)
* **Active Subdomains**:
  * Student & Portal Services: [proportal.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/proportal.bathcollege.ac.uk), [promonitor.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/promonitor.bathcollege.ac.uk), [apply.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/apply.bathcollege.ac.uk), [moodle1920.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/moodle1920.bathcollege.ac.uk)
  * Identity & Internal IT: [prosolution-sso.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/prosolution-sso.bathcollege.ac.uk), [gp-ccc.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/gp-ccc.bathcollege.ac.uk), [staffchangeit.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/staffchangeit.bathcollege.ac.uk), [itservices.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/itservices.bathcollege.ac.uk), [gp-svc.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/gp-svc.bathcollege.ac.uk), [desktop.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/desktop.bathcollege.ac.uk), [test.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/test.bathcollege.ac.uk), [payroll.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/payroll.bathcollege.ac.uk)
  * Community & Alumni: [alumni.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/alumni.bathcollege.ac.uk), [alumni2.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/alumni2.bathcollege.ac.uk)

### 3. [citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/citybathcoll.ac.uk)
* **Verdict**: 0/91 security vendors flagged (UNDETECTED).
* **Associated Clean URLs**:
  * [http://citybathcoll.ac.uk/](https://www.virustotal.com/gui/url/e85fe2bd01673c784e7f113ebe59f95dd5e23c3f0f89054f0872766a29400f29) (0/93 malicious)
  * [http://www.citybathcoll.ac.uk/](https://www.virustotal.com/gui/url/aeacb5cecde56158b7df0ebcd5282a396840727ac46512f873d5333fa9792065) (0/91 malicious)
  * [da9976e20883c2d622189e5bbca67dc23fe4937fb844c0266157a5a46f7434ca](https://www.virustotal.com/gui/url/da9976e20883c2d622189e5bbca67dc23fe4937fb844c0266157a5a46f7434ca) (Undetected URL Resource)
* **IP Resolutions**:
  * [31.210.130.88](https://www.virustotal.com/gui/ip-address/31.210.130.88) (Resolved 2019-10-27)
* **Active Subdomains**:
  * Infrastructure Hostnames: [saturn.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/saturn.citybathcoll.ac.uk), [titan.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/titan.citybathcoll.ac.uk), [bamberga.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/bamberga.citybathcoll.ac.uk), [hedwig.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/hedwig.citybathcoll.ac.uk)
  * Mail & Network Services: [smtp.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/smtp.citybathcoll.ac.uk), [mail.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/mail.citybathcoll.ac.uk), [email.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/email.citybathcoll.ac.uk), [ns0.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/ns0.citybathcoll.ac.uk), [nat.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/nat.citybathcoll.ac.uk)
  * Web & VLE: [blog.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/blog.citybathcoll.ac.uk), [desktop.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/desktop.citybathcoll.ac.uk), [staffportal.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/staffportal.citybathcoll.ac.uk), [vle.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/vle.citybathcoll.ac.uk), [www.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/www.citybathcoll.ac.uk)

### 4. [nortcoll.ac.uk](https://www.virustotal.com/gui/domain/nortcoll.ac.uk)
* **Verdict**: 0/91 security vendors flagged (UNDETECTED).
* **Active Subdomains**:
  * Remote Access & Identity: [nrcvpn.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/nrcvpn.nortcoll.ac.uk), [gateway.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/gateway.nortcoll.ac.uk), [idp.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/idp.nortcoll.ac.uk), [autodiscover.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.nortcoll.ac.uk)
  * Academic Services & Web Interfaces: [portal.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/portal.nortcoll.ac.uk), [broadcast.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/broadcast.nortcoll.ac.uk), [spp.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/spp.nortcoll.ac.uk), [profile.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/profile.nortcoll.ac.uk), [network.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/network.nortcoll.ac.uk), [mobile.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/mobile.nortcoll.ac.uk), [info.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/info.nortcoll.ac.uk), [sites.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/sites.nortcoll.ac.uk), [nrc.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/nrc.nortcoll.ac.uk), [post.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/post.nortcoll.ac.uk), [m.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/m.nortcoll.ac.uk)

---

## Target (DOMAIN): [bathcoll.ac.uk](https://www.virustotal.com/gui/domain/bathcoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [bathcollege.ac.uk](https://www.virustotal.com/gui/domain/bathcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.bathcollege.ac.uk/](https://www.virustotal.com/gui/url/c822469fb8d072bd16fcbd803ba9f1c044f45536b0ee920fe15cde2a877b7f74) *(Verdict: 0/92 malicious)*
  - [https://bathcollege.ac.uk/](https://www.virustotal.com/gui/url/464bf80054100edd9985afcd647cbc87a9a9ae1f059f60e90d250c351220c11d) *(Verdict: 0/92 malicious)*
  - [https://apply.bathcollege.ac.uk/](https://www.virustotal.com/gui/url/b2b6f86651f9a277f59a16f269bd64d8e765f3e1c43b46e64a3585673e95a5dd) *(Verdict: 0/95 malicious)*
  - [http://video.bathcollege.ac.uk/](https://www.virustotal.com/gui/url/dc6c45d318bc57b56855002270c538c363026993ae4ed6ecef1667ec6ab80b9e) *(Verdict: 0/98 malicious)*
  - [https://video.bathcollege.ac.uk/](https://www.virustotal.com/gui/url/d14623a56806255e013533a79049a486adce07848034b74342bbeee33ca5b478) *(Verdict: 0/97 malicious)*
  - [http://bathcollege.ac.uk/](https://www.virustotal.com/gui/url/ada0bc0db09b86691e860beee188e089f972445cd3a4deae6b21cc7bba9ab72b) *(Verdict: 0/92 malicious)*
  - [https://bathcollege.ac.uk/acl](https://www.virustotal.com/gui/url/e6b1224aabf2795080224d264b3d88f546c2ed9dde3bdd85050b864e4f14a44b) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [198.202.211.1](https://www.virustotal.com/gui/ip-address/198.202.211.1) *(Date: 2025-11-14)*
  - [99.83.190.102](https://www.virustotal.com/gui/ip-address/99.83.190.102) *(Date: 2025-10-01)*
  - [75.2.70.75](https://www.virustotal.com/gui/ip-address/75.2.70.75) *(Date: 2025-07-03)*
  - [31.210.130.88](https://www.virustotal.com/gui/ip-address/31.210.130.88) *(Date: 2019-11-22)*
- **Subdomains**:
  - [proportal.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/proportal.bathcollege.ac.uk)
  - [promonitor.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/promonitor.bathcollege.ac.uk)
  - [bathcollege.ac.uk](https://www.virustotal.com/gui/domain/bathcollege.ac.uk)
  - [prosolution-sso.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/prosolution-sso.bathcollege.ac.uk)
  - [gp-ccc.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/gp-ccc.bathcollege.ac.uk)
  - [staffchangeit.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/staffchangeit.bathcollege.ac.uk)
  - [itservices.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/itservices.bathcollege.ac.uk)
  - [gp-svc.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/gp-svc.bathcollege.ac.uk)
  - [desktop.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/desktop.bathcollege.ac.uk)
  - [test.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/test.bathcollege.ac.uk)
  - [alumni2.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/alumni2.bathcollege.ac.uk)
  - [payroll.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/payroll.bathcollege.ac.uk)
  - [moodle1920.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/moodle1920.bathcollege.ac.uk)
  - [alumni.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/alumni.bathcollege.ac.uk)
  - [apply.bathcollege.ac.uk](https://www.virustotal.com/gui/domain/apply.bathcollege.ac.uk)
---
## Target (DOMAIN): [citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/citybathcoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://citybathcoll.ac.uk/](https://www.virustotal.com/gui/url/e85fe2bd01673c784e7f113ebe59f95dd5e23c3f0f89054f0872766a29400f29) *(Verdict: 0/93 malicious)*
  - [http://www.citybathcoll.ac.uk/](https://www.virustotal.com/gui/url/aeacb5cecde56158b7df0ebcd5282a396840727ac46512f873d5333fa9792065) *(Verdict: 0/91 malicious)*
  - [da9976e20883c2d622189e5bbca67dc23fe4937fb844c0266157a5a46f7434ca](https://www.virustotal.com/gui/url/da9976e20883c2d622189e5bbca67dc23fe4937fb844c0266157a5a46f7434ca) *(Verdict: Undetected)*
- **IP / Domain Resolutions**:
  - [31.210.130.88](https://www.virustotal.com/gui/ip-address/31.210.130.88) *(Date: 2019-10-27)*
- **Subdomains**:
  - [citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/citybathcoll.ac.uk)
  - [saturn.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/saturn.citybathcoll.ac.uk)
  - [nat.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/nat.citybathcoll.ac.uk)
  - [blog.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/blog.citybathcoll.ac.uk)
  - [ns0.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/ns0.citybathcoll.ac.uk)
  - [smtp.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/smtp.citybathcoll.ac.uk)
  - [bamberga.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/bamberga.citybathcoll.ac.uk)
  - [desktop.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/desktop.citybathcoll.ac.uk)
  - [email.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/email.citybathcoll.ac.uk)
  - [hedwig.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/hedwig.citybathcoll.ac.uk)
  - [mail.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/mail.citybathcoll.ac.uk)
  - [staffportal.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/staffportal.citybathcoll.ac.uk)
  - [titan.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/titan.citybathcoll.ac.uk)
  - [vle.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/vle.citybathcoll.ac.uk)
  - [www.citybathcoll.ac.uk](https://www.virustotal.com/gui/domain/www.citybathcoll.ac.uk)
---
## Target (DOMAIN): [nortcoll.ac.uk](https://www.virustotal.com/gui/domain/nortcoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [portal.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/portal.nortcoll.ac.uk)
  - [nrcvpn.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/nrcvpn.nortcoll.ac.uk)
  - [gateway.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/gateway.nortcoll.ac.uk)
  - [broadcast.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/broadcast.nortcoll.ac.uk)
  - [autodiscover.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.nortcoll.ac.uk)
  - [spp.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/spp.nortcoll.ac.uk)
  - [profile.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/profile.nortcoll.ac.uk)
  - [network.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/network.nortcoll.ac.uk)
  - [mobile.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/mobile.nortcoll.ac.uk)
  - [info.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/info.nortcoll.ac.uk)
  - [sites.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/sites.nortcoll.ac.uk)
  - [idp.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/idp.nortcoll.ac.uk)
  - [nrc.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/nrc.nortcoll.ac.uk)
  - [post.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/post.nortcoll.ac.uk)
  - [m.nortcoll.ac.uk](https://www.virustotal.com/gui/domain/m.nortcoll.ac.uk)
---