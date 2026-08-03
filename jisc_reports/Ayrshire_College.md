# GTI Analysis Report
Generated on: 2026-07-31 12:48:00


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Attack Surface Analysis

**Report Date:** 2026-07-31  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Focus Targets:** Academic Domains ([ayrcoll.ac.uk](https://www.virustotal.com/gui/domain/ayrcoll.ac.uk), [ayrshire.ac.uk](https://www.virustotal.com/gui/domain/ayrshire.ac.uk), [kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/kilmarnock.ac.uk), [sttc.ac.uk](https://www.virustotal.com/gui/domain/sttc.ac.uk), [supply-chain.ac.uk](https://www.virustotal.com/gui/domain/supply-chain.ac.uk))

---

## I. Executive Summary

A comprehensive threat landscape assessment was performed across five primary UK academic infrastructure domains: [ayrcoll.ac.uk](https://www.virustotal.com/gui/domain/ayrcoll.ac.uk), [ayrshire.ac.uk](https://www.virustotal.com/gui/domain/ayrshire.ac.uk), [kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/kilmarnock.ac.uk), [sttc.ac.uk](https://www.virustotal.com/gui/domain/sttc.ac.uk), and [supply-chain.ac.uk](https://www.virustotal.com/gui/domain/supply-chain.ac.uk). 

Across all evaluated targets, **0 out of 91+ security vendor engines flagged the domains or associated URLs as malicious**, resulting in an overall assessment verdict of **UNDETECTED** and a security severity of **NONE**.

While no active malicious activity, malware delivery, or command-and-control (C2) communication was identified in this telemetry dataset, analysis of associated subdomains reveals a broad remote administrative and identity service attack surface. Exposed high-value operational endpoints—such as identity management portals ([passwordmanager.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/passwordmanager.ayrshire.ac.uk), [sts.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/sts.kilmarnock.ac.uk)), virtual private networks ([vpnkk.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/vpnkk.ayrshire.ac.uk), [vpn.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/vpn.kilmarnock.ac.uk)), and remote access gateways ([storefront.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/storefront.ayrshire.ac.uk))—represent high-priority targets for external threat actors engaged in credential harvesting and targeted phishing.

---

## II. Threat Actors and Campaigns

Based on the aggregated VirusTotal / GTI intelligence data:
* **Identified Threat Actors:** None. No advanced persistent threat (APT) groups or financially motivated threat actors have been correlated with these infrastructure domains in the current dataset.
* **Active Threat Campaigns:** None. There are no ongoing spear-phishing campaigns, malware distribution networks, or C2 infrastructures directly mapped to the target domains at this time.

*Operational Context:* Higher education institutions are historically targeted by initial access brokers (IABs) and ransomware syndicates using credential theft and vulnerability exploitation against remote gateways. Continued monitoring of exposed identity endpoints remains mandatory despite the benign findings.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Enforce Multi-Factor Authentication (MFA) & Conditional Access:** Ensure strict phishing-resistant MFA is enforced on remote access gateways, including [vpnkk.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/vpnkk.ayrshire.ac.uk), [vpn.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/vpn.kilmarnock.ac.uk), and secure token services like [sts.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/sts.kilmarnock.ac.uk).
2. **Subdomain Hygiene & Attack Surface Reduction:** Perform periodic audits of exposed administrative subdomains such as [ayrshire-controller.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/ayrshire-controller.ayrshire.ac.uk), [ictservices.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/ictservices.ayrshire.ac.uk), and legacy communication protocols like [sip.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/sip.ayrshire.ac.uk) to restrict public visibility where unnecessary.
3. **HTTP to HTTPS Redirection:** Enforce TLS encryption across non-SSL endpoints such as [http://student.ayrshire.ac.uk/](https://www.virustotal.com/gui/url/06857ddb0dc63dfc8e735d4ab895fc398dff8535e491d64288547697674b80d7), [http://ayrshire.ac.uk/](https://www.virustotal.com/gui/url/0171179bdd2db3a63c22b37d67b3f798eeec438d63328091c8c636621337983d), and [http://kilmarnock.ac.uk/](https://www.virustotal.com/gui/url/0e50c1c389ed0d569b7a0deee10aae167e6b448f63fe73bee38c8f8c5b14c6e3) to prevent man-in-the-middle (MitM) eavesdropping.

### Proactive Threat Hunting Rule (YARA)
Because no malicious binaries were present in the target data, the following rule serves as a baseline proactive hunting construct designed to detect potential unauthorized web shell deployments on public web infrastructure:

```yara
rule Proactive_Academic_WebShell_Hunting {
    meta:
        description = "Proactive detection rule for generic web shell scripts targeting educational web portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Threat Hunting Baseline"
    strings:
        $p1 = "cscript.shell" ascii wide nocase
        $p2 = "eval(base64_decode(" ascii wide nocase
        $p3 = "System.Diagnostics.ProcessStartInfo" ascii wide nocase
        $p4 = "cmd.exe /c" ascii wide nocase
        $p5 = "/bin/sh -c" ascii wide nocase
    condition:
        2 of ($p*)
}
```

### Network Blocklist Candidates
* **Malicious IPs:** None identified in this dataset.
* **Malicious Domains / URLs:** None identified in this dataset.
* **Infrastructure Resolution Note:** Domain [ayrshire.ac.uk](https://www.virustotal.com/gui/domain/ayrshire.ac.uk) resolved to IP address [51.140.210.103](https://www.virustotal.com/gui/ip-address/51.140.210.103) (Microsoft Azure public cloud infrastructure). This IP is evaluated as benign and is **not** recommended for blocking.

---

## IV. Key Threats Identified

### Critical & High Severity Threats
* **None Identified:** No critical or high-risk threats, payload drops, or malicious Command & Control (C2) domains were present in the provided dataset.

### Medium Severity Threats
* **None Identified.**

### Low Severity / Informational Risks
* **Exposed Sensitive Service Endpoints:** Public availability of sensitive enterprise service names (e.g., [passwordmanager.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/passwordmanager.ayrshire.ac.uk), [vpnkk.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/vpnkk.ayrshire.ac.uk), and [vpn.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/vpn.kilmarnock.ac.uk)) provides adversary intelligence during reconnaissance phases (MITRE ATT&CK T1595 - Active Scanning).

---

## V. Undetected/Benign Observations

The intelligence assessment confirmed that all targets and associated endpoints currently display clean reputations across global security vendors. Below is the breakdown of verified benign infrastructure:

### 1. Primary Academic Domains & Root Infrastructure
* [ayrcoll.ac.uk](https://www.virustotal.com/gui/domain/ayrcoll.ac.uk) (Verdict: 0/91 Malicious)
* [ayrshire.ac.uk](https://www.virustotal.com/gui/domain/ayrshire.ac.uk) (Verdict: 0/91 Malicious)
* [kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/kilmarnock.ac.uk) (Verdict: 0/91 Malicious)
* [sttc.ac.uk](https://www.virustotal.com/gui/domain/sttc.ac.uk) (Verdict: 0/91 Malicious)
* [supply-chain.ac.uk](https://www.virustotal.com/gui/domain/supply-chain.ac.uk) (Verdict: 0/91 Malicious)

### 2. Evaluated URLs & Web Services
All surveyed web endpoints evaluated as clean with zero malicious flags:
* [https://ayrshire.ac.uk/](https://www.virustotal.com/gui/url/2974cf34fc331de35561c3b5b934cfa865e9eba3307f5ea3371147080996e315) (0/92)
* [http://student.ayrshire.ac.uk/](https://www.virustotal.com/gui/url/06857ddb0dc63dfc8e735d4ab895fc398dff8535e491d64288547697674b80d7) (0/91)
* [https://www1.ayrshire.ac.uk/](https://www.virustotal.com/gui/url/3da17359e83a9014e319db6b265c5e761b08daeed310d958aa1de989e8c062da) (0/92)
* [https://www.ayrshire.ac.uk/](https://www.virustotal.com/gui/url/4d0cddf4fffa72c7425d0692dd36b63635e8a7ebdc578a27ab00ee59da14be34) (0/92)
* [http://ayrshire.ac.uk/](https://www.virustotal.com/gui/url/0171179bdd2db3a63c22b37d67b3f798eeec438d63328091c8c636621337983d) (0/92)
* [http://www1.ayrshire.ac.uk/](https://www.virustotal.com/gui/url/962a15075a67dd4e637e8f1290a3b4dc37908246ee8885c6c68c91ce56cb1ec2) (0/92)
* [https://studentfunding.ayrshire.ac.uk/](https://www.virustotal.com/gui/url/543f2514ed7a6e181db9533e20293bd9afd172b01f3f6b2d54252af86053d8db) (0/92)
* [https://ess.ayrshire.ac.uk/](https://www.virustotal.com/gui/url/cb06f2f184e085fb5c6740337bcb087bb362db2724b3f2e0ac5768db3c6e7376) (0/91)
* [https://careers.ayrshire.ac.uk/](https://www.virustotal.com/gui/url/0934d8c1fd1ce6b0c06d86c2eace5141bb81c1b1c21c139b4b6985b0ce18dcff) (0/94)
* [http://www.ayrshire.ac.uk/](https://www.virustotal.com/gui/url/04a798be435b01336ab12e6d3ebbff83692277d4e14672e1b4dafb10a3a80065) (0/94)
* [http://studentfunding.ayrshire.ac.uk/](https://www.virustotal.com/gui/url/4b7bdf4207dff099828910b83cb67df3af07f97983d77cf5f1cadde1eefa6ffe) (0/97)
* [https://ac-websites.college.kilmarnock.ac.uk/](https://www.virustotal.com/gui/url/397a76652a7ad999a2831b4b64268420c1cd1b94204740fb0ffe22af7737af6f) (0/96)
* [http://kilmarnock.ac.uk/](https://www.virustotal.com/gui/url/0e50c1c389ed0d569b7a0deee10aae167e6b448f63fe73bee38c8f8c5b14c6e3) (0/71)

### 3. Enumerated Subdomains
* **Ayr College:** [vle.ayrcoll.ac.uk](https://www.virustotal.com/gui/domain/vle.ayrcoll.ac.uk), [mailscanner.ayrcoll.ac.uk](https://www.virustotal.com/gui/domain/mailscanner.ayrcoll.ac.uk), [www.ayrcoll.ac.uk](https://www.virustotal.com/gui/domain/www.ayrcoll.ac.uk).
* **Ayrshire College:** [elevate.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/elevate.ayrshire.ac.uk), [staffdevelopment.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/staffdevelopment.ayrshire.ac.uk), [passwordmanager.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/passwordmanager.ayrshire.ac.uk), [ayrshire-controller.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/ayrshire-controller.ayrshire.ac.uk), [ictservices.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/ictservices.ayrshire.ac.uk), [link.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/link.ayrshire.ac.uk), [vpnkk.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/vpnkk.ayrshire.ac.uk), [cardexchange.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/cardexchange.ayrshire.ac.uk), [reportandsupport.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.ayrshire.ac.uk), [mypc.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/mypc.ayrshire.ac.uk), [lyncdiscover.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.ayrshire.ac.uk), [sip.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/sip.ayrshire.ac.uk), [staffintranet.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/staffintranet.ayrshire.ac.uk), [storefront.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/storefront.ayrshire.ac.uk).
* **Kilmarnock College:** [kcdns2.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/kcdns2.kilmarnock.ac.uk), [sts.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/sts.kilmarnock.ac.uk), [kconline.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/kconline.kilmarnock.ac.uk), [ayrshire-dns3.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/ayrshire-dns3.kilmarnock.ac.uk), [autodiscover.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.kilmarnock.ac.uk), [apply.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/apply.kilmarnock.ac.uk), [smtp2.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/smtp2.kilmarnock.ac.uk), [kcdns1.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/kcdns1.kilmarnock.ac.uk), [fedonline.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/fedonline.kilmarnock.ac.uk), [resource.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/resource.kilmarnock.ac.uk), [smtp.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/smtp.kilmarnock.ac.uk), [vpn.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/vpn.kilmarnock.ac.uk), [www1.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/www1.kilmarnock.ac.uk), [www.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/www.kilmarnock.ac.uk).

**Conclusion:** The targets demonstrate a benign posture across public threat intelligence repositories. Continued vigilance focused on identity endpoint protection and external perimeter defense is recommended to maintain this status.

---

## Target (DOMAIN): [ayrcoll.ac.uk](https://www.virustotal.com/gui/domain/ayrcoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [ayrcoll.ac.uk](https://www.virustotal.com/gui/domain/ayrcoll.ac.uk)
  - [vle.ayrcoll.ac.uk](https://www.virustotal.com/gui/domain/vle.ayrcoll.ac.uk)
  - [mailscanner.ayrcoll.ac.uk](https://www.virustotal.com/gui/domain/mailscanner.ayrcoll.ac.uk)
  - [www.ayrcoll.ac.uk](https://www.virustotal.com/gui/domain/www.ayrcoll.ac.uk)
---
## Target (DOMAIN): [ayrshire.ac.uk](https://www.virustotal.com/gui/domain/ayrshire.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ayrshire.ac.uk/](https://www.virustotal.com/gui/url/2974cf34fc331de35561c3b5b934cfa865e9eba3307f5ea3371147080996e315) *(Verdict: 0/92 malicious)*
  - [http://student.ayrshire.ac.uk/](https://www.virustotal.com/gui/url/06857ddb0dc63dfc8e735d4ab895fc398dff8535e491d64288547697674b80d7) *(Verdict: 0/91 malicious)*
  - [https://www1.ayrshire.ac.uk/](https://www.virustotal.com/gui/url/3da17359e83a9014e319db6b265c5e761b08daeed310d958aa1de989e8c062da) *(Verdict: 0/92 malicious)*
  - [https://www.ayrshire.ac.uk/](https://www.virustotal.com/gui/url/4d0cddf4fffa72c7425d0692dd36b63635e8a7ebdc578a27ab00ee59da14be34) *(Verdict: 0/92 malicious)*
  - [http://ayrshire.ac.uk/](https://www.virustotal.com/gui/url/0171179bdd2db3a63c22b37d67b3f798eeec438d63328091c8c636621337983d) *(Verdict: 0/92 malicious)*
  - [http://www1.ayrshire.ac.uk/](https://www.virustotal.com/gui/url/962a15075a67dd4e637e8f1290a3b4dc37908246ee8885c6c68c91ce56cb1ec2) *(Verdict: 0/92 malicious)*
  - [https://studentfunding.ayrshire.ac.uk/](https://www.virustotal.com/gui/url/543f2514ed7a6e181db9533e20293bd9afd172b01f3f6b2d54252af86053d8db) *(Verdict: 0/92 malicious)*
  - [https://ess.ayrshire.ac.uk/](https://www.virustotal.com/gui/url/cb06f2f184e085fb5c6740337bcb087bb362db2724b3f2e0ac5768db3c6e7376) *(Verdict: 0/91 malicious)*
  - [https://careers.ayrshire.ac.uk/](https://www.virustotal.com/gui/url/0934d8c1fd1ce6b0c06d86c2eace5141bb81c1b1c21c139b4b6985b0ce18dcff) *(Verdict: 0/94 malicious)*
  - [http://www.ayrshire.ac.uk/](https://www.virustotal.com/gui/url/04a798be435b01336ab12e6d3ebbff83692277d4e14672e1b4dafb10a3a80065) *(Verdict: 0/94 malicious)*
  - [http://studentfunding.ayrshire.ac.uk/](https://www.virustotal.com/gui/url/4b7bdf4207dff099828910b83cb67df3af07f97983d77cf5f1cadde1eefa6ffe) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [51.140.210.103](https://www.virustotal.com/gui/ip-address/51.140.210.103) *(Date: 2025-02-25)*
- **Subdomains**:
  - [ayrshire.ac.uk](https://www.virustotal.com/gui/domain/ayrshire.ac.uk)
  - [elevate.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/elevate.ayrshire.ac.uk)
  - [staffdevelopment.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/staffdevelopment.ayrshire.ac.uk)
  - [passwordmanager.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/passwordmanager.ayrshire.ac.uk)
  - [ayrshire-controller.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/ayrshire-controller.ayrshire.ac.uk)
  - [ictservices.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/ictservices.ayrshire.ac.uk)
  - [link.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/link.ayrshire.ac.uk)
  - [vpnkk.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/vpnkk.ayrshire.ac.uk)
  - [cardexchange.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/cardexchange.ayrshire.ac.uk)
  - [reportandsupport.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.ayrshire.ac.uk)
  - [mypc.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/mypc.ayrshire.ac.uk)
  - [lyncdiscover.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.ayrshire.ac.uk)
  - [sip.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/sip.ayrshire.ac.uk)
  - [staffintranet.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/staffintranet.ayrshire.ac.uk)
  - [storefront.ayrshire.ac.uk](https://www.virustotal.com/gui/domain/storefront.ayrshire.ac.uk)
---
## Target (DOMAIN): [kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/kilmarnock.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ac-websites.college.kilmarnock.ac.uk/](https://www.virustotal.com/gui/url/397a76652a7ad999a2831b4b64268420c1cd1b94204740fb0ffe22af7737af6f) *(Verdict: 0/96 malicious)*
  - [http://kilmarnock.ac.uk/](https://www.virustotal.com/gui/url/0e50c1c389ed0d569b7a0deee10aae167e6b448f63fe73bee38c8f8c5b14c6e3) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [kcdns2.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/kcdns2.kilmarnock.ac.uk)
  - [sts.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/sts.kilmarnock.ac.uk)
  - [kconline.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/kconline.kilmarnock.ac.uk)
  - [ayrshire-dns3.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/ayrshire-dns3.kilmarnock.ac.uk)
  - [autodiscover.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.kilmarnock.ac.uk)
  - [apply.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/apply.kilmarnock.ac.uk)
  - [smtp2.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/smtp2.kilmarnock.ac.uk)
  - [kcdns1.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/kcdns1.kilmarnock.ac.uk)
  - [fedonline.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/fedonline.kilmarnock.ac.uk)
  - [resource.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/resource.kilmarnock.ac.uk)
  - [smtp.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/smtp.kilmarnock.ac.uk)
  - [vpn.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/vpn.kilmarnock.ac.uk)
  - [www1.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/www1.kilmarnock.ac.uk)
  - [www.kilmarnock.ac.uk](https://www.virustotal.com/gui/domain/www.kilmarnock.ac.uk)
---
## Target (DOMAIN): [sttc.ac.uk](https://www.virustotal.com/gui/domain/sttc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [supply-chain.ac.uk](https://www.virustotal.com/gui/domain/supply-chain.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---