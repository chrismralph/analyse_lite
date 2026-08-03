# GTI Analysis Report
Generated on: 2026-07-31 13:19:07


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Target Domain:** [merthyr.ac.uk](https://www.virustotal.com/gui/domain/merthyr.ac.uk)  
**Assessment Date:** July 31, 2026  
**Overall Verdict:** UNDETECTED (0/91 Security Vendors)  
**Severity Assessment:** NONE / LOW RISK  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the core infrastructure and subdomains associated with [merthyr.ac.uk](https://www.virustotal.com/gui/domain/merthyr.ac.uk). Based on telemetry and multi-vendor aggregation from VirusTotal and Google Threat Intelligence (GTI), the target domain demonstrates an immaculate clean health status, receiving **0/91 security vendor flags** and a definitive verdict of **UNDETECTED**.

While no malicious files, active C2 communications, or malicious payloads were identified across the communicating infrastructure, the intelligence gathering phase uncovered a broad external digital footprint characteristic of a higher education institution. High-value operational infrastructure—including remote access portals, identity provider (IDP) endpoints, collaboration edges, and student management systems—was mapped. 

Although the operational threat level remains **NONE**, exposed administrative endpoints (e.g., VPNs, remote desktop interfaces, identity providers) inherent to educational environments represent high-value targets for credential harvesting, initial access brokers (IABs), and opportunistic threat actors. Continuous monitoring and defensive hardening of these legitimate interfaces are recommended.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
At the time of report generation, **no specific APT groups, ransomware syndicates, or cybercrime actors** have been directly associated with [merthyr.ac.uk](https://www.virustotal.com/gui/domain/merthyr.ac.uk) or its subdomains within the provided dataset.

### Campaign Analysis
There are **no active or historical malicious campaigns** linked to the URLs, files, or subdomains provided in this threat intelligence baseline. 

*Contextual Intelligence Note:* Educational sectors in the UK frequently face opportunistic campaigns involving phishing, credential harvesting targeting Shibboleth/Single Sign-On systems, and exploitation of unpatched remote access interfaces (such as SSL VPNs and Cisco Collaboration Edge tools). While no campaign activity currently targets this infrastructure, defensive posture should account for general sector-wide threat intelligence trends.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1. **Enforce Multi-Factor Authentication (MFA):** Mandate phishing-resistant MFA (e.g., FIDO2 / WebAuthn) across critical authentication subdomains, specifically [idp.merthyr.ac.uk](https://www.virustotal.com/gui/domain/idp.merthyr.ac.uk), [vpn.merthyr.ac.uk](https://www.virustotal.com/gui/domain/vpn.merthyr.ac.uk), and [remote.merthyr.ac.uk](https://www.virustotal.com/gui/domain/remote.merthyr.ac.uk).
2. **Restrict & Audit Remote Access Endpoints:** Secure high-risk administrative entry points such as [remote.merthyr.ac.uk](https://www.virustotal.com/gui/domain/remote.merthyr.ac.uk) and [collab-edge.merthyr.ac.uk](https://www.virustotal.com/gui/domain/collab-edge.merthyr.ac.uk) behind IP whitelisting or Zero Trust Network Access (ZTNA) solutions where applicable.
3. **Internal Server Isolation:** Audit internal operational nodes such as [mlqnps02.merthyr.ac.uk](https://www.virustotal.com/gui/domain/mlqnps02.merthyr.ac.uk) (Network Policy Server/RADIUS), [mlqtel16.merthyr.ac.uk](https://www.virustotal.com/gui/domain/mlqtel16.merthyr.ac.uk), and [mlqtel18.merthyr.ac.uk](https://www.virustotal.com/gui/domain/mlqtel18.merthyr.ac.uk) to ensure internal system hostname conventions are not unnecessarily publicly resolvable or exposed to the open internet.
4. **API Security:** Secure REST web service endpoints associated with [ebsrestwebservices.merthyr.ac.uk](https://www.virustotal.com/gui/domain/ebsrestwebservices.merthyr.ac.uk) via rate-limiting, strict CORS policies, and continuous API security monitoring.

### Draft YARA Rule
Although no malicious files were identified in this evaluation, the following proactive YARA rule is provided to detect potential credential harvesting templates or unauthorized web shell deployments targeting educational portal structures:

```yara
rule Detection_Academic_Portal_Credential_Harvesting {
    meta:
        description = "Proactive detection for malicious phishing templates targeting educational portal structures"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        target_entity = "Educational Domain Infrastructure"

    strings:
        $p1 = "learnerportal" ascii wide nocase
        $p2 = "ebsontrackprospect" ascii wide nocase
        $f1 = "type=\"password\"" ascii wide nocase
        $f2 = "action=\"http" ascii wide nocase
        $s1 = "eval(base64_decode" ascii wide
        $s2 = "passthru(" ascii wide

    condition:
        (any of ($p*)) and (all of ($f*)) or (any of ($s*))
}
```

### Network Blocklist Candidates
* **Malicious IPs:** None identified in dataset.
* **Malicious Domains:** None identified in dataset.

*Note: No blocking action is required for [merthyr.ac.uk](https://www.virustotal.com/gui/domain/merthyr.ac.uk) or its subdomains as all components are assessed as standard operational infrastructure.*

---

## IV. Key Threats Identified

A thorough review of the intelligence telemetry confirms that **no malicious files, malware binaries, trojans, or compromised documents** were identified. 

### Severity Breakdown:
* **Critical Severity:** 0 Threat Vectors Identified.
* **High Severity:** 0 Threat Vectors Identified.
* **Medium Severity:** 0 Threat Vectors Identified.
* **Low / Info Severity:** 0 Malicious Threat Vectors Identified.

---

## V. Undetected/Benign Observations

Analysis of the aggregated telemetry highlights 6 fully evaluated web resources (URLs) and 15 associated subdomains. All inspected objects returned clean verdicts across all security vendors. Below is a structured analysis of these legitimate organizational endpoints:

### 1. Primary Domains and HTTP/HTTPS Web Endpoints
The core web presence for the institution routes through standard protocol redirects and secure HTTP interfaces:
* [merthyr.ac.uk](https://www.virustotal.com/gui/domain/merthyr.ac.uk) (0/91 Vendors) – Primary root domain.
* [http://merthyr.ac.uk/](https://www.virustotal.com/gui/url/b1b4afa4a4a2b599da356b407f05e88bea60e005b6b9d32cc6bd0e95ca2410c3) (0/92 Vendors) – Standard HTTP entry point.
* [https://merthyr.ac.uk/](https://www.virustotal.com/gui/url/bfc355246e88dc4db9de53992cc6c657558043a45cc42687c605c97fd26fd938) (0/92 Vendors) – Standard HTTPS root entry point.
* [http://www.merthyr.ac.uk/](https://www.virustotal.com/gui/url/701cedc5dfd577767e31d10817926a48be6c6b016ed9757237ea6069e25fc55e) (0/92 Vendors) – Standard WWW HTTP portal.
* [https://www.merthyr.ac.uk/](https://www.virustotal.com/gui/url/da48274df89607eace79f4db23ddcb887e30514b8a2a1fce732011f7ae00c09b) (0/93 Vendors) – Standard WWW HTTPS portal.

### 2. Identity, Remote Access & Enterprise Infrastructure
These endpoints provide remote access capabilities and central identity management for staff and students:
* [idp.merthyr.ac.uk](https://www.virustotal.com/gui/domain/idp.merthyr.ac.uk) – Central Identity Provider (SSO/Shibboleth authentication service).
* [vpn.merthyr.ac.uk](https://www.virustotal.com/gui/domain/vpn.merthyr.ac.uk) – Virtual Private Network portal for secure perimeter access.
* [remote.merthyr.ac.uk](https://www.virustotal.com/gui/domain/remote.merthyr.ac.uk) – Gateway portal for remote desktop and employee remote access.
* [collab-edge.merthyr.ac.uk](https://www.virustotal.com/gui/domain/collab-edge.merthyr.ac.uk) – Collaboration Edge infrastructure (typically Cisco Expressway/Unified Communications).
* [cluster-e.merthyr.ac.uk](https://www.virustotal.com/gui/domain/cluster-e.merthyr.ac.uk) – Cluster communication infrastructure node.
* [mlqnps02.merthyr.ac.uk](https://www.virustotal.com/gui/domain/mlqnps02.merthyr.ac.uk) – Likely internal Network Policy Server (NPS) providing RADIUS/AAA services.

### 3. Student, Learner & Educational Management Services (EBS Platform)
The domain hosts several endpoints supporting Tribal EBS (Education Business Systems) for student administration and admissions:
* [learnerportal.merthyr.ac.uk](https://www.virustotal.com/gui/domain/learnerportal.merthyr.ac.uk) / [https://learnerportal.merthyr.ac.uk/](https://www.virustotal.com/gui/url/4b1ace0f1d98499a3d1eb48477ed54b6f61fc9d64528849ed006582a9230a23c) (0/94 Vendors) – Student self-service web interface.
* [ebsontrackprospect-ebslive.merthyr.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-ebslive.merthyr.ac.uk) / [https://ebsontrackprospect-ebslive.merthyr.ac.uk/](https://www.virustotal.com/gui/url/0bb4ed90f94036e449e99df7112239bf900461dc71e4d9ebdbba4f572c967433) (0/97 Vendors) – Student prospective management portal and live system interface.
* [ebsrestwebservices.merthyr.ac.uk](https://www.virustotal.com/gui/domain/ebsrestwebservices.merthyr.ac.uk) – RESTful API endpoints supporting student system integration.
* [enrol.merthyr.ac.uk](https://www.virustotal.com/gui/domain/enrol.merthyr.ac.uk) – Web portal for student course enrollment.

### 4. Campus Helpdesk & Technical Infrastructure Subdomains
Operational IT support, library management, and telephony resources mapped during domain expansion:
* [helpdesk.merthyr.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.merthyr.ac.uk) – IT service management and ticketing desk.
* [estateshelpdesk.merthyr.ac.uk](https://www.virustotal.com/gui/domain/estateshelpdesk.merthyr.ac.uk) – Facilities and estates ticketing interface.
* [netloansvr.merthyr.ac.uk](https://www.virustotal.com/gui/domain/netloansvr.merthyr.ac.uk) – Netloan PC booking and library session management server.
* [mlqtel16.merthyr.ac.uk](https://www.virustotal.com/gui/domain/mlqtel16.merthyr.ac.uk) – Internal IP telephony interface node.
* [mlqtel18.merthyr.ac.uk](https://www.virustotal.com/gui/domain/mlqtel18.merthyr.ac.uk) – Internal IP telephony interface node.

### Conclusion
The target domain [merthyr.ac.uk](https://www.virustotal.com/gui/domain/merthyr.ac.uk) presents no immediate indicators of compromise (IoCs) or malicious activity. Maintenance of existing perimeter controls, strict credential protection on [idp.merthyr.ac.uk](https://www.virustotal.com/gui/domain/idp.merthyr.ac.uk), and patch management across remote infrastructure remain the recommended operational baselines.

---

## Target (DOMAIN): [merthyr.ac.uk](https://www.virustotal.com/gui/domain/merthyr.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://merthyr.ac.uk/](https://www.virustotal.com/gui/url/b1b4afa4a4a2b599da356b407f05e88bea60e005b6b9d32cc6bd0e95ca2410c3) *(Verdict: 0/92 malicious)*
  - [http://www.merthyr.ac.uk/](https://www.virustotal.com/gui/url/701cedc5dfd577767e31d10817926a48be6c6b016ed9757237ea6069e25fc55e) *(Verdict: 0/92 malicious)*
  - [https://www.merthyr.ac.uk/](https://www.virustotal.com/gui/url/da48274df89607eace79f4db23ddcb887e30514b8a2a1fce732011f7ae00c09b) *(Verdict: 0/93 malicious)*
  - [https://learnerportal.merthyr.ac.uk/](https://www.virustotal.com/gui/url/4b1ace0f1d98499a3d1eb48477ed54b6f61fc9d64528849ed006582a9230a23c) *(Verdict: 0/94 malicious)*
  - [https://merthyr.ac.uk/](https://www.virustotal.com/gui/url/bfc355246e88dc4db9de53992cc6c657558043a45cc42687c605c97fd26fd938) *(Verdict: 0/92 malicious)*
  - [https://ebsontrackprospect-ebslive.merthyr.ac.uk/](https://www.virustotal.com/gui/url/0bb4ed90f94036e449e99df7112239bf900461dc71e4d9ebdbba4f572c967433) *(Verdict: 0/97 malicious)*
- **Subdomains**:
  - [learnerportal.merthyr.ac.uk](https://www.virustotal.com/gui/domain/learnerportal.merthyr.ac.uk)
  - [helpdesk.merthyr.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.merthyr.ac.uk)
  - [vpn.merthyr.ac.uk](https://www.virustotal.com/gui/domain/vpn.merthyr.ac.uk)
  - [remote.merthyr.ac.uk](https://www.virustotal.com/gui/domain/remote.merthyr.ac.uk)
  - [collab-edge.merthyr.ac.uk](https://www.virustotal.com/gui/domain/collab-edge.merthyr.ac.uk)
  - [cluster-e.merthyr.ac.uk](https://www.virustotal.com/gui/domain/cluster-e.merthyr.ac.uk)
  - [mlqtel18.merthyr.ac.uk](https://www.virustotal.com/gui/domain/mlqtel18.merthyr.ac.uk)
  - [mlqtel16.merthyr.ac.uk](https://www.virustotal.com/gui/domain/mlqtel16.merthyr.ac.uk)
  - [ebsrestwebservices.merthyr.ac.uk](https://www.virustotal.com/gui/domain/ebsrestwebservices.merthyr.ac.uk)
  - [mlqnps02.merthyr.ac.uk](https://www.virustotal.com/gui/domain/mlqnps02.merthyr.ac.uk)
  - [ebsontrackprospect-ebslive.merthyr.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-ebslive.merthyr.ac.uk)
  - [netloansvr.merthyr.ac.uk](https://www.virustotal.com/gui/domain/netloansvr.merthyr.ac.uk)
  - [idp.merthyr.ac.uk](https://www.virustotal.com/gui/domain/idp.merthyr.ac.uk)
  - [enrol.merthyr.ac.uk](https://www.virustotal.com/gui/domain/enrol.merthyr.ac.uk)
  - [estateshelpdesk.merthyr.ac.uk](https://www.virustotal.com/gui/domain/estateshelpdesk.merthyr.ac.uk)
---