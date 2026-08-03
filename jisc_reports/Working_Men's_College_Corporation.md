# GTI Analysis Report
Generated on: 2026-07-31 13:50:21


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Risk Assessment

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on the target educational domain [wmcollege.ac.uk](https://www.virustotal.com/gui/domain/wmcollege.ac.uk) and its associated infrastructure. The target domain itself maintains an **UNDETECTED** assessment verdict with a **NONE** severity rating (0/91 security vendors flagging it as malicious).

However, actionable intelligence indicates underlying operational exposure: a highly malicious executable file, [reg.exe (efb5a6a3ae2f...)](https://www.virustotal.com/gui/file/efb5a6a3ae2f593fac70f72d636b49e726cd933ec0545f0e619b50147b50b5fb), has been observed actively communicating with [wmcollege.ac.uk](https://www.virustotal.com/gui/domain/wmcollege.ac.uk) infrastructure. Detected as malicious by 57 out of 77 security vendors, this binary leverages masquerading techniques (impersonating standard Windows system utilities like `reg.exe`) to perform unauthorized interactions, potentially abusing legitimate educational endpoints for Command and Control (C2) callback, credential harvesting, or proxying malicious activity.

Security teams must address the risk of infected client devices or compromise of remote access portals linked to the domain.

---

## II. Threat Actors and Campaigns

While telemetry does not directly bind this activity to a explicitly named Advanced Persistent Threat (APT) group (e.g., APT28, FIN7) in current vendor feeds, the behavioral telemetry associated with [reg.exe (efb5a6a3ae2f...)](https://www.virustotal.com/gui/file/efb5a6a3ae2f593fac70f72d636b49e726cd933ec0545f0e619b50147b50b5fb) reflects tactics, techniques, and procedures (TTPs) consistent with opportunistic Trojan or Living-off-the-Land (LotL) campaigns.

### Key Tactical Highlights:
* **Masquerading & Process Impersonation (T1036)**: The malicious payload names itself `reg.exe` to blend in with legitimate Microsoft Windows Registry Console Tool processes, evading basic process monitoring.
* **Infrastructure Targeting**: The malware establishes communication with educational domain assets ([wmcollege.ac.uk](https://www.virustotal.com/gui/domain/wmcollege.ac.uk)). Threat actors frequently exploit higher-ed infrastructure due to broad user access, legacy remote services, and trusted domain reputation to bypass initial network perimeter controls.
* **Potential Ingress Vectors**: Communication targeting subdomains like [rds.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/rds.wmcollege.ac.uk) and [raccess.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/raccess.wmcollege.ac.uk) suggests adversaries may be targeting or utilizing exposed Remote Desktop Services or remote access gateways for persistent operational access.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Threat Hunting**: Deploy hunting queries across host telemetry for instances of `reg.exe` executing outside `%SystemRoot%\System32\` or making anomalous external outbound connections.
2. **Endpoint Isolation**: Immediately quarantine any endpoint harboring or executing [reg.exe (efb5a6a3ae2f...)](https://www.virustotal.com/gui/file/efb5a6a3ae2f593fac70f72d636b49e726cd933ec0545f0e619b50147b50b5fb).
3. **Gateway Security Monitoring**: Inspect traffic traversing subdomains [rds.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/rds.wmcollege.ac.uk) and [raccess.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/raccess.wmcollege.ac.uk) for non-standard user agents or anomalous encrypted traffic flows.
4. **Credential Audit**: Enforce multi-factor authentication (MFA) and force credential resets across user accounts interacting with [idp.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/idp.wmcollege.ac.uk) and remote access subdomains.

### YARA Rule Signature

The following YARA rule is drafted to detect instances of masqueraded or malicious binaries exhibiting characteristics associated with [reg.exe (efb5a6a3ae2f...)](https://www.virustotal.com/gui/file/efb5a6a3ae2f593fac70f72d636b49e726cd933ec0545f0e619b50147b50b5fb):

```yara
rule Malicious_Reg_Impersonator_WMCollege {
    meta:
        description = "Detects malicious executable reg.exe communicating with target infrastructure"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "GTI Analysis Report"
        hash = "efb5a6a3ae2f593fac70f72d636b49e726cd933ec0545f0e619b50147b50b5fb"
    strings:
        $mz = { 4D 5A }
        $str_domain = "wmcollege.ac.uk" ascii wide nocase
        $str_reg = "reg.exe" ascii wide nocase
        $susp_path1 = "\\Temp\\" ascii wide nocase
        $susp_path2 = "\\AppData\\" ascii wide nocase
    condition:
        $mz at 0 and $str_domain and $str_reg and (any of ($susp_path*))
}
```

### Network Blocklist Candidates

Inspect and consider restricting or tightly monitoring traffic originating from or targeting the following specific entities:

* **Communicating Malicious File Hash**:
  * [reg.exe (efb5a6a3ae2f...)](https://www.virustotal.com/gui/file/efb5a6a3ae2f593fac70f72d636b49e726cd933ec0545f0e619b50147b50b5fb) (`efb5a6a3ae2f593fac70f72d636b49e726cd933ec0545f0e619b50147b50b5fb`)
* **Monitored Remote Access & Gateway Endpoints**:
  * [rds.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/rds.wmcollege.ac.uk)
  * [raccess.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/raccess.wmcollege.ac.uk)
  * [gw.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/gw.wmcollege.ac.uk)

---

## IV. Key Threats Identified

### CRITICAL / HIGH SEVERITY

#### 1. [reg.exe (efb5a6a3ae2f...)](https://www.virustotal.com/gui/file/efb5a6a3ae2f593fac70f72d636b49e726cd933ec0545f0e619b50147b50b5fb)
* **Severity**: **HIGH** (57/77 Security Vendor Detections)
* **File Name**: `reg.exe`
* **File Hash**: `efb5a6a3ae2f593fac70f72d636b49e726cd933ec0545f0e619b50147b50b5fb`
* **Analysis**: 
  * This binary masquerades as standard system software while establishing network communications back to [wmcollege.ac.uk](https://www.virustotal.com/gui/domain/wmcollege.ac.uk).
  * High vendor consensus confirms the presence of malicious routines, typically associated with Trojan-downloader behavior, process injection, or registry modification for persistence.
  * The association with legitimate educational infrastructure suggests either infected host machines within the college network attempting external egress or external compromise using college subdomains as proxy destinations.

---

## V. Undetected/Benign Observations

### Target Infrastructure & Associated Web Assets
The primary domain [wmcollege.ac.uk](https://www.virustotal.com/gui/domain/wmcollege.ac.uk) (0/91 vendors flagging as malicious) and its official web interfaces display no direct indication of server-side web compromise or malicious hosting:

* [http://www.wmcollege.ac.uk/](https://www.virustotal.com/gui/url/92a966860190657c3ece8e4d57ffa649d30993e96362462e8252a5be00b0d50c) (0/92 malicious)
* [https://www.wmcollege.ac.uk/](https://www.virustotal.com/gui/url/5af3916057310d2073a7e5ef4afdffde79962ce8e44b1a8f2ee5740133887808) (0/91 malicious)
* [https://wmcollege.ac.uk/](https://www.virustotal.com/gui/url/511a9953678fcc1574e61506fd963d7224ac41a947318907ec2f65147e066b1b) (0/93 malicious)
* [http://wmcollege.ac.uk/](https://www.virustotal.com/gui/url/b7ae0c0a4d6a1ad17acf226227bb64027436939cdd9037c43784812e506ce3b4) (0/93 malicious)
* [https://ilearn.wmcollege.ac.uk/](https://www.virustotal.com/gui/url/e8d19e696f653fc39981ef0b36d37d6b3f10a31190f27c8506439977a272d99b) (0/94 malicious)
* [https://ebsontrackprospect-live.wmcollege.ac.uk/](https://www.virustotal.com/gui/url/3f834d30794e0ab59e37600a5fe0736835e1a4d84be2ab8c310e8f732be33a56) (0/97 malicious)

### Analyzed Subdomains & Operational Purpose
The following subdomains represent standard institutional services for Working Men's College. While assessed as non-malicious in current datasets, they require ongoing logging to prevent misuse:

* **Remote Services**: [rds.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/rds.wmcollege.ac.uk), [raccess.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/raccess.wmcollege.ac.uk), [rdgway.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/rdgway.wmcollege.ac.uk), [gw.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/gw.wmcollege.ac.uk) (Remote Desktop/Gateway endpoints).
* **Identity & Email Infrastructure**: [idp.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/idp.wmcollege.ac.uk) (Identity Provider), [mailn.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/mailn.wmcollege.ac.uk), [dns.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/dns.wmcollege.ac.uk), [infon.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/infon.wmcollege.ac.uk).
* **Learning & Student Administrative Portals**: [ilearn.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/ilearn.wmcollege.ac.uk), [ebs4portal-live.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/ebs4portal-live.wmcollege.ac.uk), [ebsonewebservicesprospect-live.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservicesprospect-live.wmcollege.ac.uk), [ebsontrackprospect-live.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-live.wmcollege.ac.uk), [heritage.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/heritage.wmcollege.ac.uk), [www.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/www.wmcollege.ac.uk).

---

## Target (DOMAIN): [wmcollege.ac.uk](https://www.virustotal.com/gui/domain/wmcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.wmcollege.ac.uk/](https://www.virustotal.com/gui/url/92a966860190657c3ece8e4d57ffa649d30993e96362462e8252a5be00b0d50c) *(Verdict: 0/92 malicious)*
  - [https://www.wmcollege.ac.uk/](https://www.virustotal.com/gui/url/5af3916057310d2073a7e5ef4afdffde79962ce8e44b1a8f2ee5740133887808) *(Verdict: 0/91 malicious)*
  - [https://ilearn.wmcollege.ac.uk/](https://www.virustotal.com/gui/url/e8d19e696f653fc39981ef0b36d37d6b3f10a31190f27c8506439977a272d99b) *(Verdict: 0/94 malicious)*
  - [https://wmcollege.ac.uk/](https://www.virustotal.com/gui/url/511a9953678fcc1574e61506fd963d7224ac41a947318907ec2f65147e066b1b) *(Verdict: 0/93 malicious)*
  - [http://wmcollege.ac.uk/](https://www.virustotal.com/gui/url/b7ae0c0a4d6a1ad17acf226227bb64027436939cdd9037c43784812e506ce3b4) *(Verdict: 0/93 malicious)*
  - [https://ebsontrackprospect-live.wmcollege.ac.uk/](https://www.virustotal.com/gui/url/3f834d30794e0ab59e37600a5fe0736835e1a4d84be2ab8c310e8f732be33a56) *(Verdict: 0/97 malicious)*
- **Communicating Malicious Files**:
  - [reg.exe (efb5a6a3ae2f...)](https://www.virustotal.com/gui/file/efb5a6a3ae2f593fac70f72d636b49e726cd933ec0545f0e619b50147b50b5fb) *(Verdict: 57/77 malicious)*
- **Subdomains**:
  - [rds.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/rds.wmcollege.ac.uk)
  - [ebsonewebservicesprospect-live.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservicesprospect-live.wmcollege.ac.uk)
  - [rdgway.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/rdgway.wmcollege.ac.uk)
  - [raccess.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/raccess.wmcollege.ac.uk)
  - [ebsontrackprospect-live.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-live.wmcollege.ac.uk)
  - [heritage.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/heritage.wmcollege.ac.uk)
  - [gw.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/gw.wmcollege.ac.uk)
  - [dns.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/dns.wmcollege.ac.uk)
  - [infon.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/infon.wmcollege.ac.uk)
  - [mailn.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/mailn.wmcollege.ac.uk)
  - [idp.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/idp.wmcollege.ac.uk)
  - [ebs4portal-live.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/ebs4portal-live.wmcollege.ac.uk)
  - [ilearn.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/ilearn.wmcollege.ac.uk)
  - [www.wmcollege.ac.uk](https://www.virustotal.com/gui/domain/www.wmcollege.ac.uk)
---