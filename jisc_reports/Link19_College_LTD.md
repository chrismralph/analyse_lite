# GTI Analysis Report
Generated on: 2026-07-31 13:14:44


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

This Executive Risk Report provides a detailed Cyber Threat Intelligence (CTI) assessment of the domain target **[link19college.ac.uk](https://www.virustotal.com/gui/domain/link19college.ac.uk)** and its related hosting infrastructure based on aggregated global threat intelligence data.

As of the latest assessment, **[link19college.ac.uk](https://www.virustotal.com/gui/domain/link19college.ac.uk)** maintains a clean operational record across global security engines, with **0 out of 91 security vendors** registering any malicious or suspicious activity. The overall severity score for this domain is categorized as **NONE**, and its assessment verdict is classified as **UNDETECTED / BENIGN**.

Analysis of the underlying resolution history indicates that the domain relies on standard public hosting providers, resolving to **[185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107)** (recorded in August 2024) and historically to AWS infrastructure at **[54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28)** (recorded in October 2019). Its associated subdomain **[www.link19college.ac.uk](https://www.virustotal.com/gui/domain/www.link19college.ac.uk)** mirrors this benign baseline profile. At present, there is no evidence of domain compromise, malicious payload delivery, or association with active cyber threats.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry, **no Threat Actors or cybercrime campaigns** have been identified as linked to **[link19college.ac.uk](https://www.virustotal.com/gui/domain/link19college.ac.uk)** or its infrastructure components (**[185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107)** and **[54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28)**).

* **Advanced Persistent Threat (APT) Correlation**: None identified.
* **Cybercrime/Phishing Operations**: No active phishing campaigns or credential harvesting operations are attributed to this target or its child subdomain **[www.link19college.ac.uk](https://www.virustotal.com/gui/domain/www.link19college.ac.uk)**.
* **Command and Control (C2) Activity**: The infrastructure exhibits no known communication channels associated with malicious botnets or malware C2 networks.

---

## III. Actionable Summary

### Priority Remediation & Defensive Recommendations

1. **Maintain Standard Monitoring Routine**: Because **[link19college.ac.uk](https://www.virustotal.com/gui/domain/link19college.ac.uk)** exhibits a clean score, no aggressive block actions are required at this time. Standard passive DNS and endpoint security monitoring should be maintained.
2. **Domain Hijacking & Typosquatting Sentinel**: Implement passive DNS monitoring to detect potential typosquatting or brand impersonation attempts targeting **[link19college.ac.uk](https://www.virustotal.com/gui/domain/link19college.ac.uk)** or **[www.link19college.ac.uk](https://www.virustotal.com/gui/domain/www.link19college.ac.uk)**.
3. **Infrastructure Auditing**: Regularly verify hosting configurations on **[185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107)** to ensure web services remain properly secured against third-party exploitation or unauthorized sub-domain takeovers.

### Draft YARA Rule Syntax

The following YARA rule is drafted to detect potential references to this infrastructure in enterprise endpoint telemetry or suspicious web scripts:

```yara
rule Infrastructure_Detection_Link19College
{
    meta:
        description = "Detects references to link19college domain infrastructure in memory or artifacts"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        reference = "Internal Threat Intelligence Assessment"

    strings:
        $domain_main = "link19college.ac.uk" ascii wide nocase
        $domain_sub = "www.link19college.ac.uk" ascii wide nocase
        $ip_recent = "185.230.63.107" ascii wide
        $ip_legacy = "54.194.24.28" ascii wide

    condition:
        any of ($domain_main, $domain_sub, $ip_recent, $ip_legacy)
}
```

### Network Monitoring & Blocklist Candidates

*Note: The following indicators are provided for passive logging and observation, rather than active firewall dropping, as vendor detections remain strictly zero (0/91).*

* **Domains**:
  * **[link19college.ac.uk](https://www.virustotal.com/gui/domain/link19college.ac.uk)**
  * **[www.link19college.ac.uk](https://www.virustotal.com/gui/domain/www.link19college.ac.uk)**
* **IP Addresses**:
  * **[185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107)** *(Hosting resolution - 2024)*
  * **[54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28)** *(Historical AWS resolution - 2019)*

---

## IV. Key Threats Identified

Threat analysis was performed across all submitted files, communication telemetry, and server responses related to **[link19college.ac.uk](https://www.virustotal.com/gui/domain/link19college.ac.uk)**. Findings are categorized below by severity:

### Critical Severity Threats
* *No critical threats identified.*

### High Severity Threats
* *No high severity threats identified.*

### Medium Severity Threats
* *No medium severity threats identified.*

### Low Severity Threats
* *No low severity threats identified.*

### Summary Matrix
| Threat Level | Count | Assessment |
| :--- | :--- | :--- |
| **Critical** | 0 | None detected in current dataset. |
| **High** | 0 | None detected in current dataset. |
| **Medium** | 0 | None detected in current dataset. |
| **Low** | 0 | None detected in current dataset. |
| **None / Benign** | 1 Target Domain | Confirmed 0/91 malicious vendor verdict. |

---

## V. Undetected/Benign Observations

A thorough investigation of the target domain and associated telemetry reveals benign institutional activity:

1. **Domain Assessment**:
   * Domain Name: **[link19college.ac.uk](https://www.virustotal.com/gui/domain/link19college.ac.uk)**
   * Subdomain: **[www.link19college.ac.uk](https://www.virustotal.com/gui/domain/www.link19college.ac.uk)**
   * **Context**: Represents a standard `.ac.uk` academic/educational domain in the United Kingdom. Vendor consensus is unanimous with **0/91 engine detections**, indicating no history of malicious hosting or web abuse.

2. **Infrastructure Telemetry**:
   * **[185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107)**: Active IP resolution registered on 2024-08-14. Belongs to a standard web hosting environment (Wix platform infrastructure), showing no suspicious IOC flags.
   * **[54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28)**: Historical resolution registered on 2019-10-20. Represents Amazon Web Services (AWS Ireland region) cloud hosting infrastructure previously utilized by the domain.

**Conclusion**: **[link19college.ac.uk](https://www.virustotal.com/gui/domain/link19college.ac.uk)** poses no active risk to the organization's environment. Routine automated logging is recommended.

---

## Target (DOMAIN): [link19college.ac.uk](https://www.virustotal.com/gui/domain/link19college.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107) *(Date: 2024-08-14)*
  - [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28) *(Date: 2019-10-20)*
- **Subdomains**:
  - [www.link19college.ac.uk](https://www.virustotal.com/gui/domain/www.link19college.ac.uk)
---