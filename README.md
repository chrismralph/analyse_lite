# Analyse Lite (GTI Standalone Analysis Tool)

> [!IMPORTANT]
> **Project Upstreamed:** All of the advanced capabilities developed in `analyse-lite` (concurrent threading, bulk hash extraction, STIX graph deep-linking, and Gemini AI synthesis) have now been officially merged into the master `gti_tool` modular CLI. You can now execute these same operations natively using `python3 -m gti analyse`. This `analyse-lite` repository remains available as a lightweight, standalone reference implementation.

Analyse Lite is a standalone version of the `gti analyse` command from the modular Google Threat Intelligence (GTI) toolkit. It allows for independent analysis of files, domains, and bulk lists of file hashes using the VirusTotal / Google Threat Intelligence APIs—without requiring the full toolkit installation.

## Features

- **Standalone Execution:** Run independently outside the main GTI CLI structure.
- **Bulk Hash Analysis (NEW):** Submit unstructured text files containing file hashes (MD5, SHA-1, SHA-256). The tool will mathematically deduplicate them and perform lightning-fast concurrent lookups against the VT API.
- **Threat Actor & Campaign Enrichment (NEW):** If a file hash is determined to be malicious, Analyse Lite automatically queries further to identify any known Threat Actors or Campaigns associated with that artifact.
- **Gemini AI Risk Reporting (NEW):** Automatically synthesize the retrieved threat intelligence into a cohesive, executive-level Threat Risk Report using Google's `gemini-2.5-flash` model. The generated Markdown rigidly enforces a 5-part structure:
  1. Executive Summary
  2. Threat Actors & Campaigns
  3. Actionable Summary
  4. Key Threats Identified
  5. Undetected/Benign Observations
- **File & Domain Analysis:** Supports both direct binary file submission (for AI Code Insights) and domain re-analysis.
- **Smart Caching:** Local caching of results handles duplicate entries seamlessly and dramatically reduces API consumption to improve performance. Local caches are shared between `analyse-lite` and the master `gti_tool`.
- **Flexible Authentication:** Supports environment variables, credential files, or interactive visual obfuscated prompts (`getpass`).

## Single File vs. Bulk Processing

When you provide an actual file binary (e.g., a `.exe`, `.js`, or `.ps1` script) instead of a text file containing hashes, the tool shifts from a bulk-processing mode to a deep-analysis workflow.

### Comparison: Single File vs. Hash File
| Feature | Actual File Input | Hash File Input (`--hash-file`) |
| :--- | :--- | :--- |
| **Initial Step** | Reads binary and hashes locally. | Uses regex to extract hashes from text. |
| **Data Source** | Can upload the physical file for new insights. | Limited to metadata already known by the API. |
| **Speed** | Deep analysis; involves polling/uploading. | High-speed concurrent lookups. |

---

## Technical Process Workflow

Here is the step-by-step technical process that occurs:

### 1. Local Pre-Processing
- **SHA-256 Computation:** The tool immediately calculates a SHA-256 hash of the file's raw content. This ensures that the file is identified by its unique data rather than its filename.
- **Cache Lookup:** It checks your local directory (`~/.gti_tool/cache/analyse`) for a JSON file matching that hash. If a result exists and you haven't used the `--force` flag, the tool displays the cached data instantly to save API quota.

### 2. Reputation & Assessment Retrieval
- **Standard VT Lookup:** The tool queries the VirusTotal API to retrieve existing metadata, including the "last_analysis_stats" (vendor verdicts like 20/70 malicious) and the "gti_assessment" from Mandiant.
- **Relationship Enrichment:** If the file is flagged as malicious, the tool automatically performs secondary calls to identify any known Threat Actors or Campaigns associated with that specific file.

### 3. AI Code Insights & Synthesis
- **Binary Submission:** If no prior AI analysis is found on the server, the tool Base64-encodes your local file and submits it to the `codeinsights/analyse-binary` endpoint.
- **Semantic Analysis:** The AI interprets the execution flow of the code to provide a behavioral description (e.g., explaining that the script attempts to exfiltrate data via POST requests).
- **Gemini Executive Summary:** If the `--gemini` flag is active, all the gathered data—verdicts, Mandiant scores, actor links, and code insights—is sent to `gemini-2.5-flash` to generate a cohesive Markdown risk report.

---

## Installation

Ensure you have Python 3.8+ installed, then install the required dependencies (which includes `google-genai` for the Gemini integration):
```bash
pip install -r requirements.txt
```

## Authentication

Analyse Lite requires a valid GTI/VirusTotal API key. The tool will check for credentials in the following order:
1. **Environment Variable:** `GTI_API_KEY`
2. **CLI Flag:** `--key <your_key>`
3. **Credential File:** `~/.api-credentials/googleti-api-credentials.json`
4. **Interactive Prompt:** If no key is found, the tool will natively prompt you.

For the Gemini AI Reporting tool, authentication is handled similarly:
1. **Environment Variable:** `GEMINI_API_KEY`
2. **CLI Flag:** `--gemini-key <your_key>`
3. **Interactive Prompt:** If the `--gemini` flag is passed but no key exists, it will prompt for it via getpass.

## Usage

### Basic Usage
```bash
# Analyse a domain
python3 analyse_lite.py google.com

# Analyse a single file binary
python3 analyse_lite.py /path/to/malicious_file.exe
```

### Bulk Hash Analysis & Reporting
```bash
# Analyse a list of hashes from a text file
python3 analyse_lite.py --hash-file suspicious_hashes.txt

# Generate an aggregated Markdown report using the cache results
python3 analyse_lite.py --hash-file suspicious_hashes.txt --report

# Create the aforementioned report but INCLUDE an actionable Gemini AI Executive Summary
python3 analyse_lite.py --hash-file suspicious_hashes.txt --report --gemini
```

### Advanced Flags
- `--hash-file <path>`: Parse a text file for all valid MD5, SHA-1, and SHA-256 hashes for bulk analysis.
- `--gemini`: Generate an AI Risk Report summary.
- `--gemini-key <key>`: Supply the Gemini API key directly.
- `--key <key>`: Provide the GTI API key directly.
- `--raw`: Output raw JSON/NDJSON (useful for piping to `jq`).
- `--report`: Generate an aggregated markdown report from the existing cache.
- `--report-path <path>`: Specify a custom path for the generated report (default: `gti_analysis_report.md`).
- `--debug`: Enable verbose debug logging.
- `--no-cache`: Ignore locally cached results and fetch fresh data.
- `--force`: Force a new analysis and bypass the local cache reading. This is required to discover new Threat Actors or Campaigns for previously cached files.

---

## What it Solves

During incident response, analysts often encounter obfuscated scripts (`.js`, `.vbs`, `.ps1`) or unknown binaries that require rapid triage. Analyse Lite eliminates the need for manual portal uploads or custom API scripting. By piping files or hash lists directly through the tool, analysts receive a human-readable breakdown of tactical intent and threat context in seconds.

### Key Features
- **Integrated AV Verdicts:** Automatically calculates local SHA-256 hashes and retrieves standard VirusTotal community verdicts (e.g., 20/70 vendors flagged this) to provide immediate baseline context.
- **GTI Assessment Enrichment:** Natively integrates Mandiant-grade intelligence, appending `gti_assessment` details such as high-confidence threat scores, severity levels, and specific contributing factors.
- **Relationship Mapping:** Beyond individual file analysis, the tool automatically identifies links to tracked Threat Actors and Campaigns for any malicious indicators discovered during a run.
- **Smart Caching:** Implements a "Write-Through" cache. Successful results are stored as JSON files locally, ensuring subsequent queries for the same hash load instantly without consuming API quota.
- **Automatic Data Handling:** Manages complex API payload structures, including the automatic Base64 decoding of URL-safe JSON responses, ensuring technical outputs are converted into readable English.
- **Raw Output Mode:** Includes a `--raw` flag that outputs pure NDJSON, allowing the tool to be seamlessly integrated into SOC playbooks, `jq` filters, or automated CI/CD pipelines.
- **Seamless Auth:** Supports multiple credential tiers, from environment variables to a secure fallback file (`googleti-api-credentials.json`), minimizing the need for hardcoded keys.

### Why this improves on Standard AV Results
Standard AV engines often rely on static signatures that are easily bypassed by obfuscation. In contrast, Code Insights and Gemini Synthesis provide deep semantic reverse-engineering:
- **Substantive De-obfuscation:** Instead of failing on packed strings, the AI interprets the execution flow of decompiled code to deduce its actual holistic purpose.
- **Contextual Descriptions over Generic Tags:** Rather than a vague "Trojan" label, the tool provides specific behavioral descriptions (e.g., *Attempts to query WMI for BIOS serial numbers and exfiltrate via POST requests*).
- **Immediate Blueprint Identification:** By explaining the execution order and linking files to known Actors/Campaigns, analysts can map behavior to MITRE ATT&CK TTPs on first sight, dramatically reducing triage time.

---

## Caching Architecture

The `analyse_lite.py` implements a Lookup-First, Write-Through local filesystem cache to speed up repeated queries and conserve API request quota:

- **Unique Content Hashing (SHA-256):** Before interacting with any endpoints, the CLI computes the SHA-256 hash of the file's content. Same contents get the same hash regardless of file name.
- **Automatic Recall Tree:**
  - **Step A (Local):** Queries cache for: `<sha256>.json`.
  - **Step B (GTI/VT Lookup):** If locally absent, queries VirusTotal attributes looking for existing `crowdsourced_ai_results`.
  - **Step C (Fallback Submit):** Safely submits the file for a recalculation only if lookups fail to find any reports.
- **Write-Through Caches:** Any successful result returned is saved locally instantly so the next command loads in milliseconds without querying general VT quota maps.

---

## Methodology Reference

This tool interfaces with the VirusTotal (GTI) API to retrieve reputation data, perform AI-driven binary analysis, and enrich malicious findings with actor and campaign intelligence.

### 1. Target Identification & Pre-Processing
- **Regex Deduplication:** For bulk inputs, the tool uses regex to identify MD5, SHA-1, and SHA-256 hashes.
- **Content Hashing:** For direct file submissions, a SHA-256 hash is computed locally to facilitate "Lookup-First" verification.
- **Concurrent Execution:** Bulk lookups are managed via `ThreadPoolExecutor` to perform high-speed asynchronous queries.

### 2. Relationship & Enrichment Calls
When a file is identified as malicious via its `gti_assessment` or vendor consensus, the tool performs secondary API queries to identify associated threats:
- **Threat Actors:** Queries `GET /files/{hash}/threat_actors` to identify known groups associated with the artifact.
- **Campaigns:** Queries `GET /files/{hash}/campaigns` to link the file to specific tracked operations.

### 3. AI Analysis & Synthesis
The tool employs a multi-tiered AI approach to generate actionable intelligence:
- **Code Insights (POST):** If no existing analysis is found, the raw binary is Base64-encoded and submitted to `POST /codeinsights/analyse-binary` for deep semantic reverse-engineering.
- **Gemini Executive Reporting:**
  - **Model:** Uses `gemini-2.5-flash`.
  - **Process:** Aggregates all retrieved metadata, vendor verdicts, actor relationships, and code insights into a single prompt.
  - **Output:** Produces a comprehensive "Executive Risk Report" in Markdown format, highlighting key threats and consensus verdicts in a 5-part hierarchical structure.

### 4. Logic Flow Summary
| Step | Action | Endpoint / Tool |
| :--- | :--- | :--- |
| **A** | **Local Cache Check** | Checks `~/.gti_tool/cache/analyse` for `<sha256>.json`. |
| **B** | **VT/GTI Lookup** | `GET /files/{hash}` to retrieve metadata and existing AI results. |
| **C** | **Enrichment** | `GET /threat_actors` and `/campaigns` for malicious hits. |
| **D** | **Deep Analysis** | `POST /codeinsights/analyse-binary` (fallback if insights are missing). |
| **E** | **Synthesis** | Gemini 2.5 Flash aggregates all findings into a final Markdown report. |
