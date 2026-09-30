# Analyse Lite (GTI Standalone Analysis Tool)

> [!IMPORTANT]
> **Project Upstreamed:** All of the advanced capabilities developed in `analyse-lite` (concurrent threading, bulk hash extraction, STIX graph deep-linking, and Gemini AI synthesis) have now been officially merged into the master `gti_tool` modular CLI. You can now execute these same operations natively using `python3 -m gti analyse`. This `analyse-lite` repository remains available as a lightweight, standalone reference implementation.
>
> 📖 **Comprehensive Guide:** See the full [Google Threat Intelligence: Analyse Lite Guide](file:///Users/chrismralph/github/google/gti/docs/gti_analyse_lite.md) in the `docs/` directory for exhaustive architectural diagrams, operational workflows, and API details. Detailed scenarios are also available in [USE_CASES.md](file:///Users/chrismralph/github/google/gti/analyse-lite/USE_CASES.md).

Analyse Lite is a standalone version of the `gti analyse` command from the modular Google Threat Intelligence (GTI) toolkit. It allows for independent analysis of files, domains, and bulk lists of file hashes using the VirusTotal / Google Threat Intelligence APIs—without requiring the full toolkit installation.

## Features

- **Standalone Execution:** Run independently outside the main GTI CLI structure.
- **Bulk IOC & Query Parsing (NEW):** Submit unstructured text files containing a mix of IOCs: **Hashes (MD5, SHA-1, SHA-256)**, **URLs**, **Domains**, **IP addresses**, **MITRE ATT&CK TTP IDs** (e.g. `T1055`), and **Actor/Industry pivots** (e.g. `actor:APT41`, `industry:technology`). The tool extracts, classifies, and performs parallel lookup threads.
- **Threat Actor & Campaign Enrichment:** Malicious indicator hits automatically trigger VirusTotal relationship lookups for linked **Threat Actors** and **Campaigns**.
- **Favicon Visual Similarity Pivoting (NEW):** Automatically retrieves favicon MD5 and dhash values for URLs/Domains and searches for lookalike visual surfaces to map brand-impersonation infrastructure.
- **MITRE TTP & Threat Actor Pivoting (NEW):** Pivot from MITRE TTPs or Threat Actor targets to discover active campaigns, extract associated files, and harvest new indicator streams.
- **YARA Rules Harvesting, Formatting & AI Generation (NEW):** Automatically harvests crowdsourced YARA matches from scanned files, directs Gemini to generate template YARA rules matching malicious targets, automatically formats 4-space YARA syntax indentation, renders syntax-highlighted dark IDE containers in PDF reports, saves formatted rules to `gti_generated_rules.yar`, and optionally deploys them to VT Livehunt.
- **Visual Screenshot Caching & PDF Embedding (NEW):** Automatically fetches and caches website screenshots via the VT API (`GET /urls/{id}/screenshot` with Domain fallback logic) and dynamically embeds them into styled PDF reports.
- **Gemini AI Risk Reporting:** Synthesize all metadata, vendor verdicts, and code insights into an executive Threat Risk Report via `gemini-flash-latest`.
- **Smart Local Caching:** Project-local cache (`./cache/`) stores lookup JSONs and PNG screenshots to minimize API quota consumption. Automatically created on demand if it does not exist.
- **Flexible Authentication:** Supports environment variables, credential files, or interactive visual obfuscated prompts (`getpass`).

## Single File vs. Bulk Processing

When you provide an actual file binary (e.g., a `.exe`, `.js`, or `.ps1` script) instead of a text file containing hashes, the tool shifts from a bulk-processing mode to a deep-analysis workflow.

### Comparison: Single File vs. Hash File
| Feature | Actual File Input | Hash File Input (`--hash-file`) |
| :--- | :--- | :--- |
| **Initial Step** | Reads binary and hashes locally. | Uses regex to extract hashes from text. |
| **Data Source** | Can upload the physical file for new insights. | Limited to metadata already known by the API. |
| **Speed** | Deep analysis; involves polling/uploading. | High-speed concurrent lookups. |

## Technical Process Workflow

Here is the step-by-step technical process that occurs:

### 1. Local Pre-Processing
- **SHA-256 Computation:** The tool immediately calculates a SHA-256 hash of the file's raw content. This ensures that the file is identified by its unique data rather than its filename.
- **Cache Lookup:** It checks your local project directory (`./cache/`) for a JSON file matching that hash. The cache directory is automatically created if it does not exist. If a result exists and you haven't used the `--force` flag, the tool displays the cached data instantly to save API quota.

### 2. Reputation & Assessment Retrieval
- **Standard VT Lookup:** The tool queries the VirusTotal API to retrieve existing metadata, including the "last_analysis_stats" (vendor verdicts like 20/70 malicious) and the "gti_assessment" from Mandiant.
- **Relationship Enrichment:** If the file is flagged as malicious, the tool automatically performs secondary calls to identify any known Threat Actors or Campaigns associated with that specific file.

### 3. AI Code Insights & Synthesis
- **Binary Submission:** If no prior AI analysis is found on the server, the tool Base64-encodes your local file and submits it to the `codeinsights/analyse-binary` endpoint.
- **Semantic Analysis:** The AI interprets the execution flow of the code to provide a behavioral description (e.g., explaining that the script attempts to exfiltrate data via POST requests).
- **Gemini Executive Summary:** If the `--gemini` flag is active, all the gathered data—verdicts, Mandiant scores, actor links, and code insights—is sent to `gemini-flash-latest` to generate a cohesive Markdown risk report.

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

### Bulk IOC Analysis & Reporting
```bash
# Analyze a list of mixed IOCs (hashes, domains, IPs, URLs, TTPs, etc.) from a text file
python3 analyse_lite.py --bulk-file suspicious_iocs.txt

# Run analysis and generate a comprehensive Relationship Report with communicating infrastructure & GTI hyperlinks
python3 analyse_lite.py --bulk-file suspicious_iocs.txt --relationship-report

# Run analysis, generate relationship reports, generate YARA rules and save to gti_generated_rules.yar
python3 analyse_lite.py --bulk-file suspicious_iocs.txt --relationship-report --gemini
```

### VirusTotal Intelligence Search & Data Leak Hunting (NEW)
```bash
# Execute a live VTI search query across Saudi submitters and run specialized Saudi Energy AI triage with Gemini
python3 analyse_lite.py --search "submitter:SA (type:doc or type:docx or type:xls or type:xlsx or type:ppt or type:pptx or type:pdf) fs:30d+" --saudi-energy --gemini --pdf

# Run VTI search with a custom analyst prompt
python3 analyse_lite.py --search "submitter:SA (type:doc or type:docx or type:xls or type:xlsx or type:ppt or type:pptx or type:pdf) fs:30d+" --prompt "Specifically look for Saudi Energy, ISMS logos, and employee rosters" --gemini --pdf

# Search and enrich metadata without AI synthesis
python3 analyse_lite.py --search "submitter:SA (type:doc or type:docx or type:xls or type:xlsx or type:ppt or type:pptx or type:pdf) fs:30d+" --report
```

### External Prompt Profiles & Prompt Files
To keep the tool generic, specialized AI prompts are stored in external files under the `prompts/` directory:
* `prompts/saudi_energy.txt`: Saudi Energy / SEC / Ministry of Energy DTM & Data Leak Triage.
* `prompts/data_leak.txt`: Enterprise Brand Protection & Data Exposure.
* `prompts/threat_report.txt`: Standard CTI Threat Risk Report.

```bash
# Use a named prompt profile from prompts/
python3 analyse_lite.py --search "submitter:SA (type:pdf) fs:30d+" --prompt-profile saudi_energy --gemini --pdf

# Pass an external custom prompt file
python3 analyse_lite.py --search "submitter:SA (type:pdf) fs:30d+" --prompt-file my_custom_triage.txt --gemini --pdf

# Shortcut flag for Saudi Energy profile
python3 analyse_lite.py --search "submitter:SA (type:pdf) fs:30d+" --saudi-energy --gemini --pdf
```

### Advanced Flags
- `--search <query>`, `-s`, `--query`: Ingest and analyze results directly from a VirusTotal / GTI Intelligence search query (supports cursor pagination).
- `--limit <N>`: Maximum number of search results to ingest and analyze (default: 20).
- `--gemini`: Enable Executive AI Risk Report synthesis using Gemini Flash (`gemini-flash-latest`).
- `--prompt-profile <name>`, `--prompt-template`: Select prompt template file from `prompts/` directory (e.g. `saudi_energy`, `data_leak`, `threat_report`).
- `--prompt-file <path>`: Path to an external markdown/text file containing custom Gemini analysis instructions.
- `--prompt <text>`: Custom inline instructions or prompt injected into the Gemini AI analysis pipeline.
- `--saudi-energy`, `--data-leak`: Convenience shortcut for `--prompt-profile saudi_energy` (used with `--gemini`).
- `--model <model>`: Specify Gemini model for synthesis (default: `gemini-flash-latest`).
- `--bulk-file <path>`: Parse a text file for mixed IOC types (hashes, domains, IPs, URLs, MITRE TTPs, actor/industry pivots) for bulk lookups.
- `--hash-file <path>`: Backwards-compatible parser; extracts only file hashes from the text file.
- `--relationship-report`, `-r`, `--relationships`: Generate a comprehensive relationship report showing communicating infrastructure (contacted URLs, IPs, domains, parent binaries, resolutions, subdomains) with clickable GTI hyperlinks in both Markdown and PDF.
- `--pdf`: Compile a print-friendly formatted PDF report containing threat tables, communicating infrastructure, favicon similarity, TTP behavior tables, and embedded website screenshots.
- `--deploy-yara`: Automatically upload and deploy the AI-generated YARA ruleset to VirusTotal Livehunt as a proactive hunting ruleset.
- `--gemini`: Generate an AI Risk Report summary using Gemini Flash (`gemini-flash-latest`).
- `--gemini-key <key>`: Supply the Gemini API key directly.
- `--key <key>`: Provide the GTI API key directly.
- `--raw`: Output raw JSON/NDJSON (useful for piping to `jq`).
- `--report`: Generate an aggregated markdown report from the existing cache.
- `--report-path <path>`: Specify a custom path for the generated report (default: `gti_analysis_report.md`).
- `--debug`: Enable verbose debug logging.
- `--no-cache`: Ignore locally cached results and fetch fresh data.
- `--force`: Force a new analysis and bypass the local cache reading. This is required to discover new Threat Actors or Campaigns for previously cached files.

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

## Caching Architecture

The `analyse_lite.py` implements a Lookup-First, Write-Through local filesystem cache (`./cache/`) to speed up repeated queries and conserve API request quota:

- **Unique Content Hashing (SHA-256):** Before interacting with any endpoints, the CLI computes the SHA-256 hash of the file's content. Same contents get the same hash regardless of file name.
- **Automatic Directory Creation:** The local `./cache/` directory is automatically created dynamically (`os.makedirs(CACHE_DIR, exist_ok=True)`) if it does not exist.
- **Automatic Recall Tree:**
  - **Step A (Local):** Queries `./cache/` for: `<sha256>.json` or `url_<hash>_screenshot.png`.
  - **Step B (GTI/VT Lookup):** If locally absent, queries VirusTotal attributes looking for existing `crowdsourced_ai_results`.
  - **Step C (Fallback Submit):** Safely submits the file for a recalculation only if lookups fail to find any reports.
- **Write-Through Caches:** Any successful result returned is saved locally instantly so the next command loads in milliseconds without querying general VT quota maps.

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
  - **Model:** Uses `gemini-flash-latest`.
  - **Process:** Aggregates all retrieved metadata, vendor verdicts, actor relationships, and code insights into a single prompt.
  - **Output:** Produces a comprehensive "Executive Risk Report" in Markdown format, highlighting key threats and consensus verdicts in a 5-part hierarchical structure.

### 4. Logic Flow Summary
| Step | Action | Endpoint / Tool |
| :--- | :--- | :--- |
| **A** | **Local Cache Check** | Checks `./cache/` for `<sha256>.json`. Creates folder if missing. |
| **B** | **VT/GTI Lookup** | `GET /files/{hash}` to retrieve metadata and existing AI results. |
| **C** | **Enrichment** | `GET /collections?filter=<target>` & relationship sub-endpoints (`/files`, `/domains`, `/ip_addresses`). |
| **D** | **Deep Analysis** | `POST /codeinsights/analyse-binary` (fallback if insights are missing). |
| **E** | **Synthesis** | Gemini Flash (`gemini-flash-latest`) aggregates findings into a Markdown brief with 4-space formatted YARA syntax. |
