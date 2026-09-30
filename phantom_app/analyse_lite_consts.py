"""
Splunk Phantom / SOAR Analyse-Lite Connector Constants.
"""

# Base URL for VirusTotal / Google Threat Intelligence v3 API
BASE_URL = "https://www.virustotal.com/api/v3"

# Request Headers
DEFAULT_TOOL_HEADER = "vt-phantom-soar-analyse-lite"

# Timeout constants (in seconds)
DEFAULT_TIMEOUT = 30
DEFAULT_POLL_TIMEOUT = 60
DEFAULT_POLL_INTERVAL = 5

# Action Identifiers
ACTION_ID_TEST_CONNECTIVITY = "test_connectivity"
ACTION_ID_ANALYSE_IOC = "analyse_ioc"
ACTION_ID_ANALYSE_FILE = "analyse_file"
ACTION_ID_ANALYSE_DOMAIN = "analyse_domain"
ACTION_ID_ANALYSE_URL = "analyse_url"
ACTION_ID_ANALYSE_IP = "analyse_ip"
ACTION_ID_HUNT_TTP = "hunt_ttp"
ACTION_ID_HARVEST_ACTOR = "harvest_threat_actor"
ACTION_ID_DEPLOY_YARA = "deploy_yara_rule"

# Messages & Error Strings
ERR_API_KEY_MISSING = "GTI API key is required in Asset Configuration or Action Parameter."
ERR_HTTP_REQUEST_FAILED = "HTTP request to GTI API failed with status {status_code}: {message}"
ERR_INVALID_IOC_TYPE = "Invalid or unsupported IOC type: {ioc_type}"
ERR_VAULT_FILE_NOT_FOUND = "Vault file not found for Vault ID: {vault_id}"
ERR_GEMINI_KEY_MISSING = "Gemini API key is required when generate_ai_report is enabled."
ERR_GEMINI_SYNTHESIS_FAILED = "Gemini AI Risk Synthesis failed: {error}"
SUCC_CONNECTIVITY_TEST = "Test Connectivity to Google Threat Intelligence (GTI / VirusTotal) passed successfully."
SUCC_YARA_DEPLOYED = "Successfully deployed YARA hunting ruleset '{ruleset_name}' to VirusTotal Livehunt."
