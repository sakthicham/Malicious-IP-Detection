"""
Configuration file for IP Threat Detection System
Centralized settings for easy management
"""

# ============================================================================
# ABUSEIPDB SETTINGS
# ============================================================================

# Your AbuseIPDB API key
# Get one free at: https://www.abuseipdb.com/register
ABUSEIPDB_API_KEY = "79a827d6bbe933d16eec63727bf7c671ea6f5124600b87e0123f401220b1c5f199a4f67299c16234"

# Enable/disable AbuseIPDB integration
ABUSEIPDB_ENABLED = True

# How long to cache AbuseIPDB results (in seconds)
# Helps avoid rate limits
ABUSEIPDB_CACHE_TTL = 3600  # 1 hour

# Maximum age of reports to check (in days)
ABUSEIPDB_MAX_AGE_DAYS = 90

# Request timeout (in seconds)
ABUSEIPDB_TIMEOUT = 5

# ============================================================================
# THREAT DETECTION SETTINGS
# ============================================================================

# Enable aggressive mode for unknown IPs
# When enabled, unknown IPs get a base suspicion score
ENABLE_AGGRESSIVE_MODE = True

# Base suspicion for unknown IPs (0.0 to 1.0)
AGGRESSIVE_MODE_BOOST = 0.30

# Threat detection threshold (0.0 to 1.0)
# IPs scoring above this are considered threats
THREAT_THRESHOLD = 0.55

# ============================================================================
# SCORING WEIGHTS
# ============================================================================

# How much weight to give each detection method
# Must sum to 1.0
ML_WEIGHT = 0.6           # Machine Learning models
ABUSEIPDB_WEIGHT = 0.4    # AbuseIPDB threat intelligence

# Anomaly detection boost
# Added to score when IP is detected as anomaly
ANOMALY_BOOST = 0.15

# ============================================================================
# ABUSEIPDB THREAT LEVELS
# ============================================================================

# Define how to interpret AbuseIPDB scores
ABUSEIPDB_THRESHOLDS = {
    'CRITICAL': {
        'min_score': 90,
        'min_reports': 50,
        'severity': 0.95,
        'description': 'Highly malicious IP with extensive abuse reports'
    },
    'HIGH': {
        'min_score': 70,
        'min_reports': 20,
        'severity': 0.85,
        'description': 'Malicious IP with significant abuse history'
    },
    'MEDIUM': {
        'min_score': 50,
        'min_reports': 10,
        'severity': 0.70,
        'description': 'Suspicious IP with moderate abuse reports'
    },
    'LOW': {
        'min_score': 25,
        'min_reports': 5,
        'severity': 0.50,
        'description': 'Potentially suspicious IP with some abuse reports'
    },
    'CLEAN': {
        'min_score': 0,
        'min_reports': 0,
        'severity': 0.10,
        'description': 'No significant abuse reports'
    }
}

# ============================================================================
# RATE LIMITING
# ============================================================================

# AbuseIPDB free tier: 1000 checks per day
# With caching, you can handle many more IPs

# Enable request queueing to manage rate limits
ENABLE_RATE_LIMIT_QUEUE = False

# Maximum requests per minute (only if queueing enabled)
MAX_REQUESTS_PER_MINUTE = 50

# ============================================================================
# SAFE IP RANGES
# ============================================================================

# IPs in these ranges are considered safe and get no aggressive boost
SAFE_RANGES = [
    '8.8.8.0/24',      # Google DNS
    '1.1.1.0/24',      # Cloudflare DNS
    '208.67.222.0/24', # OpenDNS
    '142.250.0.0/16',  # Google
    '13.107.0.0/16',   # Microsoft
    '151.101.0.0/16',  # Fastly CDN
    '104.16.0.0/13',   # Cloudflare
    '172.217.0.0/16',  # Google services
    '199.232.0.0/16',  # Cloudflare
]

# ============================================================================
# VPN/PROXY RANGES
# ============================================================================

# Known VPN/Proxy IP ranges
VPN_RANGES = [
    '5.0.0.0/8',
    '185.0.0.0/8',
    '34.80.0.0/14',
    '35.184.0.0/14',
]

# ============================================================================
# LOGGING SETTINGS
# ============================================================================

# Enable detailed logging
ENABLE_DETAILED_LOGGING = True

# Log AbuseIPDB API calls
LOG_ABUSEIPDB_CALLS = True

# Log cache hits/misses
LOG_CACHE_ACTIVITY = False

# ============================================================================
# RESPONSE SETTINGS
# ============================================================================

# Include detailed AbuseIPDB reports in response
INCLUDE_DETAILED_REPORTS = True

# Maximum number of abuse reports to include in response
MAX_REPORTS_IN_RESPONSE = 5

# ============================================================================
# FLASK SERVER SETTINGS
# ============================================================================

# Server host
SERVER_HOST = '0.0.0.0'

# Server port
SERVER_PORT = 5000

# Enable debug mode
DEBUG_MODE = True

# Enable threading
ENABLE_THREADING = True

# ============================================================================
# MODEL FILES
# ============================================================================

# Paths to model files
LGB_MODEL_PATH = 'ip_threat_model.txt'
ISOLATION_FOREST_PATH = 'anomaly_detector.pkl'
SCALER_PATH = 'scaler.pkl'
METADATA_PATH = 'model_metadata.json'

# ============================================================================
# FEATURES FOR ADVANCED USERS
# ============================================================================

# Auto-block IPs with very high AbuseIPDB scores
# Bypasses ML scoring for obvious threats
AUTO_BLOCK_THRESHOLD = 95  # AbuseIPDB score %

# Whitelist override
# If IP is on AbuseIPDB whitelist, reduce threat score
WHITELIST_SCORE_REDUCTION = 0.3

# TOR node handling
# Extra boost for TOR exit nodes
TOR_NODE_BOOST = 0.2

# Country-specific rules (optional)
# Add extra suspicion for certain countries
COUNTRY_RISK_BOOST = {
    # 'CN': 0.1,  # Example: Add 0.1 to IPs from China
    # 'RU': 0.1,  # Example: Add 0.1 to IPs from Russia
}

# ISP-specific rules (optional)
# Reduce suspicion for known good ISPs
ISP_RISK_REDUCTION = {
    # 'Google LLC': -0.2,
    # 'Cloudflare, Inc.': -0.2,
}

# ============================================================================
# USAGE TYPE HANDLING
# ============================================================================

# Risk scores by usage type
USAGE_TYPE_RISK = {
    'Data Center/Web Hosting/Transit': 0.1,
    'Content Delivery Network': -0.1,
    'Fixed Line ISP': 0.0,
    'Commercial': 0.05,
    'Reserved': 0.3,
    'Unknown': 0.2,
}

# ============================================================================
# VALIDATION
# ============================================================================

def validate_config():
    """Validate configuration settings"""
    errors = []
    
    # Check weights sum to 1.0
    if abs((ML_WEIGHT + ABUSEIPDB_WEIGHT) - 1.0) > 0.01:
        errors.append(f"ML_WEIGHT ({ML_WEIGHT}) + ABUSEIPDB_WEIGHT ({ABUSEIPDB_WEIGHT}) must sum to 1.0")
    
    # Check threshold is valid
    if not 0.0 <= THREAT_THRESHOLD <= 1.0:
        errors.append(f"THREAT_THRESHOLD must be between 0.0 and 1.0, got {THREAT_THRESHOLD}")
    
    # Check API key is set
    if ABUSEIPDB_ENABLED and not ABUSEIPDB_API_KEY:
        errors.append("ABUSEIPDB_API_KEY must be set when ABUSEIPDB_ENABLED is True")
    
    if errors:
        print("\n⚠️  Configuration Errors:")
        for error in errors:
            print(f"  • {error}")
        return False
    
    return True

# ============================================================================
# CONFIGURATION SUMMARY
# ============================================================================

def print_config_summary():
    """Print configuration summary"""
    print("\n" + "="*70)
    print("CONFIGURATION SUMMARY")
    print("="*70)
    print(f"\nAbuseIPDB Integration: {'ENABLED' if ABUSEIPDB_ENABLED else 'DISABLED'}")
    if ABUSEIPDB_ENABLED:
        print(f"  Cache TTL: {ABUSEIPDB_CACHE_TTL}s")
        print(f"  Max Age: {ABUSEIPDB_MAX_AGE_DAYS} days")
        print(f"  Timeout: {ABUSEIPDB_TIMEOUT}s")
    
    print(f"\nThreat Detection:")
    print(f"  Threshold: {THREAT_THRESHOLD}")
    print(f"  Aggressive Mode: {'ENABLED' if ENABLE_AGGRESSIVE_MODE else 'DISABLED'}")
    if ENABLE_AGGRESSIVE_MODE:
        print(f"  Unknown IP Boost: {AGGRESSIVE_MODE_BOOST}")
    
    print(f"\nScoring Weights:")
    print(f"  ML Models: {ML_WEIGHT*100:.0f}%")
    print(f"  AbuseIPDB: {ABUSEIPDB_WEIGHT*100:.0f}%")
    print(f"  Anomaly Boost: +{ANOMALY_BOOST}")
    
    print(f"\nServer Settings:")
    print(f"  Host: {SERVER_HOST}")
    print(f"  Port: {SERVER_PORT}")
    print(f"  Debug: {'ON' if DEBUG_MODE else 'OFF'}")
    print("="*70 + "\n")

if __name__ == "__main__":
    if validate_config():
        print("✓ Configuration is valid")
        print_config_summary()
    else:
        print("✗ Configuration has errors")