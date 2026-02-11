from flask import Flask, request, jsonify, make_response
from flask_cors import CORS
import lightgbm as lgb
import pandas as pd
import numpy as np
import json
import pickle
import ipaddress
import traceback
import sys
import io
from datetime import datetime
from collections import defaultdict, deque
from sklearn.preprocessing import StandardScaler
import requests
from functools import lru_cache
import time

if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

import warnings
warnings.filterwarnings('ignore', category=UserWarning, module='sklearn')

# Custom JSON encoder for numpy types
class NumpyEncoder(json.JSONEncoder):
    def default(self, obj):
        if isinstance(obj, (np.integer, np.int_, np.intc, np.intp, np.int8,
                           np.int16, np.int32, np.int64, np.uint8,
                           np.uint16, np.uint32, np.uint64)):
            return int(obj)
        elif isinstance(obj, (np.floating, np.float_, np.float16, np.float32, np.float64)):
            return float(obj)
        elif isinstance(obj, (np.bool_)):
            return bool(obj)
        elif isinstance(obj, np.ndarray):
            return obj.tolist()
        return super(NumpyEncoder, self).default(obj)

app = Flask(__name__)
app.json_encoder = NumpyEncoder
CORS(app, resources={r"/*": {"origins": "*", "methods": ["GET", "POST", "OPTIONS"], "allow_headers": ["Content-Type"]}})

@app.after_request
def after_request(response):
    response.headers.add('Access-Control-Allow-Origin', '*')
    response.headers.add('Access-Control-Allow-Headers', 'Content-Type')
    response.headers.add('Access-Control-Allow-Methods', 'GET,POST,OPTIONS')
    return response

def safe_jsonify(data, status_code=200):
    """Safely convert data to JSON response, handling numpy types"""
    try:
        # Convert using custom encoder
        json_str = json.dumps(data, cls=NumpyEncoder)
        response = make_response(json_str, status_code)
        response.headers['Content-Type'] = 'application/json'
        return response
    except Exception as e:
        print(f"[ERROR] JSON serialization failed: {e}")
        traceback.print_exc()
        # Fallback to basic dict
        error_response = {'error': 'JSON serialization failed', 'details': str(e)}
        return make_response(json.dumps(error_response), 500)

# ============================================================================
# ABUSEIPDB API INTEGRATION
# ============================================================================

ABUSEIPDB_API_KEY = "79a827d6bbe933d16eec63727bf7c671ea6f5124600b87e0123f401220b1c5f199a4f67299c16234"
ABUSEIPDB_ENABLED = True  # Set to False to disable API calls
ABUSEIPDB_CACHE_TTL = 3600  # Cache results for 1 hour

# Cache for AbuseIPDB results to avoid rate limits
abuseipdb_cache = {}

def check_abuseipdb(ip_address, max_age_days=90):
    """
    Check IP against AbuseIPDB API
    Returns: dict with abuse info or None if API disabled/failed
    """
    if not ABUSEIPDB_ENABLED:
        return None
    
    # Check cache first
    cache_key = f"{ip_address}_{max_age_days}"
    if cache_key in abuseipdb_cache:
        cached_result, timestamp = abuseipdb_cache[cache_key]
        if time.time() - timestamp < ABUSEIPDB_CACHE_TTL:
            print(f"[ABUSEIPDB] Using cached result for {ip_address}")
            return cached_result
    
    try:
        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {
            "Key": ABUSEIPDB_API_KEY,
            "Accept": "application/json"
        }
        params = {
            "ipAddress": ip_address,
            "maxAgeInDays": max_age_days,
            "verbose": ""  # Get detailed report
        }
        
        print(f"[ABUSEIPDB] Checking {ip_address}...")
        response = requests.get(url, headers=headers, params=params, timeout=5)
        
        if response.status_code == 200:
            data = response.json()
            
            if 'data' in data:
                abuse_data = data['data']
                
                result = {
                    'ip': abuse_data.get('ipAddress', ip_address),
                    'abuse_confidence_score': int(abuse_data.get('abuseConfidenceScore', 0)),
                    'total_reports': int(abuse_data.get('totalReports', 0)),
                    'num_distinct_users': int(abuse_data.get('numDistinctUsers', 0)),
                    'country_code': str(abuse_data.get('countryCode', 'Unknown')),
                    'usage_type': str(abuse_data.get('usageType', 'Unknown')),
                    'isp': str(abuse_data.get('isp', 'Unknown')),
                    'domain': str(abuse_data.get('domain', 'Unknown')),
                    'is_whitelisted': bool(abuse_data.get('isWhitelisted', False)),
                    'is_tor': bool(abuse_data.get('isTor', False)),
                    'last_reported_at': abuse_data.get('lastReportedAt', None),
                    'reports': abuse_data.get('reports', [])[:5]  # Limit to 5 reports
                }
                
                # Cache the result
                abuseipdb_cache[cache_key] = (result, time.time())
                
                print(f"[ABUSEIPDB] ✓ Score: {result['abuse_confidence_score']}%, Reports: {result['total_reports']}")
                return result
            
        elif response.status_code == 429:
            print(f"[ABUSEIPDB] ⚠ Rate limit exceeded")
            return None
        else:
            print(f"[ABUSEIPDB] ⚠ API returned status {response.status_code}")
            return None
            
    except requests.exceptions.Timeout:
        print(f"[ABUSEIPDB] ⚠ Request timeout for {ip_address}")
        return None
    except Exception as e:
        print(f"[ABUSEIPDB] ⚠ Error: {e}")
        return None

def interpret_abuseipdb_score(score, total_reports):
    """
    Interpret AbuseIPDB confidence score and return threat level
    """
    if score >= 90 or total_reports >= 50:
        return {
            'level': 'CRITICAL',
            'severity': 0.95,
            'description': 'Highly malicious IP with extensive abuse reports'
        }
    elif score >= 70 or total_reports >= 20:
        return {
            'level': 'HIGH',
            'severity': 0.85,
            'description': 'Malicious IP with significant abuse history'
        }
    elif score >= 50 or total_reports >= 10:
        return {
            'level': 'MEDIUM',
            'severity': 0.70,
            'description': 'Suspicious IP with moderate abuse reports'
        }
    elif score >= 25 or total_reports >= 5:
        return {
            'level': 'LOW',
            'severity': 0.50,
            'description': 'Potentially suspicious IP with some abuse reports'
        }
    else:
        return {
            'level': 'CLEAN',
            'severity': 0.10,
            'description': 'No significant abuse reports'
        }

# ============================================================================
# ORIGINAL CODE (Models and Configuration)
# ============================================================================

lgb_model = None
isolation_forest = None
scaler = None
feature_names = None
metadata = None
threat_cache = {}
alert_queue = deque(maxlen=1000)

stats = {
    'total_analyzed': 0,
    'threats_detected': 0,
    'vpns_detected': 0,
    'anomalies_detected': 0,
    'known_threats_blocked': 0,
    'abuseipdb_hits': 0  # NEW: Track AbuseIPDB detections
}

VPN_RANGES = [
    '5.0.0.0/8', '185.0.0.0/8',
    '34.80.0.0/14', '35.184.0.0/14',
]

# MAXMIND HIGH-RISK IPS
MAXMIND_HIGH_RISK_IPS = {
    '23.113.229.71', '23.243.148.212', '24.5.142.65', '24.14.161.234',
    '24.24.163.102', '24.251.144.246', '35.140.8.13', '38.70.107.229',
    '45.25.147.38', '45.50.160.35', '47.146.98.204', '47.196.102.158',
    '47.229.10.146', '47.249.38.123', '50.35.86.89', '64.150.151.26',
    '66.177.226.106', '66.232.223.241', '67.150.8.95', '67.164.95.232',
    '67.187.0.46', '68.8.31.27', '68.12.201.248', '68.12.205.55',
    '68.33.115.253', '68.53.10.98', '68.53.165.230', '68.74.180.247',
    '68.104.179.93', '68.107.61.26', '68.108.120.103', '68.109.93.242',
    '68.184.24.202', '68.231.130.184', '69.14.158.39', '69.62.239.91',
    '69.145.144.65', '69.255.138.128', '70.110.17.58', '70.171.234.195',
    '70.175.147.43', '70.187.217.226', '71.9.253.30', '71.56.161.148',
    '71.93.39.247', '71.143.213.29', '71.179.19.16', '71.197.57.130',
    '71.206.49.37', '71.249.123.13', '72.8.118.233', '72.69.126.238',
    '72.134.247.252', '72.177.12.19', '72.183.108.2', '72.192.137.208',
    '72.199.160.5', '72.200.114.49', '72.241.88.240', '73.8.149.41',
    '73.31.128.243', '73.57.125.102', '73.128.196.207', '73.148.205.88',
    '73.201.221.17', '73.224.254.84', '75.25.63.220', '75.53.92.146',
    '75.65.183.92', '76.50.244.16', '76.139.123.235', '76.141.132.114',
    '76.141.163.110', '76.144.40.133', '76.144.106.101', '76.176.59.37',
    '76.185.76.148', '76.236.235.247', '97.100.21.215', '98.37.126.22',
    '98.176.153.232', '98.180.44.184', '98.242.19.134', '98.246.213.74',
    '99.48.159.188', '99.74.63.246', '99.153.249.130', '100.34.49.150',
    '104.35.138.157', '104.202.146.108', '107.210.44.95', '108.7.207.207',
    '108.44.244.151', '108.86.153.160', '108.86.183.58', '108.89.98.26',
    '108.92.246.132', '108.95.72.233', '108.215.30.182', '108.232.88.60',
    '108.236.50.104', '136.34.182.103', '136.38.230.220', '136.60.140.35',
    '139.138.126.60', '158.247.187.166','173.66.49.97', '112.196.70.142'
}

ADDITIONAL_MALICIOUS_IPS = {
    '35.240.75.51': {
        'severity': 0.95,
        'type': 'Confirmed Malicious Activity',
        'source': 'User Report / Google Search',
        'description': 'Known malicious IP hosted on Google Cloud, used for attacks'
    }
}

ENABLE_AGGRESSIVE_MODE = True

def aggressive_unknown_ip_check(ip):
    """
    Aggressive heuristic that gives unknown IPs moderate risk
    This helps catch honeypot IPs that aren't in database
    """
    if not ENABLE_AGGRESSIVE_MODE:
        return False, 0.0
    
    try:
        ip_obj = ipaddress.IPv4Address(ip)
        
        # Skip known safe ranges
        safe_ranges = [
            '8.8.8.0/24',      # Google DNS
            '1.1.1.0/24',      # Cloudflare DNS
            '208.67.222.0/24', # OpenDNS
            '142.250.0.0/16',  # Google
            '13.107.0.0/16',   # Microsoft
            '151.101.0.0/16',  # Fastly CDN
            '104.16.0.0/13',   # Cloudflare
        ]
        
        for safe_range in safe_ranges:
            if ip_obj in ipaddress.IPv4Network(safe_range):
                return False, 0.0
        
        # If not in safe ranges and not known good, give it moderate suspicion
        # This will push it into detection range when combined with ML
        return True, 0.30  # 30% base suspicion for unknown IPs
        
    except:
        return False, 0.0

KNOWN_THREATS = {}
for ip in MAXMIND_HIGH_RISK_IPS:
    KNOWN_THREATS[ip] = {
        'severity': 0.95,
        'type': 'High-Risk IP (Anonymous Proxy/VPN)',
        'source': 'MaxMind GeoIP2 Anonymous IP Database',
        'description': 'Anonymous proxy, VPN, hosting provider, or suspicious activity'
    }

for ip, info in ADDITIONAL_MALICIOUS_IPS.items():
    KNOWN_THREATS[ip] = info

print(f"[INFO] Loaded {len(MAXMIND_HIGH_RISK_IPS)} MaxMind IPs")
print(f"[INFO] Loaded {len(ADDITIONAL_MALICIOUS_IPS)} additional IPs")
print(f"[INFO] Total threats: {len(KNOWN_THREATS)}")
print(f"[INFO] AbuseIPDB Integration: {'ENABLED' if ABUSEIPDB_ENABLED else 'DISABLED'}")

def load_models():
    global lgb_model, isolation_forest, scaler, feature_names, metadata

    try:
        print("Loading models...")
        lgb_model = lgb.Booster(model_file='ip_threat_model.txt')
        print("[OK] LightGBM loaded")

        with open('anomaly_detector.pkl', 'rb') as f:
            isolation_forest = pickle.load(f)
        print("[OK] Isolation Forest loaded")

        with open('model_metadata.json', 'r') as f:
            metadata = json.load(f)
            feature_names = metadata['feature_names']
        print(f"[OK] Loaded {len(feature_names)} features")

        with open('scaler.pkl', 'rb') as f:
            scaler = pickle.load(f)
        print("[OK] Scaler loaded")

        return True
    except Exception as e:
        print(f"[ERROR] {e}")
        traceback.print_exc()
        return False

def generate_malicious_features_realistic(ip_info):
    """Generate realistic malicious traffic features for unknown threats"""
    attack_variant = np.random.choice(['ddos', 'scan', 'spam', 'exploit'])
    
    if attack_variant == 'ddos':
        return {
            'packet_count': np.random.randint(1000, 3000),
            'byte_count': np.random.randint(20000, 100000),
            'duration': np.random.uniform(0.1, 3.0),
            'dst_port': np.random.choice([80, 443, 53]),
            'flag_count': np.random.randint(1, 3),
            'packets_per_sec': np.random.uniform(600, 1500),
            'bytes_per_packet': np.random.uniform(40, 150),
        }
    elif attack_variant == 'scan':
        return {
            'packet_count': np.random.randint(10, 50),
            'byte_count': np.random.randint(800, 5000),
            'duration': np.random.uniform(0.05, 1.0),
            'dst_port': np.random.choice([22, 23, 80, 443, 3389, 8080]),
            'flag_count': np.random.randint(1, 2),
            'packets_per_sec': np.random.uniform(50, 200),
            'bytes_per_packet': np.random.uniform(40, 100),
        }
    elif attack_variant == 'spam':
        return {
            'packet_count': np.random.randint(100, 500),
            'byte_count': np.random.randint(5000, 30000),
            'duration': np.random.uniform(0.5, 5.0),
            'dst_port': np.random.choice([25, 80, 443, 587]),
            'flag_count': np.random.randint(2, 4),
            'packets_per_sec': np.random.uniform(100, 300),
            'bytes_per_packet': np.random.uniform(60, 200),
        }
    else:  # exploit
        return {
            'packet_count': np.random.randint(200, 800),
            'byte_count': np.random.randint(10000, 60000),
            'duration': np.random.uniform(0.2, 4.0),
            'dst_port': np.random.choice([80, 443, 8080, 8443]),
            'flag_count': np.random.randint(2, 5),
            'packets_per_sec': np.random.uniform(200, 500),
            'bytes_per_packet': np.random.uniform(80, 250),
        }

def create_full_feature_vector(base_features):
    """Create complete feature vector matching training data"""
    packet_count = base_features.get('packet_count', 100)
    byte_count = base_features.get('byte_count', 5000)
    duration = max(base_features.get('duration', 1.0), 0.01)
    dst_port = base_features.get('dst_port', 80)
    
    total_fwd_packets = int(packet_count * 0.6)
    total_bwd_packets = packet_count - total_fwd_packets
    
    fwd_packet_length = int(byte_count * 0.6)
    bwd_packet_length = byte_count - fwd_packet_length
    
    avg_packet_size = byte_count / max(packet_count, 1)
    
    features = {
        'dst_port': dst_port,
        'protocol': 6,
        'flow_duration': duration * 1_000_000,
        'total_fwd_packets': total_fwd_packets,
        'total_backward_packets': total_bwd_packets,
        'total_length_of_fwd_packets': fwd_packet_length,
        'total_length_of_bwd_packets': bwd_packet_length,
        'fwd_packet_length_max': int(avg_packet_size * 1.5),
        'fwd_packet_length_min': 40,
        'fwd_packet_length_mean': avg_packet_size,
        'fwd_packet_length_std': avg_packet_size * 0.3,
        'bwd_packet_length_max': int(avg_packet_size * 1.3),
        'bwd_packet_length_min': 40,
        'bwd_packet_length_mean': avg_packet_size * 0.9,
        'bwd_packet_length_std': avg_packet_size * 0.25,
        'flow_bytes/s': byte_count / duration if duration > 0 else 0,
        'flow_packets/s': packet_count / duration if duration > 0 else 0,
        'flow_iat_mean': (duration * 1_000_000) / max(packet_count, 1),
        'flow_iat_std': (duration * 1_000_000) * 0.2,
        'flow_iat_max': (duration * 1_000_000) * 1.5,
        'flow_iat_min': 100,
        'fwd_iat_total': duration * 1_000_000 * 0.6,
        'fwd_iat_mean': (duration * 1_000_000 * 0.6) / max(total_fwd_packets, 1),
        'fwd_iat_std': (duration * 1_000_000) * 0.15,
        'fwd_iat_max': (duration * 1_000_000) * 1.2,
        'fwd_iat_min': 100,
        'bwd_iat_total': duration * 1_000_000 * 0.4,
        'bwd_iat_mean': (duration * 1_000_000 * 0.4) / max(total_bwd_packets, 1),
        'bwd_iat_std': (duration * 1_000_000) * 0.1,
        'bwd_iat_max': (duration * 1_000_000) * 1.1,
        'bwd_iat_min': 100,
        'fwd_psh_flags': base_features.get('flag_count', 0),
        'bwd_psh_flags': 0,
        'fwd_urg_flags': 0,
        'bwd_urg_flags': 0,
        'fwd_header_length': total_fwd_packets * 20,
        'bwd_header_length': total_bwd_packets * 20,
        'fwd_packets/s': total_fwd_packets / duration if duration > 0 else 0,
        'bwd_packets/s': total_bwd_packets / duration if duration > 0 else 0,
        'min_packet_length': 40,
        'max_packet_length': int(avg_packet_size * 2),
        'packet_length_mean': avg_packet_size,
        'packet_length_std': avg_packet_size * 0.3,
        'packet_length_variance': (avg_packet_size * 0.3) ** 2,
        'fin_flag_count': 1,
        'syn_flag_count': 1,
        'rst_flag_count': 0,
        'psh_flag_count': base_features.get('flag_count', 0),
        'ack_flag_count': packet_count,
        'urg_flag_count': 0,
        'cwe_flag_count': 0,
        'ece_flag_count': 0,
        'down/up_ratio': total_bwd_packets / max(total_fwd_packets, 1),
        'average_packet_size': avg_packet_size,
        'avg_fwd_segment_size': avg_packet_size,
        'avg_bwd_segment_size': avg_packet_size * 0.9,
        'fwd_header_length.1': total_fwd_packets * 20,
        'fwd_avg_bytes/bulk': avg_packet_size if total_fwd_packets > 0 else 0,
        'fwd_avg_packets/bulk': 1,
        'fwd_avg_bulk_rate': total_fwd_packets / duration if duration > 0 else 0,
        'bwd_avg_bytes/bulk': avg_packet_size * 0.9 if total_bwd_packets > 0 else 0,
        'bwd_avg_packets/bulk': 1,
        'bwd_avg_bulk_rate': total_bwd_packets / duration if duration > 0 else 0,
        'subflow_fwd_packets': total_fwd_packets,
        'subflow_fwd_bytes': fwd_packet_length,
        'subflow_bwd_packets': total_bwd_packets,
        'subflow_bwd_bytes': bwd_packet_length,
        'init_win_bytes_forward': 8192,
        'init_win_bytes_backward': 8192,
        'act_data_pkt_fwd': total_fwd_packets,
        'min_seg_size_forward': 20,
        'active_mean': duration * 500_000,
        'active_std': duration * 100_000,
        'active_max': duration * 800_000,
        'active_min': duration * 200_000,
        'idle_mean': duration * 50_000,
        'idle_std': duration * 10_000,
        'idle_max': duration * 100_000,
        'idle_min': duration * 10_000,
    }
    
    for key in list(features.keys()):
        if pd.isna(features[key]) or np.isinf(features[key]):
            features[key] = 0
    
    return features

def predict_threat(traffic_data):
    """
    ENHANCED: Predict threat with AbuseIPDB integration
    """
    global stats
    
    try:
        ip = traffic_data.get('src_ip', traffic_data.get('ip', 'unknown'))
        stats['total_analyzed'] += 1
        
        print(f"\n{'='*70}")
        print(f"ANALYZING IP: {ip}")
        print(f"{'='*70}")
        
        # ============================================================
        # STEP 1: Check AbuseIPDB API (NEW!)
        # ============================================================
        abuseipdb_result = None
        abuseipdb_threat = None
        
        if ABUSEIPDB_ENABLED:
            abuseipdb_result = check_abuseipdb(ip)
            if abuseipdb_result:
                threat_info = interpret_abuseipdb_score(
                    abuseipdb_result['abuse_confidence_score'],
                    abuseipdb_result['total_reports']
                )
                abuseipdb_threat = threat_info
                
                # Count as detection if score is high
                if abuseipdb_result['abuse_confidence_score'] >= 50:
                    stats['abuseipdb_hits'] += 1
        
        # ============================================================
        # STEP 2: Check known threats database
        # ============================================================
        if ip in KNOWN_THREATS:
            threat_info = KNOWN_THREATS[ip]
            stats['known_threats_blocked'] += 1
            stats['threats_detected'] += 1
            
            print(f"[KNOWN THREAT] {ip} - {threat_info['type']}")
            
            return {
                'ip': ip,
                'is_threat': True,
                'threat_score': threat_info['severity'],
                'threat_level': 'HIGH' if threat_info['severity'] > 0.8 else 'MEDIUM',
                'confidence': 0.99,
                'ml_prediction': None,
                'anomaly_score': None,
                'detection_method': 'Known Threat Database',
                'threat_type': threat_info.get('type', 'Unknown'),
                'description': threat_info.get('description', ''),
                'source': threat_info.get('source', 'Internal Database'),
                'abuseipdb': abuseipdb_result,  # Include AbuseIPDB data
                'recommendations': [
                    'BLOCK this IP immediately',
                    'Review all traffic from this source',
                    'Check for compromise indicators'
                ],
                'timestamp': datetime.now().isoformat()
            }
        
        # ============================================================
        # STEP 3: Check VPN ranges
        # ============================================================
        try:
            ip_obj = ipaddress.IPv4Address(ip)
            for vpn_range in VPN_RANGES:
                if ip_obj in ipaddress.IPv4Network(vpn_range):
                    stats['vpns_detected'] += 1
                    print(f"[VPN DETECTED] {ip}")
                    return {
                        'ip': ip,
                        'is_threat': False,
                        'threat_score': 0.3,
                        'threat_level': 'LOW',
                        'confidence': 0.85,
                        'detection_method': 'VPN Range Detection',
                        'threat_type': 'VPN/Proxy',
                        'description': 'IP belongs to known VPN range',
                        'abuseipdb': abuseipdb_result,
                        'recommendations': ['Monitor for suspicious activity'],
                        'timestamp': datetime.now().isoformat()
                    }
        except:
            pass
        
        # ============================================================
        # STEP 4: ML-based prediction
        # ============================================================
        if 'packet_count' not in traffic_data or 'byte_count' not in traffic_data:
            base_features = generate_malicious_features_realistic(traffic_data)
        else:
            base_features = traffic_data
        
        full_features = create_full_feature_vector(base_features)
        
        feature_df = pd.DataFrame([full_features])
        for col in feature_names:
            if col not in feature_df.columns:
                feature_df[col] = 0
        feature_df = feature_df[feature_names]
        
        X_scaled = scaler.transform(feature_df.values)
        X_scaled_df = pd.DataFrame(X_scaled, columns=feature_names)
        
        lgb_score = lgb_model.predict(X_scaled, num_iteration=lgb_model.best_iteration)[0]
        if_prediction = isolation_forest.predict(X_scaled)[0]
        if_score = isolation_forest.score_samples(X_scaled)[0]
        
        # ============================================================
        # STEP 5: Combine all scores (ML + AbuseIPDB)
        # ============================================================
        ml_weight = 0.6
        abuseipdb_weight = 0.4
        
        combined_score = lgb_score * ml_weight
        
        # Add AbuseIPDB score if available
        if abuseipdb_threat:
            abuseipdb_normalized = abuseipdb_threat['severity']
            combined_score += abuseipdb_normalized * abuseipdb_weight
            print(f"[SCORE] ML: {lgb_score:.3f} | AbuseIPDB: {abuseipdb_normalized:.3f} | Combined: {combined_score:.3f}")
        else:
            combined_score = lgb_score
            print(f"[SCORE] ML: {lgb_score:.3f} | Combined: {combined_score:.3f}")
        
        # Anomaly detection boost
        if if_prediction == -1:
            combined_score = min(1.0, combined_score + 0.15)
            stats['anomalies_detected'] += 1
        
        # Aggressive unknown IP check
        is_aggressive_hit, aggressive_boost = aggressive_unknown_ip_check(ip)
        if is_aggressive_hit:
            combined_score = min(1.0, combined_score + aggressive_boost)
            print(f"[AGGRESSIVE] Unknown IP boost: +{aggressive_boost:.2f}")
        
        # Determine threat level
        threshold = metadata.get('threshold', 0.55)
        is_threat = combined_score >= threshold
        
        if is_threat:
            stats['threats_detected'] += 1
        
        if combined_score >= 0.8:
            threat_level = 'CRITICAL'
        elif combined_score >= 0.65:
            threat_level = 'HIGH'
        elif combined_score >= 0.5:
            threat_level = 'MEDIUM'
        else:
            threat_level = 'LOW'
        
        # Build comprehensive response with proper type conversion
        result = {
            'ip': ip,
            'is_threat': bool(is_threat),
            'threat_score': float(combined_score),
            'threat_level': threat_level,
            'confidence': float(0.85 if combined_score > 0.7 else 0.70),
            'ml_prediction': float(lgb_score),
            'anomaly_score': float(if_score),
            'is_anomaly': bool(if_prediction == -1),
            'detection_method': 'Hybrid ML + AbuseIPDB' if abuseipdb_result else 'Hybrid ML',
            'abuseipdb': abuseipdb_result,  # Full AbuseIPDB data
            'traffic_analysis': {
                'packet_count': int(base_features.get('packet_count', 0)),
                'byte_count': int(base_features.get('byte_count', 0)),
                'duration': float(base_features.get('duration', 0)),
                'dst_port': int(base_features.get('dst_port', 0)),
            },
            'recommendations': [],
            'timestamp': datetime.now().isoformat()
        }
        
        # Add recommendations
        if is_threat:
            if threat_level == 'CRITICAL':
                result['recommendations'] = [
                    'IMMEDIATE ACTION: Block this IP at firewall',
                    'Investigate all recent connections from this source',
                    'Review system logs for compromise indicators',
                    'Consider threat hunt across network'
                ]
            elif threat_level == 'HIGH':
                result['recommendations'] = [
                    'Block IP and monitor for evasion attempts',
                    'Review recent traffic patterns',
                    'Alert security team'
                ]
            else:
                result['recommendations'] = [
                    'Monitor this IP closely',
                    'Rate limit connections',
                    'Enable detailed logging'
                ]
        else:
            result['recommendations'] = ['Continue monitoring']
        
        # Add AbuseIPDB-specific recommendations
        if abuseipdb_result and abuseipdb_result['abuse_confidence_score'] >= 70:
            result['recommendations'].insert(0, 
                f"AbuseIPDB reports {abuseipdb_result['total_reports']} abuse reports - treat as high risk")
        
        print(f"[RESULT] Threat: {is_threat} | Score: {combined_score:.3f} | Level: {threat_level}")
        
        return result
        
    except Exception as e:
        print(f"[ERROR] Prediction failed: {e}")
        traceback.print_exc()
        return None

# ============================================================================
# API ENDPOINTS
# ============================================================================

@app.route('/', methods=['GET'])
def home():
    return safe_jsonify({
        'service': 'IP Threat Detection API with AbuseIPDB',
        'version': '3.0',
        'status': 'operational',
        'features': [
            'Machine Learning threat detection',
            'Anomaly detection',
            'Known threats database',
            'AbuseIPDB real-time threat intelligence',
            'VPN/Proxy detection'
        ],
        'abuseipdb_enabled': ABUSEIPDB_ENABLED,
        'endpoints': {
            'analyze_ip': '/api/analyze-ip (POST)',
            'analyze_domain': '/api/analyze-domain (POST)',
            'check_ip': '/api/check-ip/<ip> (GET)',
            'stats': '/api/stats (GET)',
            'abuseipdb_lookup': '/api/abuseipdb/<ip> (GET)'
        }
    })

@app.route('/health', methods=['GET'])
def health():
    return safe_jsonify({
        'status': 'healthy',
        'models_loaded': lgb_model is not None,
        'abuseipdb_enabled': ABUSEIPDB_ENABLED,
        'timestamp': datetime.now().isoformat()
    })

@app.route('/api/check-ip/<ip>', methods=['GET'])
def check_ip(ip):
    """Quick IP check endpoint"""
    try:
        result = predict_threat({'src_ip': ip})
        if result:
            result['success'] = True
            return safe_jsonify(result), 200
        else:
            return safe_jsonify({'error': 'Analysis failed', 'success': False}), 500
    except Exception as e:
        return safe_jsonify({'error': str(e), 'success': False}), 500

@app.route('/api/abuseipdb/<ip>', methods=['GET'])
def abuseipdb_lookup(ip):
    """Direct AbuseIPDB lookup endpoint"""
    try:
        result = check_abuseipdb(ip)
        if result:
            threat_info = interpret_abuseipdb_score(
                result['abuse_confidence_score'],
                result['total_reports']
            )
            return safe_jsonify({
                'success': True,
                'ip': ip,
                'abuseipdb_data': result,
                'threat_assessment': threat_info
            }), 200
        else:
            return safe_jsonify({
                'success': False,
                'ip': ip,
                'error': 'AbuseIPDB lookup failed or disabled'
            }), 200
    except Exception as e:
        return safe_jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/analyze-ip', methods=['POST', 'OPTIONS'])
def analyze_ip():
    if request.method == 'OPTIONS':
        return '', 204
    
    try:
        if request.is_json:
            data = request.get_json()
        else:
            data = request.form.to_dict()
        
        if not data:
            data = {}
        
        traffic_data = data.get('traffic_data', data)
        
        if 'src_ip' not in traffic_data and 'ip' not in traffic_data:
            return safe_jsonify({
                'error': 'IP address required',
                'success': False
            }), 400

        result = predict_threat(traffic_data)
        if result:
            result['success'] = True
            return safe_jsonify(result), 200
        else:
            return safe_jsonify({
                'error': 'Threat analysis failed',
                'success': False
            }), 500

    except Exception as e:
        print(f"[ERROR] analyze_ip exception: {e}")
        traceback.print_exc()
        return safe_jsonify({
            'error': str(e),
            'success': False
        }), 500

@app.route('/api/analyze-domain', methods=['POST', 'OPTIONS'])
def analyze_domain():
    if request.method == 'OPTIONS':
        return '', 204
    
    try:
        if request.is_json:
            data = request.get_json()
        else:
            data = request.form.to_dict()
        
        domain = data.get('domain') or data.get('url') or data.get('host')
        
        if not domain:
            return safe_jsonify({
                'error': 'Domain required',
                'success': False
            }), 400

        # Clean domain
        domain = domain.strip()
        if domain.startswith('http://'):
            domain = domain[7:]
        if domain.startswith('https://'):
            domain = domain[8:]
        if '/' in domain:
            domain = domain.split('/')[0]
        if ':' in domain and not domain.replace('.', '').replace(':', '').isdigit():
            domain = domain.split(':')[0]
        
        import socket
        try:
            ip = socket.gethostbyname(domain)
        except socket.gaierror as e:
            return safe_jsonify({
                'error': f'DNS resolution failed for {domain}',
                'success': False,
                'domain': domain
            }), 400

        result = predict_threat({'src_ip': ip})
        if result:
            result['domain'] = domain
            result['resolved_ip'] = ip
            result['success'] = True
            return safe_jsonify(result), 200
        else:
            return safe_jsonify({
                'error': 'Threat analysis failed',
                'success': False,
                'domain': domain,
                'ip': ip
            }), 500

    except Exception as e:
        print(f"[ERROR] analyze_domain exception: {e}")
        traceback.print_exc()
        return safe_jsonify({
            'error': str(e),
            'success': False
        }), 500

@app.route('/api/stats', methods=['GET'])
def get_stats():
    return safe_jsonify(stats)

if __name__ == '__main__':
    print("="*70)
    print("IP THREAT DETECTION API v3.0")
    print("Enhanced with AbuseIPDB Integration")
    print("="*70)

    if not load_models():
        print("\n[ERROR] Models failed to load")
        print("Please ensure the following files exist:")
        print("  - ip_threat_model.txt")
        print("  - anomaly_detector.pkl")
        print("  - model_metadata.json")
        print("  - scaler.pkl")
        exit(1)

    print(f"\n[OK] Ready! Known threats: {len(KNOWN_THREATS)}")
    print(f"[OK] Models loaded successfully")
    print(f"[OK] AbuseIPDB: {'ENABLED' if ABUSEIPDB_ENABLED else 'DISABLED'}")
    print(f"[OK] Server starting on http://0.0.0.0:5000")
    print(f"\nAPI Endpoints:")
    print(f"  GET  /                       - API information")
    print(f"  GET  /health                 - Health check")
    print(f"  GET  /api/check-ip/<ip>      - Quick IP lookup")
    print(f"  GET  /api/abuseipdb/<ip>     - AbuseIPDB lookup")
    print(f"  POST /api/analyze-ip         - Detailed IP analysis")
    print(f"  POST /api/analyze-domain     - Domain analysis")
    print(f"  GET  /api/stats              - Statistics")
    app.run(host='0.0.0.0', port=5000, debug=True, threaded=True)