"""
Test script for analyzing IPs with synthetic traffic features
Demonstrates different traffic patterns and their detection
"""

import requests
import json

API_URL = 'http://localhost:5000'

def test_basic_ip(ip):
    """Test basic IP analysis (auto-generates benign features)"""
    print(f"\n{'='*60}")
    print(f"TEST 1: Basic IP Analysis - {ip}")
    print('='*60)
    
    response = requests.post(f'{API_URL}/api/analyze-ip', 
                            json={'ip': ip})
    
    result = response.json()
    print(json.dumps(result, indent=2))
    return result

def test_ddos_pattern(ip):
    """Test DDoS traffic pattern (high packet rate, short duration)"""
    print(f"\n{'='*60}")
    print(f"TEST 2: DDoS Pattern - {ip}")
    print('='*60)
    
    traffic_data = {
        'ip': ip,
        'packet_count': 1500,      # Very high
        'byte_count': 30000,        # Moderate bytes
        'duration': 0.5,            # Very short
        'dst_port': 80,             # HTTP
        'flag_count': 2
    }
    
    response = requests.post(f'{API_URL}/api/analyze-with-traffic',
                            json=traffic_data)
    
    result = response.json()
    print(f"Traffic Pattern: {traffic_data}")
    print(f"\nResult:")
    print(json.dumps(result, indent=2))
    return result

def test_port_scan_pattern(ip):
    """Test Port Scan pattern (minimal data, short duration)"""
    print(f"\n{'='*60}")
    print(f"TEST 3: Port Scan Pattern - {ip}")
    print('='*60)
    
    traffic_data = {
        'ip': ip,
        'packet_count': 10,         # Very low
        'byte_count': 500,          # Minimal
        'duration': 0.05,           # Extremely short
        'dst_port': 445,            # SMB port
        'flag_count': 1
    }
    
    response = requests.post(f'{API_URL}/api/analyze-with-traffic',
                            json=traffic_data)
    
    result = response.json()
    print(f"Traffic Pattern: {traffic_data}")
    print(f"\nResult:")
    print(json.dumps(result, indent=2))
    return result

def test_infiltration_pattern(ip):
    """Test Infiltration pattern (suspicious ports, moderate traffic)"""
    print(f"\n{'='*60}")
    print(f"TEST 4: Infiltration Pattern - {ip}")
    print('='*60)
    
    traffic_data = {
        'ip': ip,
        'packet_count': 120,        # Moderate
        'byte_count': 15000,        # Moderate
        'duration': 15.0,           # Long duration
        'dst_port': 3389,           # RDP
        'flag_count': 5
    }
    
    response = requests.post(f'{API_URL}/api/analyze-with-traffic',
                            json=traffic_data)
    
    result = response.json()
    print(f"Traffic Pattern: {traffic_data}")
    print(f"\nResult:")
    print(json.dumps(result, indent=2))
    return result

def test_normal_web_traffic(ip):
    """Test Normal HTTPS web traffic"""
    print(f"\n{'='*60}")
    print(f"TEST 5: Normal Web Traffic - {ip}")
    print('='*60)
    
    traffic_data = {
        'ip': ip,
        'packet_count': 200,        # Normal
        'byte_count': 250000,       # Large (web page with images)
        'duration': 5.0,            # Normal duration
        'dst_port': 443,            # HTTPS
        'flag_count': 4
    }
    
    response = requests.post(f'{API_URL}/api/analyze-with-traffic',
                            json=traffic_data)
    
    result = response.json()
    print(f"Traffic Pattern: {traffic_data}")
    print(f"\nResult:")
    print(json.dumps(result, indent=2))
    return result

def test_known_malicious_ip():
    """Test known malicious IP from database"""
    print(f"\n{'='*60}")
    print(f"TEST 6: Known Malicious IP")
    print('='*60)
    
    malicious_ip = '23.113.229.71'  # From MaxMind database
    
    response = requests.post(f'{API_URL}/api/analyze-ip',
                            json={'ip': malicious_ip})
    
    result = response.json()
    print(json.dumps(result, indent=2))
    return result

def main():
    """Run all tests"""
    print("\n" + "="*60)
    print("SYNTHETIC TRAFFIC FEATURE TESTING")
    print("="*60)
    
    # Test with a safe IP (Google DNS)
    test_ip = '8.8.8.8'
    
    try:
        # Test 1: Basic analysis (auto-generates benign features)
        test_basic_ip(test_ip)
        
        # Test 2: DDoS attack pattern
        test_ddos_pattern(test_ip)
        
        # Test 3: Port scan pattern
        test_port_scan_pattern(test_ip)
        
        # Test 4: Infiltration attempt
        test_infiltration_pattern(test_ip)
        
        # Test 5: Normal web traffic
        test_normal_web_traffic(test_ip)
        
        # Test 6: Known malicious IP
        test_known_malicious_ip()
        
        print("\n" + "="*60)
        print("TESTING COMPLETE")
        print("="*60)
        
        print("\n📊 Summary:")
        print("- Test 1: Basic IP → Auto-generated benign features")
        print("- Test 2: DDoS Pattern → High packet rate should trigger HIGH/CRITICAL")
        print("- Test 3: Port Scan → Low traffic should trigger detection")
        print("- Test 4: Infiltration → Suspicious port + pattern")
        print("- Test 5: Normal HTTPS → Should be BENIGN/LOW")
        print("- Test 6: Known Malicious → Immediate CRITICAL detection")
        
    except requests.exceptions.ConnectionError:
        print("\n❌ ERROR: Could not connect to API at http://localhost:5000")
        print("Please ensure the Flask API is running!")
    except Exception as e:
        print(f"\n❌ ERROR: {e}")

if __name__ == "__main__":
    main()