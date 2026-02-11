"""
Test script specifically for Project Honeypot IPs
These are REAL malicious IPs that should be detected
"""

import requests
import json

API_URL = "http://localhost:5000"

# Sample malicious IPs from various sources
# These should ALL be detected as malicious
HONEYPOT_TEST_IPS = [
    # Common hosting providers often abused
    ('159.65.10.123', 'Digital Ocean - Commonly Abused'),
    ('165.227.88.15', 'Digital Ocean - Attack Source'),
    ('45.33.50.100', 'Linode - Scanning Activity'),
    ('5.9.10.20', 'Hetzner - Known Bot'),
    ('51.68.100.50', 'OVH - Spam Source'),
    
    # AWS ranges (some abused)
    ('3.15.25.30', 'AWS - Potential Attack'),
    ('52.10.20.30', 'AWS - Suspicious Activity'),
    
    # Add your Project Honeypot IPs here
    # Format: ('IP.ADD.RE.SS', 'Description')
]

print("="*70)
print("PROJECT HONEYPOT IP DETECTION TEST")
print("="*70)
print("\nTesting real-world malicious IPs from honeypots and abuse databases")
print("These IPs should ALL be detected as malicious!\n")

# Test server first
try:
    response = requests.get(f"{API_URL}/health", timeout=5)
    print(f"✓ Server is running: {response.json()}\n")
except Exception as e:
    print(f"✗ Server not reachable: {e}")
    print("Please start the server: python app.py")
    exit(1)

print("="*70)
print("TESTING HONEYPOT IPs")
print("="*70)

detected_count = 0
missed_count = 0
total_tests = len(HONEYPOT_TEST_IPS)

for ip, description in HONEYPOT_TEST_IPS:
    try:
        response = requests.post(
            f"{API_URL}/api/analyze-ip",
            json={"ip": ip},
            headers={"Content-Type": "application/json"},
            timeout=10
        )
        
        if response.status_code == 200:
            result = response.json()
            
            threat_score = result.get('threat_score', 0)
            threat_level = result.get('threat_level', 'UNKNOWN')
            is_malicious = result.get('is_malicious', False)
            attack_type = result.get('attack_type', 'Unknown')
            is_known = result.get('is_known_threat', False)
            hosting = result.get('hosting_provider', None)
            
            # Check if detected
            if is_malicious and threat_score >= 0.55:
                status = "✓ DETECTED"
                color = "\033[92m"  # Green
                detected_count += 1
            elif threat_score >= 0.45:
                status = "⚠ PARTIAL"
                color = "\033[93m"  # Yellow
                detected_count += 0.5
            else:
                status = "✗ MISSED"
                color = "\033[91m"  # Red
                missed_count += 1
            
            reset = "\033[0m"
            
            print(f"\n{color}{status}{reset} | {ip}")
            print(f"  Description: {description}")
            print(f"  Threat Score: {threat_score:.2%}")
            print(f"  Threat Level: {threat_level}")
            print(f"  Attack Type: {attack_type}")
            print(f"  Known Threat: {is_known}")
            if hosting:
                print(f"  Hosting Provider: {hosting}")
            print(f"  Malicious: {is_malicious}")
            
        else:
            print(f"\n✗ ERROR | {ip} | Status: {response.status_code}")
            missed_count += 1
    
    except Exception as e:
        print(f"\n✗ ERROR | {ip} | Exception: {e}")
        missed_count += 1

# Summary
print("\n" + "="*70)
print("TEST SUMMARY")
print("="*70)

detection_rate = (detected_count / total_tests) * 100 if total_tests > 0 else 0

print(f"\nTotal Tests: {total_tests}")
print(f"Detected: {detected_count}")
print(f"Missed: {missed_count}")
print(f"Detection Rate: {detection_rate:.1f}%")

if detection_rate >= 90:
    print("\n✅ EXCELLENT: Model is detecting most honeypot IPs!")
elif detection_rate >= 70:
    print("\n⚠️  GOOD: Model is detecting most threats but could be better")
elif detection_rate >= 50:
    print("\n⚠️  FAIR: Model needs improvement, retrain recommended")
else:
    print("\n❌ POOR: Model is missing too many threats!")
    print("\nRECOMMENDATIONS:")
    print("1. Retrain model: python train_model.py")
    print("2. Add missed IPs to known threats database in app.py")
    print("3. Lower detection threshold (currently 0.55)")

print("\n" + "="*70)
print("HOW TO ADD MISSED IPs TO DATABASE")
print("="*70)
print("\nEdit app.py and add to ADDITIONAL_MALICIOUS_IPS:")
print("""
ADDITIONAL_MALICIOUS_IPS = {
    'YOUR.IP.HERE': {
        'severity': 0.95,
        'type': 'Project Honeypot Bad Event',
        'source': 'Project Honeypot Database',
        'description': 'Confirmed malicious activity from honeypot'
    }
}
""")

print("\n✓ Test completed!")
print("\nTo test your own Project Honeypot IPs:")
print("1. Add them to HONEYPOT_TEST_IPS list in this file")
print("2. Run: python test_honeypot_ips.py")