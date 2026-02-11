"""
Test script for AbuseIPDB-enhanced IP Threat Detection API
"""
import requests
import json

API_URL = "http://localhost:5000"

def test_ip_analysis(ip):
    """Test IP analysis with AbuseIPDB integration"""
    print(f"\n{'='*70}")
    print(f"Testing IP: {ip}")
    print(f"{'='*70}")
    
    response = requests.post(
        f"{API_URL}/api/analyze-ip",
        json={"ip": ip}
    )
    
    if response.status_code == 200:
        result = response.json()
        print(f"\n✓ Analysis completed")
        print(f"  Threat Level: {result.get('threat_level', 'N/A')}")
        print(f"  Threat Score: {result.get('threat_score', 0):.3f}")
        print(f"  Is Threat: {result.get('is_threat', False)}")
        print(f"  Detection Method: {result.get('detection_method', 'N/A')}")
        
        # Display AbuseIPDB info if available
        if result.get('abuseipdb'):
            abuse_data = result['abuseipdb']
            print(f"\n  AbuseIPDB Intelligence:")
            print(f"    Abuse Score: {abuse_data.get('abuse_confidence_score', 0)}%")
            print(f"    Total Reports: {abuse_data.get('total_reports', 0)}")
            print(f"    Country: {abuse_data.get('country_code', 'Unknown')}")
            print(f"    ISP: {abuse_data.get('isp', 'Unknown')}")
            print(f"    Usage Type: {abuse_data.get('usage_type', 'Unknown')}")
            
            if abuse_data.get('is_tor'):
                print(f"    ⚠️  TOR Exit Node")
            if abuse_data.get('is_whitelisted'):
                print(f"    ✓ Whitelisted")
        
        # Display recommendations
        if result.get('recommendations'):
            print(f"\n  Recommendations:")
            for rec in result['recommendations']:
                print(f"    • {rec}")
        
        return result
    else:
        print(f"✗ Error: {response.status_code}")
        print(f"  {response.text}")
        return None

def test_abuseipdb_direct(ip):
    """Test direct AbuseIPDB lookup"""
    print(f"\n{'='*70}")
    print(f"Direct AbuseIPDB Lookup: {ip}")
    print(f"{'='*70}")
    
    response = requests.get(f"{API_URL}/api/abuseipdb/{ip}")
    
    if response.status_code == 200:
        result = response.json()
        if result.get('success'):
            abuse_data = result.get('abuseipdb_data', {})
            threat = result.get('threat_assessment', {})
            
            print(f"\n✓ AbuseIPDB Data Retrieved")
            print(f"  Abuse Score: {abuse_data.get('abuse_confidence_score', 0)}%")
            print(f"  Total Reports: {abuse_data.get('total_reports', 0)}")
            print(f"  Distinct Reporters: {abuse_data.get('num_distinct_users', 0)}")
            print(f"  Country: {abuse_data.get('country_code', 'Unknown')}")
            print(f"  ISP: {abuse_data.get('isp', 'Unknown')}")
            print(f"\n  Threat Assessment:")
            print(f"    Level: {threat.get('level', 'Unknown')}")
            print(f"    Severity: {threat.get('severity', 0):.2f}")
            print(f"    Description: {threat.get('description', 'N/A')}")
            
            return result
        else:
            print(f"✗ Lookup failed or API disabled")
            return None
    else:
        print(f"✗ Error: {response.status_code}")
        return None

def test_domain_analysis(domain):
    """Test domain analysis"""
    print(f"\n{'='*70}")
    print(f"Testing Domain: {domain}")
    print(f"{'='*70}")
    
    response = requests.post(
        f"{API_URL}/api/analyze-domain",
        json={"domain": domain}
    )
    
    if response.status_code == 200:
        result = response.json()
        print(f"\n✓ Domain resolved to: {result.get('resolved_ip', 'N/A')}")
        print(f"  Threat Level: {result.get('threat_level', 'N/A')}")
        print(f"  Threat Score: {result.get('threat_score', 0):.3f}")
        
        if result.get('abuseipdb'):
            abuse_data = result['abuseipdb']
            print(f"\n  AbuseIPDB: {abuse_data.get('abuse_confidence_score', 0)}% abuse score")
        
        return result
    else:
        print(f"✗ Error: {response.status_code}")
        return None

def get_stats():
    """Get API statistics"""
    print(f"\n{'='*70}")
    print(f"API Statistics")
    print(f"{'='*70}")
    
    response = requests.get(f"{API_URL}/api/stats")
    
    if response.status_code == 200:
        stats = response.json()
        print(f"\n  Total Analyzed: {stats.get('total_analyzed', 0)}")
        print(f"  Threats Detected: {stats.get('threats_detected', 0)}")
        print(f"  AbuseIPDB Hits: {stats.get('abuseipdb_hits', 0)}")
        print(f"  Known Threats Blocked: {stats.get('known_threats_blocked', 0)}")
        print(f"  Anomalies Detected: {stats.get('anomalies_detected', 0)}")
        print(f"  VPNs Detected: {stats.get('vpns_detected', 0)}")
        return stats
    else:
        print(f"✗ Error retrieving stats")
        return None

def main():
    """Run comprehensive tests"""
    print("\n" + "="*70)
    print("IP THREAT DETECTION API - TEST SUITE")
    print("With AbuseIPDB Integration")
    print("="*70)
    
    # Test IPs
    test_ips = [
        ("8.8.8.8", "Google DNS - Should be clean"),
        ("1.1.1.1", "Cloudflare DNS - Should be clean"),
        ("185.220.101.1", "Known malicious - Should be flagged"),
        ("35.240.75.51", "Known threat from database"),
        ("112.196.70.142", "Known threat from abuseipdb")
    ]
    
    for ip, description in test_ips:
        print(f"\n\n{'#'*70}")
        print(f"# {description}")
        print(f"{'#'*70}")
        
        # Full analysis
        test_ip_analysis(ip)
        
        # Direct AbuseIPDB lookup
        test_abuseipdb_direct(ip)
    
    # Test domain
    print(f"\n\n{'#'*70}")
    print(f"# Testing Domain Analysis")
    print(f"{'#'*70}")
    test_domain_analysis("google.com")
    
    # Get final stats
    get_stats()
    
    print("\n" + "="*70)
    print("Tests completed!")
    print("="*70)

if __name__ == "__main__":
    try:
        # Check if server is running
        response = requests.get(f"{API_URL}/health", timeout=2)
        if response.status_code == 200:
            print("✓ Server is running")
            main()
        else:
            print("✗ Server responded with error")
    except requests.exceptions.ConnectionError:
        print("✗ Cannot connect to server")
        print("Please start the server first: python app.py")
    except Exception as e:
        print(f"✗ Error: {e}")