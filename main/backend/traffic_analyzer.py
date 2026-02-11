"""
Real-Time Network Traffic Analyzer with ML Threat Detection
Captures live packets, extracts features, and detects threats using ML
"""

from scapy.all import sniff, IP, TCP, UDP, ICMP
from collections import defaultdict
import time
import requests
import threading
import json
import sys
from datetime import datetime

class NetworkFlow:
    """Represents a network flow with traffic statistics"""
    
    def __init__(self, src_ip, dst_ip, src_port, dst_port, protocol):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol
        
        self.packets = []
        self.start_time = time.time()
        self.last_time = time.time()
        self.packet_count = 0
        self.total_bytes = 0
        self.tcp_flags = set()
        
    def add_packet(self, packet_size, timestamp=None):
        """Add packet to flow"""
        if timestamp is None:
            timestamp = time.time()
        
        self.packets.append({
            'time': timestamp,
            'size': packet_size
        })
        
        self.packet_count += 1
        self.total_bytes += packet_size
        self.last_time = timestamp
    
    def add_tcp_flag(self, flag):
        """Track TCP flags"""
        self.tcp_flags.add(str(flag))
    
    def get_duration(self):
        """Get flow duration"""
        return max(self.last_time - self.start_time, 0.001)
    
    def get_features(self):
        """Extract ML features from flow"""
        duration = self.get_duration()
        
        # Basic stats
        packet_count = self.packet_count
        total_bytes = self.total_bytes
        
        # Packet sizes
        sizes = [p['size'] for p in self.packets]
        avg_size = sum(sizes) / len(sizes) if sizes else 0
        max_size = max(sizes) if sizes else 0
        min_size = min(sizes) if sizes else 0
        
        # Inter-arrival times
        iats = []
        for i in range(1, len(self.packets)):
            iat = self.packets[i]['time'] - self.packets[i-1]['time']
            iats.append(iat)
        avg_iat = sum(iats) / len(iats) if iats else 0
        
        # Calculate forward/backward (assume 60/40 split)
        fwd_packets = int(packet_count * 0.6)
        bwd_packets = packet_count - fwd_packets
        fwd_bytes = int(total_bytes * 0.6)
        bwd_bytes = total_bytes - fwd_bytes
        
        return {
            'src_ip': self.src_ip,
            'dst_ip': self.dst_ip,
            'src_port': self.src_port,
            'dst_port': self.dst_port,
            'protocol': self.protocol,
            
            # Basic metrics
            'duration': duration,
            'packet_count': packet_count,
            'byte_count': total_bytes,
            'flag_count': len(self.tcp_flags),
            
            # Rates
            'flow_packets/s': packet_count / duration,
            'flow_bytes/s': total_bytes / duration,
            
            # Packet sizes
            'avg_packet_size': avg_size,
            'max_packet_size': max_size,
            'min_packet_size': min_size,
            
            # Timing
            'flow_iat_mean': avg_iat,
            
            # Forward/Backward
            'total_forward_packets': fwd_packets,
            'total_backward_packets': bwd_packets,
            'total_length_of_fwd_packets': fwd_bytes,
            'total_length_of_bwd_packets': bwd_bytes,
            
            # Additional derived features
            'fwd_packet_length_mean': fwd_bytes / fwd_packets if fwd_packets > 0 else 0,
            'bwd_packet_length_mean': bwd_bytes / bwd_packets if bwd_packets > 0 else 0,
        }
    
    def is_expired(self, timeout=60):
        """Check if flow is expired"""
        return (time.time() - self.last_time) > timeout
    
    def __str__(self):
        return f"{self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port} ({self.protocol})"


class TrafficAnalyzer:
    """Real-time network traffic analyzer with ML detection"""
    
    def __init__(self, api_url="http://localhost:5000", analysis_interval=5):
        self.api_url = api_url
        self.analysis_interval = analysis_interval
        
        self.flows = {}
        self.flow_lock = threading.Lock()
        
        self.stats = {
            'packets_captured': 0,
            'flows_analyzed': 0,
            'threats_detected': 0,
            'false_positives': 0
        }
        
        self.last_analysis = time.time()
        self.running = True
        
        # Start background analyzer
        self.analyzer_thread = threading.Thread(target=self._background_analyzer, daemon=True)
        self.analyzer_thread.start()
    
    def _extract_flow_key(self, packet):
        """Extract unique flow identifier from packet"""
        if IP not in packet:
            return None, None
        
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        
        if TCP in packet:
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            protocol = 'TCP'
            tcp_flags = packet[TCP].flags
        elif UDP in packet:
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            protocol = 'UDP'
            tcp_flags = None
        else:
            src_port = 0
            dst_port = 0
            protocol = 'OTHER'
            tcp_flags = None
        
        # Bidirectional flow key (normalize by sorting)
        if src_ip < dst_ip:
            flow_key = f"{src_ip}-{src_port}-{dst_ip}-{dst_port}-{protocol}"
        else:
            flow_key = f"{dst_ip}-{dst_port}-{src_ip}-{src_port}-{protocol}"
        
        return flow_key, (src_ip, dst_ip, src_port, dst_port, protocol, tcp_flags)
    
    def _process_packet(self, packet):
        """Process individual packet"""
        try:
            self.stats['packets_captured'] += 1
            
            flow_key, flow_info = self._extract_flow_key(packet)
            if not flow_key:
                return
            
            src_ip, dst_ip, src_port, dst_port, protocol, tcp_flags = flow_info
            
            with self.flow_lock:
                # Create or get flow
                if flow_key not in self.flows:
                    self.flows[flow_key] = NetworkFlow(
                        src_ip, dst_ip, src_port, dst_port, protocol
                    )
                
                flow = self.flows[flow_key]
                
                # Add packet to flow
                packet_size = len(packet) if hasattr(packet, '__len__') else 64
                flow.add_packet(packet_size)
                
                # Add TCP flags
                if tcp_flags:
                    flow.add_tcp_flag(tcp_flags)
                
        except Exception as e:
            print(f"[ERROR] Packet processing failed: {e}")
    
    def _background_analyzer(self):
        """Background thread for periodic flow analysis"""
        while self.running:
            time.sleep(1)
            
            if time.time() - self.last_analysis >= self.analysis_interval:
                self._analyze_flows()
                self.last_analysis = time.time()
    
    def _analyze_flows(self):
        """Analyze collected flows with ML"""
        with self.flow_lock:
            if not self.flows:
                return
            
            print(f"\n{'='*80}")
            print(f"[ANALYSIS] Analyzing {len(self.flows)} active flows...")
            print(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
            print('='*80)
            
            flows_to_analyze = list(self.flows.items())
        
        threats_found = 0
        
        for flow_key, flow in flows_to_analyze:
            # Skip flows with too few packets
            if flow.packet_count < 5:
                continue
            
            try:
                # Extract features
                features = flow.get_features()
                
                # Send to API
                response = requests.post(
                    f"{self.api_url}/api/analyze-traffic",
                    json={'traffic_data': features},
                    timeout=5
                )
                
                if response.status_code == 200:
                    result = response.json()
                    self.stats['flows_analyzed'] += 1
                    
                    if result.get('is_malicious'):
                        threats_found += 1
                        self.stats['threats_detected'] += 1
                        self._alert_threat(flow, features, result)
                    else:
                        self._log_benign(flow, features, result)
                else:
                    print(f"[ERROR] API returned status {response.status_code}")
                
            except requests.exceptions.Timeout:
                print(f"[WARN] Analysis timeout for {flow}")
            except requests.exceptions.ConnectionError:
                print(f"[ERROR] Cannot connect to API at {self.api_url}")
                print(f"        Make sure Flask API is running!")
                break
            except Exception as e:
                print(f"[ERROR] Analysis failed for {flow}: {e}")
        
        # Clean up expired flows
        self._cleanup_expired_flows()
        
        # Summary
        if flows_to_analyze:
            print(f"\n{'='*80}")
            print(f"[SUMMARY] {threats_found} threats detected | "
                  f"{len(flows_to_analyze)} flows analyzed")
            print('='*80)
    
    def _alert_threat(self, flow, features, result):
        """Display threat alert"""
        print(f"\n{'='*80}")
        print(f"🚨 THREAT DETECTED!")
        print('='*80)
        print(f"Flow:           {flow}")
        print(f"Threat Score:   {result.get('threat_score', 0):.1%}")
        print(f"Threat Level:   {result.get('threat_level', 'UNKNOWN')}")
        print(f"Attack Type:    {result.get('attack_type', 'Unknown')}")
        print(f"Known Threat:   {'YES' if result.get('is_known_threat') else 'NO'}")
        print(f"VPN Detected:   {'YES' if result.get('vpn_detected') else 'NO'}")
        print(f"Anomaly:        {'YES' if result.get('is_anomaly') else 'NO'}")
        print(f"\nTraffic Stats:")
        print(f"  Packets:      {features['packet_count']}")
        print(f"  Bytes:        {features['byte_count']:,}")
        print(f"  Duration:     {features['duration']:.2f}s")
        print(f"  Packet Rate:  {features['flow_packets/s']:.0f} pps")
        print(f"  Byte Rate:    {features['flow_bytes/s']/1024:.1f} KB/s")
        
        if result.get('source'):
            print(f"\nSource:         {result['source']}")
        if result.get('description'):
            print(f"Description:    {result['description']}")
        
        print('='*80)
    
    def _log_benign(self, flow, features, result):
        """Log benign flow"""
        threat_score = result.get('threat_score', 0)
        attack_type = result.get('attack_type', 'Unknown')
        
        print(f"[OK] {flow.src_ip} → {flow.dst_ip}:{flow.dst_port}")
        print(f"     Score: {threat_score:.1%} | {attack_type} | "
              f"Packets: {features['packet_count']} | "
              f"Rate: {features['flow_packets/s']:.0f} pps")
    
    def _cleanup_expired_flows(self, timeout=120):
        """Remove expired flows"""
        with self.flow_lock:
            expired = [k for k, v in self.flows.items() if v.is_expired(timeout)]
            for key in expired:
                del self.flows[key]
            
            if expired:
                print(f"[CLEANUP] Removed {len(expired)} expired flows")
    
    def start_capture(self, interface=None, filter_str="ip", packet_count=0):
        """Start packet capture"""
        print("="*80)
        print("REAL-TIME NETWORK TRAFFIC ANALYZER")
        print("ML-Powered Threat Detection System")
        print("="*80)
        print(f"\nConfiguration:")
        print(f"  API Endpoint:      {self.api_url}")
        print(f"  Interface:         {interface or 'default'}")
        print(f"  Filter:            {filter_str}")
        print(f"  Analysis Interval: {self.analysis_interval}s")
        print(f"  Packet Limit:      {'Unlimited' if packet_count == 0 else packet_count}")
        print("\n" + "="*80)
        
        # Test API connection
        try:
            response = requests.get(f"{self.api_url}/health", timeout=2)
            if response.status_code == 200:
                health = response.json()
                print(f"[OK] API is healthy")
                print(f"     Models loaded: {health.get('models_loaded', False)}")
                print(f"     Known threats: {health.get('malicious_ips_loaded', 0)}")
            else:
                print(f"[WARN] API returned status {response.status_code}")
        except Exception as e:
            print(f"[ERROR] Cannot connect to API: {e}")
            print(f"        Make sure Flask API is running at {self.api_url}")
            return
        
        print("="*80)
        print("\n🔍 Starting packet capture... Press Ctrl+C to stop\n")
        
        try:
            sniff(
                iface=interface,
                filter=filter_str,
                prn=self._process_packet,
                store=False,
                count=packet_count
            )
        except KeyboardInterrupt:
            print("\n\n[STOP] Capture stopped by user")
            self._final_analysis()
        except PermissionError:
            print("\n[ERROR] Permission denied!")
            print("        Run with sudo/administrator privileges:")
            if sys.platform == 'win32':
                print("        - Right-click Command Prompt → Run as Administrator")
            else:
                print("        - sudo python traffic_analyzer.py")
        except Exception as e:
            print(f"\n[ERROR] Capture failed: {e}")
            import traceback
            traceback.print_exc()
        finally:
            self.running = False
    
    def _final_analysis(self):
        """Final analysis and statistics"""
        print("\n" + "="*80)
        print("FINAL ANALYSIS")
        print("="*80)
        
        # Analyze remaining flows
        self._analyze_flows()
        
        # Display statistics
        print(f"\n{'='*80}")
        print("SESSION STATISTICS")
        print('='*80)
        print(f"Packets Captured:   {self.stats['packets_captured']:,}")
        print(f"Flows Analyzed:     {self.stats['flows_analyzed']}")
        print(f"Threats Detected:   {self.stats['threats_detected']}")
        print(f"Active Flows:       {len(self.flows)}")
        print('='*80)


def main():
    """Main entry point"""
    import argparse
    
    parser = argparse.ArgumentParser(
        description='Real-time network traffic analyzer with ML threat detection',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Basic usage (default interface)
  python traffic_analyzer.py
  
  # Specific interface
  python traffic_analyzer.py -i eth0
  
  # Custom analysis interval
  python traffic_analyzer.py --interval 10
  
  # Filter specific traffic
  python traffic_analyzer.py -f "tcp port 80 or tcp port 443"
  
  # Capture limited packets
  python traffic_analyzer.py -c 1000
  
  # Custom API endpoint
  python traffic_analyzer.py --api http://192.168.1.10:5000

Note: Requires sudo/administrator privileges for packet capture
        """
    )
    
    parser.add_argument(
        '-i', '--interface',
        help='Network interface (e.g., eth0, wlan0, en0)',
        default=None
    )
    
    parser.add_argument(
        '-f', '--filter',
        help='BPF filter expression (default: ip)',
        default='ip'
    )
    
    parser.add_argument(
        '--api',
        help='API endpoint URL (default: http://localhost:5000)',
        default='http://localhost:5000'
    )
    
    parser.add_argument(
        '--interval',
        type=int,
        help='Analysis interval in seconds (default: 5)',
        default=5
    )
    
    parser.add_argument(
        '-c', '--count',
        type=int,
        help='Number of packets to capture (0 = unlimited)',
        default=0
    )
    
    parser.add_argument(
        '--list-interfaces',
        action='store_true',
        help='List available network interfaces and exit'
    )
    
    args = parser.parse_args()
    
    # List interfaces
    if args.list_interfaces:
        print("\nAvailable network interfaces:")
        try:
            from scapy.arch import get_if_list
            for iface in get_if_list():
                print(f"  - {iface}")
        except Exception as e:
            print(f"Error: {e}")
        return
    
    # Create analyzer
    analyzer = TrafficAnalyzer(
        api_url=args.api,
        analysis_interval=args.interval
    )
    
    # Start capture
    analyzer.start_capture(
        interface=args.interface,
        filter_str=args.filter,
        packet_count=args.count
    )


if __name__ == "__main__":
    main()