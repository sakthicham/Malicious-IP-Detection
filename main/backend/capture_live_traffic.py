"""
Live Network Traffic Capture to PCAP File
Captures real network packets and saves to PCAP for analysis
"""

from scapy.all import sniff, wrpcap, get_if_list, conf
import time
from datetime import datetime
import os

class LiveCapture:
    def __init__(self, output_file=None, interface=None):
        self.packets = []
        self.output_file = output_file or f"capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
        self.interface = interface
        self.packet_count = 0
        self.start_time = None
        
    def packet_handler(self, packet):
        """Handle each captured packet"""
        self.packets.append(packet)
        self.packet_count += 1
        
        # Print progress every 100 packets
        if self.packet_count % 100 == 0:
            elapsed = time.time() - self.start_time
            rate = self.packet_count / elapsed
            print(f"[CAPTURE] {self.packet_count} packets | {rate:.1f} pps | {elapsed:.1f}s elapsed")
    
    def save_pcap(self):
        """Save captured packets to PCAP file"""
        if not self.packets:
            print("[ERROR] No packets captured!")
            return False
        
        try:
            print(f"\n[SAVE] Writing {len(self.packets)} packets to {self.output_file}...")
            wrpcap(self.output_file, self.packets)
            
            file_size = os.path.getsize(self.output_file)
            print(f"[OK] Saved {self.output_file} ({file_size:,} bytes)")
            return True
        except Exception as e:
            print(f"[ERROR] Failed to save PCAP: {e}")
            return False
    
    def list_interfaces(self):
        """List available network interfaces"""
        print("\n" + "="*70)
        print("AVAILABLE NETWORK INTERFACES")
        print("="*70)
        
        try:
            interfaces = get_if_list()
            
            if not interfaces:
                print("[ERROR] No interfaces found!")
                print("\nMake sure Npcap is installed:")
                print("  Download: https://npcap.com/#download")
                print("  Install with 'WinPcap API-compatible Mode' checked")
                return None
            
            for i, iface in enumerate(interfaces):
                print(f"  [{i}] {iface}")
            
            print("="*70)
            return interfaces
        except Exception as e:
            print(f"[ERROR] Failed to list interfaces: {e}")
            print("\nThis usually means Npcap is not installed!")
            print("Install from: https://npcap.com/#download")
            return None
    
    def start_capture(self, duration=60, packet_count=None, filter_str="ip"):
        """Start live packet capture"""
        print("="*70)
        print("LIVE NETWORK TRAFFIC CAPTURE")
        print("="*70)
        print(f"Output File:    {self.output_file}")
        print(f"Interface:      {self.interface or 'default'}")
        print(f"Filter:         {filter_str}")
        
        if duration:
            print(f"Duration:       {duration} seconds")
        if packet_count:
            print(f"Packet Limit:   {packet_count}")
        
        print("="*70)
        print("\nStarting capture... Press Ctrl+C to stop early\n")
        
        self.start_time = time.time()
        
        try:
            # Start sniffing
            sniff(
                iface=self.interface,
                prn=self.packet_handler,
                filter=filter_str,
                timeout=duration,
                count=packet_count,
                store=False
            )
            
            print(f"\n[STOP] Capture completed")
            
        except KeyboardInterrupt:
            print(f"\n\n[STOP] Capture stopped by user")
        
        except OSError as e:
            if "winpcap" in str(e).lower() or "npcap" in str(e).lower():
                print(f"\n[ERROR] {e}")
                print("\n" + "="*70)
                print("NPCAP NOT INSTALLED!")
                print("="*70)
                print("To capture live traffic, you must install Npcap:")
                print("\n1. Download from: https://npcap.com/#download")
                print("2. Run installer as Administrator")
                print("3. Check 'Install Npcap in WinPcap API-compatible Mode'")
                print("4. Restart your computer")
                print("5. Run this script as Administrator")
                print("="*70)
                return False
            else:
                raise
        
        except PermissionError:
            print("\n[ERROR] Permission denied!")
            print("\nYou need to run this script as Administrator:")
            print("  Right-click Command Prompt/PowerShell -> 'Run as Administrator'")
            print("  Then run: python capture_live_traffic.py")
            return False
        
        except Exception as e:
            print(f"\n[ERROR] Capture failed: {e}")
            import traceback
            traceback.print_exc()
            return False
        
        # Save captured packets
        if self.packets:
            elapsed = time.time() - self.start_time
            print(f"\nCapture Statistics:")
            print(f"  Total Packets: {len(self.packets)}")
            print(f"  Duration:      {elapsed:.2f} seconds")
            print(f"  Avg Rate:      {len(self.packets)/elapsed:.1f} packets/sec")
            
            return self.save_pcap()
        else:
            print("\n[WARNING] No packets captured!")
            print("\nTroubleshooting:")
            print("  - Check your internet connection")
            print("  - Try browsing some websites to generate traffic")
            print("  - Try a different network interface")
            print("  - Remove or change the filter (use 'all' to capture everything)")
            return False

def main():
    """Main entry point"""
    import argparse
    
    parser = argparse.ArgumentParser(
        description='Capture live network traffic to PCAP file',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Capture for 30 seconds
  python capture_live_traffic.py -d 30
  
  # Capture 500 packets
  python capture_live_traffic.py -c 500
  
  # Capture on specific interface
  python capture_live_traffic.py -i "Wi-Fi" -d 60
  
  # Capture only TCP traffic on port 80/443
  python capture_live_traffic.py -f "tcp and (port 80 or port 443)" -d 30
  
  # List available interfaces
  python capture_live_traffic.py --list-interfaces
        """
    )
    
    parser.add_argument('-o', '--output', help='Output PCAP filename')
    parser.add_argument('-i', '--interface', help='Network interface to capture on')
    parser.add_argument('-d', '--duration', type=int, default=60, 
                       help='Capture duration in seconds (default: 60)')
    parser.add_argument('-c', '--count', type=int, help='Number of packets to capture')
    parser.add_argument('-f', '--filter', default='ip', 
                       help='BPF filter (default: ip)')
    parser.add_argument('--list-interfaces', action='store_true',
                       help='List available network interfaces')
    
    args = parser.parse_args()
    
    # Create capture object
    capture = LiveCapture(output_file=args.output, interface=args.interface)
    
    # List interfaces if requested
    if args.list_interfaces:
        interfaces = capture.list_interfaces()
        if interfaces:
            print("\nTo capture on a specific interface, use:")
            print(f"  python capture_live_traffic.py -i \"{interfaces[0]}\" -d 30")
        return
    
    # Start capture
    success = capture.start_capture(
        duration=args.duration,
        packet_count=args.count,
        filter_str=args.filter
    )
    
    if success:
        print("\n" + "="*70)
        print("NEXT STEPS")
        print("="*70)
        print(f"Analyze the captured traffic with:")
        print(f"  python analyze_pcap.py {capture.output_file}")
        print("="*70)
    else:
        print("\n[FAILED] Capture was not successful")

if __name__ == "__main__":
    main()