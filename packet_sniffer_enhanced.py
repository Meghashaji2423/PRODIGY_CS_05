#!/usr/bin/env python3
"""
Enhanced Packet Sniffer Tool - Prodigy Infotech Task 05
Educational Purpose Only - Use Responsibly!
"""

import sys
from datetime import datetime

try:
    from scapy.all import *
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("❌ Scapy not installed!")
    print("Run: sudo apt install python3-scapy")
    sys.exit(1)

# Color codes for beautiful output
class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    CYAN = '\033[96m'
    MAGENTA = '\033[95m'
    END = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'

# Counter for packets
packet_count = 0

def analyze_packet(packet):
    """Analyze and display packet information"""
    global packet_count
    packet_count += 1
    
    # Get current timestamp
    timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    
    # Check if packet has IP layer
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = packet[IP].proto
        
        # Protocol mapping
        protocol_names = {
            1: "ICMP",
            6: "TCP",
            17: "UDP"
        }
        protocol_name = protocol_names.get(protocol, f"Unknown({protocol})")
        
        # Choose color based on protocol
        if protocol_name == "TCP":
            proto_color = Colors.GREEN
        elif protocol_name == "UDP":
            proto_color = Colors.BLUE
        elif protocol_name == "ICMP":
            proto_color = Colors.YELLOW
        else:
            proto_color = Colors.RED
        
        # Print packet header
        print(f"\n{Colors.CYAN}{'='*70}{Colors.END}")
        print(f"{Colors.BOLD}[{timestamp}] Packet #{packet_count}{Colors.END}")
        print(f"{Colors.CYAN}{'-'*70}{Colors.END}")
        
        # IP Information
        print(f"{Colors.BOLD}📡 IP Information:{Colors.END}")
        print(f"  {Colors.GREEN}➤ Source IP:{Colors.END}      {src_ip}")
        print(f"  {Colors.RED}➤ Destination IP:{Colors.END} {dst_ip}")
        print(f"  {proto_color}➤ Protocol:{Colors.END}       {protocol_name}")
        
        # ICMP (Ping) Specific Information
        if packet.haslayer(ICMP):
            icmp_type = packet[ICMP].type
            icmp_code = packet[ICMP].code
            
            # ICMP Type meanings
            icmp_types = {
                0: "Echo Reply (Pong)",
                8: "Echo Request (Ping)",
                3: "Destination Unreachable",
                11: "Time Exceeded"
            }
            
            icmp_description = icmp_types.get(icmp_type, f"Type {icmp_type}")
            
            print(f"\n{Colors.BOLD}🔔 ICMP Details:{Colors.END}")
            print(f"  ➤ Type: {icmp_type} - {icmp_description}")
            print(f"  ➤ Code: {icmp_code}")
            
            # Packet size information
            if packet.haslayer(Raw):
                payload_size = len(packet[Raw].load)
                print(f"  ➤ Payload Size: {payload_size} bytes")
            
            # Special icons for ping
            if icmp_type == 8:
                print(f"  {Colors.YELLOW}📤 Sending Ping Request{Colors.END}")
            elif icmp_type == 0:
                print(f"  {Colors.GREEN}📥 Received Ping Reply{Colors.END}")
        
        # TCP Specific Information
        elif packet.haslayer(TCP):
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            flags = packet[TCP].flags
            
            print(f"\n{Colors.BOLD}🔌 TCP Details:{Colors.END}")
            print(f"  ➤ Source Port: {src_port}")
            print(f"  ➤ Destination Port: {dst_port}")
            print(f"  ➤ Flags: {flags}")
            
            # Common port services
            services = {
                80: "HTTP",
                443: "HTTPS",
                22: "SSH",
                21: "FTP",
                25: "SMTP",
                53: "DNS",
                3306: "MySQL",
                5432: "PostgreSQL"
            }
            
            if dst_port in services:
                print(f"  ➤ Service: {services[dst_port]}")
            elif src_port in services:
                print(f"  ➤ Service: {services[src_port]}")
        
        # UDP Specific Information
        elif packet.haslayer(UDP):
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            
            print(f"\n{Colors.BOLD}📦 UDP Details:{Colors.END}")
            print(f"  ➤ Source Port: {src_port}")
            print(f"  ➤ Destination Port: {dst_port}")
            
            # Common UDP services
            udp_services = {
                53: "DNS",
                67: "DHCP Server",
                68: "DHCP Client",
                123: "NTP",
                161: "SNMP"
            }
            
            if dst_port in udp_services:
                print(f"  ➤ Service: {udp_services[dst_port]}")
            elif src_port in udp_services:
                print(f"  ➤ Service: {udp_services[src_port]}")
        
        # Show payload preview if available
        if packet.haslayer(Raw):
            payload = packet[Raw].load
            if len(payload) > 0:
                print(f"\n{Colors.BOLD}📄 Payload Preview:{Colors.END}")
                try:
                    # Try to decode as text
                    text_preview = payload.decode('utf-8', errors='ignore')[:200]
                    if text_preview.strip():
                        print(f"  {text_preview}")
                    else:
                        print(f"  [Binary data - {len(payload)} bytes]")
                except:
                    print(f"  [Raw data - {len(payload)} bytes]")
                    print(f"  Hex: {payload[:50].hex()}...")
        
        print(f"{Colors.CYAN}{'='*70}{Colors.END}")

def packet_callback(packet):
    """Callback function for each captured packet"""
    analyze_packet(packet)
    
    # Optional: Auto-stop after certain packets
    # if packet_count >= 50:
    #     return True

def list_interfaces():
    """Display available network interfaces beautifully"""
    print(f"\n{Colors.BOLD}{Colors.CYAN}📡 Available Network Interfaces:{Colors.END}")
    print(f"{Colors.CYAN}{'-'*50}{Colors.END}")
    
    interfaces = get_working_ifaces()
    for iface in interfaces:
        print(f"  {Colors.GREEN}➤{Colors.END} {iface}")
    
    print(f"{Colors.CYAN}{'-'*50}{Colors.END}")

def main():
    """Main function to run the packet sniffer"""
    global packet_count
    
    # Display banner
    print(f"\n{Colors.MAGENTA}{'='*70}{Colors.END}")
    print(f"{Colors.BOLD}{Colors.HEADER}🔍 PACKET SNIFFER TOOL - Prodigy Infotech Task 05{Colors.END}")
    print(f"{Colors.MAGENTA}{'='*70}{Colors.END}")
    
    print(f"\n{Colors.RED}{Colors.BOLD}⚠️  EDUCATIONAL PURPOSE ONLY!{Colors.END}")
    print(f"   Only use on networks you OWN or have PERMISSION to test.")
    
    # List interfaces
    list_interfaces()
    
    # Get user input
    print(f"\n{Colors.BOLD}⚙️  Configuration Options:{Colors.END}")
    interface = input(f"Enter network interface {Colors.GREEN}(default: eth0){Colors.END}: ").strip() or "eth0"
    
    try:
        packet_limit = int(input(f"Number of packets to capture {Colors.GREEN}(0=unlimited, default: 20){Colors.END}: ").strip() or "20")
    except ValueError:
        packet_limit = 20
    
    # Filter options
    print(f"\n{Colors.BOLD}🔍 Filter Options:{Colors.END}")
    print(f"  {Colors.YELLOW}•{Colors.END} 'tcp' - TCP packets only")
    print(f"  {Colors.YELLOW}•{Colors.END} 'udp' - UDP packets only")
    print(f"  {Colors.YELLOW}•{Colors.END} 'icmp' - Ping packets only")
    print(f"  {Colors.YELLOW}•{Colors.END} 'port 80' - HTTP traffic")
    print(f"  {Colors.YELLOW}•{Colors.END} 'port 53' - DNS traffic")
    print(f"  {Colors.YELLOW}•{Colors.END} 'host 8.8.8.8' - Specific IP")
    print(f"  {Colors.YELLOW}•{Colors.END} '' - No filter (capture all)")
    
    bpf_filter = input(f"\nEnter BPF filter {Colors.GREEN}(press Enter for none){Colors.END}: ").strip()
    
    # Start capture
    print(f"\n{Colors.GREEN}{'='*70}{Colors.END}")
    print(f"{Colors.BOLD}{Colors.GREEN}🚀 Starting packet capture...{Colors.END}")
    print(f"  {Colors.CYAN}➤ Interface:{Colors.END} {interface}")
    print(f"  {Colors.CYAN}➤ Packet limit:{Colors.END} {'Unlimited' if packet_limit == 0 else packet_limit}")
    if bpf_filter:
        print(f"  {Colors.CYAN}➤ Filter:{Colors.END} {bpf_filter}")
    print(f"{Colors.GREEN}{'='*70}{Colors.END}")
    
    print(f"\n{Colors.YELLOW}{Colors.BOLD}💡 Press Ctrl+C to stop capture{Colors.END}\n")
    
    try:
        # Reset packet counter
        packet_count = 0
        
        # Start sniffing
        if packet_limit == 0:
            # Unlimited capture
            sniff(iface=interface, prn=packet_callback, filter=bpf_filter if bpf_filter else None, store=False)
        else:
            # Limited capture
            sniff(iface=interface, prn=packet_callback, filter=bpf_filter if bpf_filter else None, 
                  count=packet_limit, store=False)
    
    except KeyboardInterrupt:
        print(f"\n\n{Colors.YELLOW}{Colors.BOLD}⏹️  Capture stopped by user{Colors.END}")
    
    except PermissionError:
        print(f"\n{Colors.RED}{Colors.BOLD}❌ Permission denied!{Colors.END}")
        print(f"   Run with: {Colors.GREEN}sudo python3 packet_sniffer.py{Colors.END}")
    
    except Exception as e:
        print(f"\n{Colors.RED}{Colors.BOLD}❌ Error: {e}{Colors.END}")
    
    finally:
        # Show summary
        print(f"\n{Colors.CYAN}{'='*70}{Colors.END}")
        print(f"{Colors.BOLD}📊 Capture Summary:{Colors.END}")
        print(f"  Total packets captured: {Colors.GREEN}{packet_count}{Colors.END}")
        print(f"{Colors.CYAN}{'='*70}{Colors.END}\n")

if __name__ == "__main__":
    main()
