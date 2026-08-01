import sys
from scapy.all import sniff, IP, TCP, UDP, Raw

# Terminal Color Codes
RED     = "\033[91m"
YELLOW  = "\033[93m"
GREEN   = "\033[92m"
CYAN    = "\033[96m"
BOLD    = "\033[1m"
RESET   = "\033[0m"

# Ports for unencrypted / risky traffic
CLEARTEXT_PORTS = {
    80: "HTTP",
    21: "FTP",
    23: "TELNET",
}

def process_packet(packet):
    if not packet.haslayer(IP):
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    
    # Check if packet uses TCP
    if packet.haslayer(TCP):
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport

        # Check for unencrypted protocols based on port
        protocol_flag = None
        if dst_port in CLEARTEXT_PORTS:
            protocol_flag = CLEARTEXT_PORTS[dst_port]
        elif src_port in CLEARTEXT_PORTS:
            protocol_flag = CLEARTEXT_PORTS[src_port]

        # Standard TCP packet log
        output = f"{CYAN}[TCP]{RESET} {src_ip}:{src_port} -> {dst_ip}:{dst_port}"

        # If it's cleartext, highlight it!
        if protocol_flag:
            output = f"{BOLD}{YELLOW}[{protocol_flag} CLEARTEXT]{RESET} {src_ip}:{src_port} -> {dst_ip}:{dst_port}"
            
            # Inspect payload for HTTP headers or credentials
            if packet.haslayer(Raw):
                payload = packet[Raw].load.decode(errors="ignore")
                
                # Highlight HTTP methods or auth keywords
                if any(keyword in payload.upper() for keyword in ["GET", "POST", "USER", "PASS", "AUTHORIZATION"]):
                    first_line = payload.splitlines()[0] if payload.splitlines() else payload
                    output += f"\n    {RED}{BOLD}↳ ALERT (Sensitive Payload): {first_line[:80]}{RESET}"

        print(output)

print(f"\n{BOLD}{CYAN}[+] STARTING LOCAL NETWORK PACKET SNIFFER{RESET}")
print(f"{CYAN}" + "="*60 + f"{RESET}\n")

try:
    # Run indefinitely until Ctrl+C is pressed
    sniff(prn=process_packet, store=False, filter="ip")
except KeyboardInterrupt:
    print(f"\n{BOLD}{GREEN}[✔] Sniffer stopped safely.{RESET}\n")
    sys.exit(0)
