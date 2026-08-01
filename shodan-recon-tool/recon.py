import sys
import shodan

# Terminal Colors
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

# Replace this string with your real Shodan API Key
SHODAN_API_KEY = "YOUR_SHODAN_API_KEY_HERE"

def perform_recon(target_ip):
    api = shodan.Shodan(SHODAN_API_KEY)
    
    print(f"\n{BOLD}{CYAN}[+] QUERYING SHODAN OSINT DATABASE FOR: {target_ip}{RESET}")
    print(f"{CYAN}" + "="*60 + f"{RESET}\n")

    try:
        # Fetch host information from Shodan
        host = api.host(target_ip)

        # Extract basic host metadata
        ip_str = host.get('ip_str', target_ip)
        org = host.get('org', 'N/A')
        os = host.get('os', 'N/A')
        country = host.get('country_name', 'N/A')
        ports = host.get('ports', [])
        vulns = host.get('vulns', [])

        # Display Summary in Terminal
        print(f"{BOLD}{YELLOW}Organization {RESET}: {org}")
        print(f"{BOLD}{YELLOW}Operating Sys{RESET}: {os}")
        print(f"{BOLD}{YELLOW}Location     {RESET}: {country}")
        print(f"{BOLD}{YELLOW}Open Ports   {RESET}: {ports}\n")

        # Prepare Markdown Report Data
        md_content = f"# 🛡️ Shodan OSINT Reconnaissance Report\n\n"
        md_content += f"**Target IP:** `{ip_str}`  \n"
        md_content += f"**Organization:** {org}  \n"
        md_content += f"**Operating System:** {os}  \n"
        md_content += f"**Country:** {country}  \n\n"

        md_content += f"## 🔓 Open Ports & Discovered Services\n\n"
        md_content += f"| Port | Service Banner Snippet |\n"
        md_content += f"| :--- | :--- |\n"

        print(f"{BOLD}{CYAN}[+] DISCOVERED SERVICE BANNERS:{RESET}")
        
        for item in host.get('data', []):
            port = item.get('port', 'N/A')
            banner = item.get('data', '').replace('\n', ' ').strip()[:80]
            print(f"  {GREEN}Port {port:<5}{RESET} : {banner}")
            md_content += f"| **{port}** | `{banner}` |\n"

        # Check for Known Vulnerabilities (CVEs)
        md_content += f"\n## ⚠️ Identified Vulnerabilities (CVEs)\n\n"
        if vulns:
            print(f"\n{BOLD}{RED}[!] KNOWN VULNERABILITIES DETECTED ({len(vulns)}):{RESET}")
            for cve in vulns:
                print(f"  {RED}↳ {cve}{RESET}")
                md_content += f"* `{cve}`\n"
        else:
            print(f"\n{BOLD}{GREEN}[✔] No public CVEs flagged by Shodan for this host.{RESET}")
            md_content += f"*(No known CVEs listed in Shodan database)*\n"

        # Write Markdown File
        report_file = "recon_report.md"
        with open(report_file, "w") as f:
            f.write(md_content)

        print(f"\n{CYAN}" + "="*60 + f"{RESET}")
        print(f"{BOLD}{GREEN}[✔] Recon completed successfully! Output saved to '{report_file}'.{RESET}\n")

    except shodan.APIError as e:
        print(f"{BOLD}{RED}[!] Shodan API Error: {e}{RESET}\n")

if __name__ == "__main__":
    # Check if IP was provided as a command line argument
    if len(sys.argv) > 1:
        target = sys.argv[1]
    else:
        # Safe public target (Google's Public DNS server) if no argument is passed
        target = "8.8.8.8"

    perform_recon(target)
