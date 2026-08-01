import sys
import re
import json

# Terminal Color Codes
RED     = "\033[91m"
YELLOW  = "\033[93m"
GREEN   = "\033[92m"
CYAN    = "\033[96m"
BOLD    = "\033[1m"
RESET   = "\033[0m"

LOG_FILE = "access.log"
BRUTE_FORCE_THRESHOLD = 5

SUSPICIOUS_PATTERNS = [
    "' OR 1=1",
    "<script>",
    "../",
    "/etc/passwd",
]

failed_requests_per_ip = {}
detected_alerts = []

print(f"\n{BOLD}{CYAN}[+] STARTING AUTOMATED LOG PARSER & ALERTING TOOL{RESET}")
print(f"{CYAN}=" * 65 + f"{RESET}\n")

# Process Log File
with open(LOG_FILE, "r") as file:
    for line_num, line in enumerate(file, start=1):
        line = line.strip()

        # 1. Signature Analysis
        for pattern in SUSPICIOUS_PATTERNS:
            if pattern in line:
                alert = {
                    "type": "Signature Match",
                    "line": line_num,
                    "pattern": pattern,
                    "raw_log": line
                }
                detected_alerts.append(alert)
                
                print(f"{BOLD}{RED}[!] SIGNATURE ALERT {RESET}[Line {line_num}]: Suspicious string detected!")
                print(f"    {YELLOW}Trigger Pattern{RESET} : {BOLD}'{pattern}'{RESET}")
                print(f"    {YELLOW}Raw Log Line{RESET}    : {line}\n")
                break

        # 2. Threshold Detection
        match = re.search(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}).*\" (\d{3})", line)
        if match:
            ip, status_code = match.group(1), match.group(2)
            if status_code == "404":
                failed_requests_per_ip[ip] = failed_requests_per_ip.get(ip, 0) + 1

print(f"{CYAN}=" * 65 + f"{RESET}")
print(f"{BOLD}{CYAN}[+] THRESHOLD & FUZZING ANALYSIS:{RESET}")

# 3. Evaluate Thresholds
for ip, count in failed_requests_per_ip.items():
    if count >= BRUTE_FORCE_THRESHOLD:
        alert = {
            "type": "Brute Force / Fuzzing",
            "attacker_ip": ip,
            "404_count": count
        }
        detected_alerts.append(alert)
        
        print(f"\n{BOLD}{RED}[!] THRESHOLD ALERT {RESET}: Excessive 404 errors detected!")
        print(f"    {YELLOW}Attacker IP{RESET} : {BOLD}{ip}{RESET}")
        print(f"    {YELLOW}404 Count  {RESET} : {count} requests (Threshold: {BRUTE_FORCE_THRESHOLD})\n")

# 4. Save JSON Report
with open("alerts_report.json", "w") as report_file:
    json.dump(detected_alerts, report_file, indent=4)

print(f"{CYAN}=" * 65 + f"{RESET}")
print(f"{BOLD}{GREEN}[✔] Scan finished! Report saved to 'alerts_report.json'.{RESET}\n")
