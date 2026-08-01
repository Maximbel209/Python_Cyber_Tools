import os
import hashlib
import json
import time
import sys

# Terminal Color Codes
RED     = "\033[91m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
CYAN    = "\033[96m"
BOLD    = "\033[1m"
RESET   = "\033[0m"

MONITORED_DIR = "monitored_folder"
BASELINE_FILE = "baseline.json"

def calculate_sha256(filepath):
    """Calculates SHA-256 hash of a file."""
    sha256_hash = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            # Read file in 4KB chunks to handle large files efficiently
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except Exception as e:
        return None

def create_baseline():
    """Scans the directory and saves current file hashes to baseline.json."""
    print(f"\n{BOLD}{CYAN}[+] CREATING INITIAL FILE INTEGRITY BASELINE...{RESET}")
    print(f"{CYAN}" + "="*60 + f"{RESET}")

    baseline = {}

    if not os.path.exists(MONITORED_DIR):
        print(f"{BOLD}{RED}[!] Error: Monitored folder '{MONITORED_DIR}' does not exist!{RESET}")
        return

    for root, _, files in os.walk(MONITORED_DIR):
        for file in files:
            filepath = os.path.join(root, file)
            file_hash = calculate_sha256(filepath)
            if file_hash:
                baseline[filepath] = file_hash
                print(f"  {GREEN}[+] Hashed:{RESET} {filepath} -> {CYAN}{file_hash[:16]}...{RESET}")

    with open(BASELINE_FILE, "w") as f:
        json.dump(baseline, f, indent=4)

    print(f"{CYAN}" + "="*60 + f"{RESET}")
    print(f"{BOLD}{GREEN}[✔] Baseline stored successfully in '{BASELINE_FILE}'.{RESET}\n")

def monitor():
    """Continuously monitors directory against the baseline."""
    if not os.path.exists(BASELINE_FILE):
        print(f"{BOLD}{RED}[!] Baseline file missing! Run baseline mode first.{RESET}\n")
        return

    with open(BASELINE_FILE, "r") as f:
        baseline = json.load(f)

    print(f"\n{BOLD}{CYAN}[+] STARTING ACTIVE FILE INTEGRITY MONITORING...{RESET}")
    print(f"{YELLOW}[*] Monitoring folder '{MONITORED_DIR}'... (Press Ctrl+C to stop){RESET}")
    print(f"{CYAN}" + "="*60 + f"{RESET}\n")

    try:
        while True:
            time.sleep(2)  # Check every 2 seconds
            
            # 1. Collect current state of the directory
            current_state = {}
            for root, _, files in os.walk(MONITORED_DIR):
                for file in files:
                    filepath = os.path.join(root, file)
                    file_hash = calculate_sha256(filepath)
                    if file_hash:
                        current_state[filepath] = file_hash

            # 2. Check for NEW or MODIFIED files
            for filepath, current_hash in current_state.items():
                if filepath not in baseline:
                    print(f"{BOLD}{RED}[!] ALERT: NEW FILE DETECTED!{RESET}")
                    print(f"    {YELLOW}Path{RESET} : {filepath}")
                    print(f"    {YELLOW}Hash{RESET} : {current_hash}\n")
                    # Update baseline to prevent repeated alerts for this new file
                    baseline[filepath] = current_hash
                elif baseline[filepath] != current_hash:
                    print(f"{BOLD}{RED}[!] ALERT: FILE INTEGRITY COMPROMISED (MODIFIED)!{RESET}")
                    print(f"    {YELLOW}Path        {RESET} : {filepath}")
                    print(f"    {YELLOW}Original Hash{RESET}: {baseline[filepath][:20]}...")
                    print(f"    {YELLOW}New Hash     {RESET}: {current_hash[:20]}...\n")
                    # Update baseline after alerting
                    baseline[filepath] = current_hash

            # 3. Check for DELETED files
            deleted_files = []
            for filepath in baseline:
                if filepath not in current_state:
                    print(f"{BOLD}{RED}[!] ALERT: FILE DELETED!{RESET}")
                    print(f"    {YELLOW}Path{RESET} : {filepath}\n")
                    deleted_files.append(filepath)

            # Clean up deleted files from baseline memory
            for filepath in deleted_files:
                del baseline[filepath]

    except KeyboardInterrupt:
        print(f"\n{CYAN}" + "="*60 + f"{RESET}")
        print(f"{BOLD}{GREEN}[✔] File Integrity Monitoring stopped safely.{RESET}\n")

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "baseline":
        create_baseline()
    elif len(sys.argv) > 1 and sys.argv[1] == "monitor":
        monitor()
    else:
        print(f"\n{BOLD}Usage:{RESET}")
        print(f"  Step 1 (Generate Baseline): python3 fim.py baseline")
        print(f"  Step 2 (Start Monitor)    : python3 fim.py monitor\n")
