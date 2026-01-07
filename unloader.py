#!/usr/bin/python3
import os
import subprocess
import sys

# CONFIGURATION
PIN_DIR = "/sys/fs/bpf/mysandbox"
IFACE   = "wlp1s0" 

def run(cmd):
    subprocess.run(cmd, shell=True)

def main():
    if os.geteuid() != 0:
        print("Error: Must run as root (sudo).")
        sys.exit(1)

    print("Stopping Sandbox...")

    # 1. Detach Network Firewall (XDP)
    print(f" - Detaching network firewall from {IFACE}...")
    run(f"bpftool net detach xdp dev {IFACE} > /dev/null 2>&1")

    # 2. Remove Pinned Programs (Stops File Blocking)
    if os.path.exists(PIN_DIR):
        print(f" - Unloading kernel programs from {PIN_DIR}...")
        run(f"rm -rf {PIN_DIR}")
    else:
        print(" - No pinned programs found (already stopped?)")

    print("\n✅ Sandbox OFF. You have full access again.")

if __name__ == "__main__":
    main()
