#!/usr/bin/python3
import subprocess, sys, os, socket, time

# --- CONFIGURATION ---
SOURCE_C = "sandbox.bpf.c"
OBJ_FILE = "sandbox.bpf.o"
PIN_DIR  = "/sys/fs/bpf/mysandbox"
IFACE    = "wlp1s0"  # Your WiFi Interface

# Sites you want to ALLOW
ALLOWED_HOSTS = [
    "192.168.1.162",          # Local Admin/Teacher node
    "10.102.171.234",
    "classroom.google.com",
    "accounts.google.com",
    "docs.google.com",
    "drive.google.com",
    "meet.google.com",
    "ssl.gstatic.com",
    "fonts.gstatic.com",
    "www.gstatic.com",
    "googleapis.com",
    "apis.google.com",
]

MAP_V4 = f"{PIN_DIR}/allowed_v4"
MAP_V6 = f"{PIN_DIR}/allowed_v6"

def run(cmd):
    try:
        subprocess.run(cmd, check=True, shell=False)
    except subprocess.CalledProcessError as e:
        print(f"Error executing: {' '.join(cmd)}")
        sys.exit(1)

def compile_bpf():
    print("[1/4] Compiling BPF...")
    if not os.path.exists("vmlinux.h"):
        cmd = ["bpftool", "btf", "dump", "file", "/sys/kernel/btf/vmlinux", "format", "c"]
        with open("vmlinux.h", "w") as f:
            subprocess.run(cmd, stdout=f, check=True)
            
    cmd = [
        "clang", "-g", "-O2", "-target", "bpf", 
        "-D__TARGET_ARCH_x86", 
        "-c", SOURCE_C, "-o", OBJ_FILE
    ]
    run(cmd)

def load_and_attach_programs():
    print("[2/4] Cleaning up old maps/progs...")
    os.system(f"rm -rf {PIN_DIR}")
    
    print(f"[3/4] Loading & Auto-Attaching {OBJ_FILE}...")
    # FIX IS HERE: Added 'autoattach'. 
    # This automatically activates the LSM (File Restriction) immediately.
    run(["bpftool", "prog", "loadall", OBJ_FILE, PIN_DIR, "pinmaps", PIN_DIR, "autoattach"])

    print(f"[4/4] Attaching Network Firewall to {IFACE}...")
    # Detach existing XDP if any
    os.system(f"bpftool net detach xdp dev {IFACE} > /dev/null 2>&1")
    
    # Attach new XDP program (Network needs explicit attach)
    run([
        "bpftool", "net", "attach", "xdp", 
        "pinned", f"{PIN_DIR}/firewall", 
        "dev", IFACE, "overwrite"
    ])

def ip4_bytes(ip): return [str(b) for b in socket.inet_aton(ip)]
def ip6_bytes(ip): return [str(b) for b in socket.inet_pton(socket.AF_INET6, ip)]

def update_maps():
    print("Resolving domains and updating Allow List...")
    count = 0
    for d in ALLOWED_HOSTS:
        try:
            info = socket.getaddrinfo(d, None, socket.AF_UNSPEC)
            for fam, _, _, _, sa in info:
                ip = sa[0]
                if fam == socket.AF_INET:
                    run(["bpftool", "map", "update", "pinned", MAP_V4, "key"] + ip4_bytes(ip) + ["value", "1", "0", "0", "0"])
                elif fam == socket.AF_INET6:
                    run(["bpftool", "map", "update", "pinned", MAP_V6, "key"] + ip6_bytes(ip) + ["value", "1", "0", "0", "0"])
            count += 1
        except Exception:
            pass
    print(f"-> Whitelisted {count} domains.")

def monitor_logs():
    print("\n------------------------------------------------")
    print("✅ SANDBOX ACTIVE (Network + Files)")
    print("   Allowed Network: Google Classroom, Drive, Docs")
    print("   Allowed Files:   System Dirs, ~/Documents, ~/mysandbox")
    print("   Streaming logs below (Ctrl+C to Stop)...")
    print("------------------------------------------------")
    
    trace_pipe = "/sys/kernel/debug/tracing/trace_pipe"
    try:
        with open(trace_pipe, "r") as f:
            while True:
                line = f.readline()
                # Only show relevant logs
                if line and "BLOCK" in line:
                    print(f"[KERNEL] {line.strip()}")
    except KeyboardInterrupt:
        print("\nStopping...")

def main():
    if os.geteuid() != 0:
        print("Error: Must run as root (sudo).")
        sys.exit(1)

    compile_bpf()
    load_and_attach_programs()
    update_maps()
    monitor_logs()

if __name__ == "__main__":
    main()
