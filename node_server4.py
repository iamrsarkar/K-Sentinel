import os
import subprocess
import sys
import threading
import time
from datetime import datetime
from flask import Flask, jsonify, request
import psutil

app = Flask(__name__)

# CONFIGURATION
IFACE = "wlp1s0" 
PIN_DIR = "/sys/fs/bpf/mysandbox"
LOADER_SCRIPT = "loader.py"
UNLOADER_SCRIPT = "unloader.py"

# GLOBAL STATE
SCHEDULER_ACTIVE = False
START_TIME = None
END_TIME = None

# CHECK ROOT
if os.geteuid() != 0:
    sys.exit("CRITICAL: This server must be run as root (sudo).")

# --- CORE FUNCTIONS ---

def is_sandbox_active():
    return os.path.exists(f"{PIN_DIR}/prog")

def is_protection_active():
    try:
        result = subprocess.check_output(["sysctl", "-n", "fs.protect_logx1y2"])
        return result.decode().strip() == "1"
    except subprocess.CalledProcessError:
        return False

def set_sandbox(state):
    """state: 'on' or 'off'"""
    try:
        if state == "on":
            # Avoid re-running if already on
            if is_sandbox_active(): return True, "Already Active"
            subprocess.run([sys.executable, LOADER_SCRIPT], check=True)
            return True, "Sandbox Activated"
        else:
            if not is_sandbox_active(): return True, "Already Inactive"
            subprocess.run([sys.executable, UNLOADER_SCRIPT], check=True)
            return True, "Sandbox Deactivated"
    except Exception as e:
        return False, str(e)

def set_protection(state):
    """state: 'on' or 'off'"""
    val = "1" if state == "on" else "0"
    try:
        # Check current state to avoid redundant writes
        current = "1" if is_protection_active() else "0"
        if current == val:
            return True, f"Protection already {state}"

        cmd = f"sysctl -w fs.protect_logx1y2={val}"
        subprocess.run(cmd, shell=True, check=True)
        return True, f"Protection set to {state}"
    except Exception as e:
        return False, str(e)

# --- BACKGROUND SCHEDULER ---

def scheduler_loop():
    global SCHEDULER_ACTIVE, START_TIME, END_TIME
    print("--- Scheduler Thread Started ---")
    
    while True:
        if SCHEDULER_ACTIVE and START_TIME and END_TIME:
            try:
                # Get current time
                now = datetime.now().time()
                
                # Convert strings to time objects
                start = datetime.strptime(START_TIME, "%H:%M").time()
                end = datetime.strptime(END_TIME, "%H:%M").time()
                
                # Check if we are inside the window
                in_window = False
                if start < end:
                    # Standard day schedule (e.g. 09:00 to 17:00)
                    in_window = start <= now < end
                else: 
                    # Overnight schedule (e.g. 22:00 to 06:00)
                    in_window = start <= now or now < end

                # Enforce State
                if in_window:
                    if not is_sandbox_active():
                        print(f"[Scheduler] Time {now}: Turning ON Sandbox")
                        set_sandbox("on")
                    if not is_protection_active():
                        print(f"[Scheduler] Time {now}: Turning ON Protection")
                        set_protection("on")
                else:
                    if is_sandbox_active():
                        print(f"[Scheduler] Time {now}: Turning OFF Sandbox")
                        set_sandbox("off")
                    if is_protection_active():
                        print(f"[Scheduler] Time {now}: Turning OFF Protection")
                        set_protection("off")

            except Exception as e:
                print(f"[Scheduler Error] {e}")

        time.sleep(10) # Check every 10 seconds

t = threading.Thread(target=scheduler_loop, daemon=True)
t.start()

# --- FLASK ROUTES ---

@app.route('/status', methods=['GET'])
def get_status():
    return jsonify({
        "sandbox_active": is_sandbox_active(),
        "deletion_protection_active": is_protection_active(),
        "schedule": {
            "enabled": SCHEDULER_ACTIVE,
            "start": START_TIME,
            "end": END_TIME
        }
    })

@app.route('/control/sandbox', methods=['POST'])
def control_sandbox():
    action = request.json.get('action')
    success, msg = set_sandbox(action)
    if success:
        return jsonify({"message": msg}), 200
    return jsonify({"error": msg}), 500

@app.route('/control/protection', methods=['POST'])
def control_protection():
    action = request.json.get('action')
    success, msg = set_protection(action)
    if success:
        return jsonify({"message": msg}), 200
    return jsonify({"error": msg}), 500

@app.route('/control/schedule', methods=['POST'])
def control_schedule():
    global SCHEDULER_ACTIVE, START_TIME, END_TIME
    data = request.json
    
    action = data.get('action')
    
    if action == "set":
        START_TIME = data.get('start')
        END_TIME = data.get('end')
        SCHEDULER_ACTIVE = True
        print(f"[API] Schedule updated: {START_TIME} to {END_TIME}")
        return jsonify({"message": f"Schedule set: {START_TIME} to {END_TIME}"}), 200
    
    elif action == "disable":
        SCHEDULER_ACTIVE = False
        START_TIME = None
        END_TIME = None
        print("[API] Schedule disabled")
        return jsonify({"message": "Schedule Disabled"}), 200
        
    return jsonify({"error": "Invalid action"}), 400

@app.route('/mon/processes', methods=['GET'])
def get_process_list():
    """
    Returns a list of running processes to the Admin Dashboard.
    """
    processes = []
    # Iterate over running processes
    for proc in psutil.process_iter(['pid', 'name', 'username', 'status', 'memory_percent']):
        try:
            processes.append(proc.info)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            pass
            
    # Sort by memory usage (descending)
    processes.sort(key=lambda x: x['memory_percent'] or 0, reverse=True)
    
    return jsonify({"processes": processes})

if __name__ == '__main__':
    # Ensure psutil is installed before running!
    print(f"Starting Node Server on Port 5000...")
    app.run(host='0.0.0.0', port=5000)
