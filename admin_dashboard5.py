import streamlit as st
import requests
import pandas as pd
from datetime import datetime, time

# ==========================================================
# SentinelBLT — Admin Control Center
# ==========================================================

# PAGE CONFIG
st.set_page_config(page_title="K-Sentinel — Control Center", layout="wide")

# HEADER
st.title("🛡️ K-Sentinel — Central Security Control Center")
st.caption(
    "Centralized administration for managed nodes. "
    "Toggle kernel-enforced protections, monitor live status, and inspect running processes."
)

# --------------------------
# HELPER FUNCTIONS
# --------------------------
# We define these first so we can use them in the Sidebar and Main area
def get_status(base_url):
    try:
        response = requests.get(f"{base_url}/status", timeout=2)
        if response.status_code == 200:
            return response.json()
    except requests.exceptions.ConnectionError:
        return None
    except Exception:
        return None
    return None

def get_processes(base_url):
    try:
        response = requests.get(f"{base_url}/mon/processes", timeout=4)
        if response.status_code == 200:
            return response.json().get('processes', [])
    except Exception:
        return []
    return []

def send_command(base_url, endpoint, action, payload=None):
    try:
        json_data = {"action": action}
        if payload:
            json_data.update(payload)
            
        response = requests.post(
            f"{base_url}/{endpoint}",
            json=json_data,
            timeout=5
        )
        if response.status_code == 200:
            st.success(response.json()['message'])
            time.sleep(0.5) 
            st.rerun() # Auto-refresh after action
        else:
            st.error(f"Error: {response.json().get('error')}")
    except Exception as e:
        st.error(f"Connection failed: {e}")

# --------------------------
# SIDEBAR
# --------------------------
with st.sidebar:
    st.header("🔌 Node Connection")
    node_ip = st.text_input("Target Node IP", "192.168.1.X", help="Example: 192.168.1.12")
    port = st.text_input("Port", "5000", help="Default Flask server port")
    BASE_URL = f"http://{node_ip}:{port}"

    # --- FETCH STATUS (Early fetch for Sidebar logic) ---
    # We fetch status here to populate the Schedule UI with live data
    status = get_status(BASE_URL)

    st.divider()
    st.header("⏰ Scheduler")
    st.caption("Auto-enable security during specific hours.")

    if status:
        sched_info = status.get("schedule", {})
        sched_enabled = sched_info.get("enabled", False)
        server_start = sched_info.get("start")
        server_end = sched_info.get("end")

        # Helper to parse time string "HH:MM" -> time object
        def parse_time(t_str, default):
            if t_str:
                return datetime.strptime(t_str, "%H:%M").time()
            return default

        # Input Widgets
        t_start = st.time_input("Start Time", value=parse_time(server_start, time(9, 0)))
        t_end = st.time_input("End Time", value=parse_time(server_end, time(17, 0)))

        # Status Indicator
        st.markdown(f"**State:** {'✅ Active' if sched_enabled else '⚪ Disabled'}")
        if sched_enabled:
            st.caption(f"Window: {server_start} - {server_end}")

        # Action Buttons
        col_s1, col_s2 = st.columns(2)
        with col_s1:
            if st.button("💾 Set", use_container_width=True):
                payload = {
                    "start": t_start.strftime("%H:%M"),
                    "end": t_end.strftime("%H:%M")
                }
                send_command(BASE_URL, "control/schedule", "set", payload)
        
        with col_s2:
            if st.button("❌ Off", use_container_width=True):
                send_command(BASE_URL, "control/schedule", "disable")

    else:
        st.warning("Connect to node to configure schedule.")

# --------------------------
# MAIN DASHBOARD
# --------------------------

# TOP STATUS BAR
st.divider()
if status is None:
    st.error("⚠️ Sub-node is offline or unreachable. Check IP/port and ensure the agent is running.")
else:
    st.success(f"✅ Sub-node ({node_ip}) is online. Live status loaded.")

st.divider()

# CONTROL PANELS
col1, col2 = st.columns(2, gap="large")

# ==========================================================
# PANEL 1: eBPF SANDBOX (Network XDP + LSM File Control)
# ==========================================================
with col1:
    st.subheader("🌐 eBPF Sandbox Controls")
    st.write("Controls **Network Whitelisting (XDP)** and **Directory/File Access Restriction (LSM)**.")

    if status:
        is_active = bool(status.get("sandbox_active", False))
        state_text = "ACTIVE ✅" if is_active else "INACTIVE ⛔"
        st.metric(label="Sandbox Status", value=state_text)

        st.markdown("---")
        # TWO BUTTON LAYOUT (Always Visible)
        btn_col1, btn_col2 = st.columns(2)
        
        with btn_col1:
            # Activate Button
            if st.button("🟩 Activate", use_container_width=True):
                send_command(BASE_URL, "control/sandbox", "on")
        
        with btn_col2:
            # Deactivate Button
            if st.button("🟥 Deactivate", use_container_width=True):
                send_command(BASE_URL, "control/sandbox", "off")

    else:
        st.warning("Node unreachable.")

# ==========================================================
# PANEL 2: FILE DELETION IMMUNITY (sysctl toggle)
# ==========================================================
with col2:
    st.subheader("🔒 Kernel File Immunity")
    st.write("Controls kernel deletion protection via `fs.protect_logx1y2` (anti-deletion rule).")

    if status:
        is_protected = bool(status.get("deletion_protection_active", False))
        state_text = "PROTECTED ✅" if is_protected else "VULNERABLE ⛔"
        st.metric(label="Deletion Protection", value=state_text)

        st.markdown("---")
        # Toggle logic for Immunity (Single button style preserved, or can be split if desired)
        if is_protected:
            if st.button("🔓 Disable Protection", use_container_width=True):
                send_command(BASE_URL, "control/protection", "off")
        else:
            if st.button("🔐 Enable Protection", use_container_width=True):
                send_command(BASE_URL, "control/protection", "on")
    else:
        st.warning("Node unreachable.")

# ==========================================================
# PANEL 3: PROCESS MONITOR
# ==========================================================
st.divider()
st.subheader("📊 Remote Process Monitor")
st.write(f"Live process list from node: **{node_ip}**")

if status:
    # Fetch processes only if node is online
    with st.spinner("Fetching process list from remote kernel..."):
        proc_list = get_processes(BASE_URL)
    
    if proc_list:
        # Convert to Pandas DataFrame for sorting/filtering
        df = pd.DataFrame(proc_list)
        
        # Reorder columns for better readability if they exist
        desired_order = ['pid', 'name', 'username', 'status', 'memory_percent']
        cols_to_show = [c for c in desired_order if c in df.columns]
        
        # Display interactive table
        st.dataframe(
            df[cols_to_show], 
            use_container_width=True, 
            hide_index=True,
            column_config={
                "pid": "PID",
                "name": "Process Name",
                "username": "User",
                "status": "State",
                "memory_percent": st.column_config.ProgressColumn(
                    "Memory Usage", format="%.2f%%", min_value=0, max_value=100
                ),
            }
        )
        st.caption(f"Total Processes: {len(df)}")
    else:
        st.info("No process data received (or endpoint not implemented on agent).")
else:
    st.warning("Connect to a node to view processes.")

# FOOTER ACTIONS
st.divider()
left, right = st.columns([1, 1])

with left:
    st.markdown("### 🔄 Status Refresh")
    if st.button("Refresh All Data", use_container_width=True):
        st.rerun()

with right:
    st.markdown("### ℹ️ Notes")
    st.write(
        "- Sandbox = **XDP + LSM eBPF**\n"
        "- File Immunity = **sysctl-controlled kernel enforcement**"
    )
