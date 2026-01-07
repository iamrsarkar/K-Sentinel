# README: SentinelBLT Security System

This document outlines the steps to deploy the SentinelBLT security system. This project consists of three distinct layers:

1.  **Kernel Layer:** A modified EXT4 driver preventing specific file deletion.
2.  **eBPF Layer:** A programmable sandbox for network and file access control.
3.  **User Space Layer:** A remote administration node and dashboard.

-----

## 1\. Requirements

### System Prerequisites

  * **OS:** Linux (Developed/Tested on Kernel 6.8).
  * **Root Privileges:** Required for kernel installation, eBPF loading, and system control.
  * **Compiler Tools:** `clang`, `llvm`, `gcc`, `make`, `bpftool`.

### Python Dependencies

Create a `requirements.txt` file with the following content:

```text
flask
psutil
requests
streamlit
pandas
```

Install them using:

```bash
sudo pip3 install -r requirements.txt
```

-----

## 2\. Kernel Modification (`namei.c`)

This step requires compiling a custom Linux kernel to enable the "File Deletion Immunity" feature.

### Step A: Locate Target Directory

Assuming you have the Linux kernel source code downloaded (e.g., `linux-6.8.9`):

1.  Navigate to the EXT4 filesystem directory:
    ```bash
    cd /path/to/kernel/source/fs/ext4/
    ```

### Step B: Replace the Source File

1.  **Backup** the existing `namei.c`:
    ```bash
    cp namei.c namei.c.bak
    ```
2.  **Replace** `namei.c` with the file provided in this project.
      * *What this does:* It introduces a custom sysctl parameter (`fs.protect_logx1y2`). When enabled (set to `1`), the kernel will block `unlink` (delete) and `rmdir` commands for any file or directory ending with the suffix `.logx1y2`.

### Step C: Compile and Install Kernel

Return to the root of your kernel source directory and run:

```bash
# Clean previous build artifacts
make mrproper

# Configure the kernel (using current system config as base)
cp /boot/config-$(uname -r) .config
yes "" | make oldconfig

# Compile (Replace 'X' with the number of CPU cores you have, e.g., 4 or 8)
make -j$(nproc)

# Install modules and the kernel image
sudo make modules_install
sudo make install

# Update bootloader
sudo update-grub
```

**Reboot** your machine to load the new kernel.

-----

## 3\. eBPF Sandbox Setup

These files control the active firewall and directory restrictions.

### Step A: File Placement

Create a working directory (e.g., `~/sentinel_sandbox/`) and place the following files inside:

  * `sandbox.bpf.c`
  * `loader.py`
  * `unloader.py`
  * `Makefile`

### Step B: Configuration

Open `loader.py` and `unloader.py` in a text editor.

1.  Find the line: `IFACE = "wlp1s0"`
2.  Change `"wlp1s0"` to your actual network interface name (find it by running `ip link`, commonly `eth0` or `wlan0`).

### Step C: Compile & Run (Manual Test)

To verify the eBPF programs work:

```bash
# Enable Sandbox
sudo python3 loader.py

# Disable Sandbox
sudo python3 unloader.py
```

  * *Note:* `loader.py` will automatically compile `sandbox.bpf.c` into an object file using `clang` before loading it.

-----

## 4\. Administration Node (Server & Dashboard)

This layer allows remote control of the Kernel and eBPF features.

### Step A: Start the Node Server

The `node_server4.py` script runs on the machine you want to protect (the one with the custom kernel).

1.  Place `node_server4.py` in the same directory as the eBPF files (`~/sentinel_sandbox/`).
2.  Run the server as root:
    ```bash
    sudo python3 node_server4.py
    ```
      * *Output:* "Starting Node Server on Port 5000..."

### Step B: Start the Admin Dashboard

The `admin_dashboard4.py` script is the user interface. It can run on the same machine or a different computer on the same network.

1.  Run the dashboard:
    ```bash
    streamlit run admin_dashboard4.py
    ```
2.  Open the URL displayed in the terminal (usually `http://localhost:8501`).
3.  **Connect:** In the dashboard sidebar, enter the IP Address of the machine running `node_server4.py`.

