# Script_nmap_scan.py
import subprocess
import platform
import re
import sys
import nmap

def get_local_ipv4():
    system = platform.system().lower()
    try:
        if system == 'windows':
            out = subprocess.check_output("ipconfig", shell=True, text=True, errors='ignore')
            # Look for "IPv4 Address. . . . . . . . . . . : 192.168.x.x"
            m = re.search(r"IPv4[^\n]*:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", out)
            if m:
                return m.group(1)
            # fallback: look for any IPv4-like string
            m2 = re.search(r"([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", out)
            return m2.group(1) if m2 else None

        else:  # linux / mac
            # hostname -I often works on linux
            try:
                out = subprocess.check_output("hostname -I", shell=True, text=True).strip()
                if out:
                    # hostname -I can return multiple addresses, take the first IPv4-looking
                    for token in out.split():
                        if re.match(r'^\d+\.\d+\.\d+\.\d+$', token):
                            return token
            except subprocess.CalledProcessError:
                pass
            # fallback to `ip addr`
            try:
                out = subprocess.check_output("ip -4 addr show", shell=True, text=True, errors='ignore')
                m = re.search(r'inet\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/', out)
                return m.group(1) if m else None
            except subprocess.CalledProcessError:
                return None
    except Exception:
        return None

def scan_network():
    local_ip = get_local_ipv4()
    if not local_ip:
        print("Could not determine local IPv4 address. Try running the script as admin / with network access.")
        return

    # create a /24 network based on first 3 octets
    parts = local_ip.split('.')
    if len(parts) != 4:
        print(f"Unexpected IP format: {local_ip}")
        return
    network = '.'.join(parts[:3]) + '.0/24'
    print(f"Detected local IP: {local_ip}")
    print(f"Scanning network: {network} (ping scan) ...\n")

    # Ensure nmap CLI tool is available
    try:
        subprocess.check_output("nmap --version", shell=True, text=True, stderr=subprocess.STDOUT)
    except subprocess.CalledProcessError:
        print("ERROR: Nmap CLI not found. Install Nmap and ensure it's on your PATH (https://nmap.org/download.html).")
        return
    except FileNotFoundError:
        print("ERROR: Nmap CLI not found. Install Nmap and ensure it's on your PATH (https://nmap.org/download.html).")
        return

    # Run python-nmap scan
    try:
        scanner = nmap.PortScanner()
        # -sn = ping (host discovery) only
        scanned = scanner.scan(hosts=network, arguments='-sn')
    except Exception as e:
        print("Error running nmap scan:", e)
        return

    hosts = scanned.get('scan', {})
    if not hosts:
        print("No hosts found (or scan failed).")
        return

    print("Found hosts:")
    for host_ip, info in hosts.items():
        status = info.get('status', {}).get('state', 'unknown')
        hostname = info.get('hostnames')
        name = hostname[0]['name'] if hostname else ''
        print(f" - {host_ip} \t{status} {(' - ' + name) if name else ''}")

if __name__ == "__main__":
    scan_network()
