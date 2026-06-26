"""
=============================================================
  port_scanner.py — Multi-Threaded Port Scanner
  TCP Connect Scan + Banner Grabbing + Service Detection
=============================================================
"""

import socket
import threading
import time
import re
from queue import Queue, Empty
from vuln_db import PORT_SERVICES, VERSION_VULN_PATTERNS

# Top ports to scan (covers 95% of real services)
TOP_PORTS = [
    20, 21, 22, 23, 25, 53, 67, 69, 80, 110, 111,
    119, 135, 137, 138, 139, 143, 161, 389, 443, 445,
    465, 512, 513, 514, 587, 631, 993, 995, 1433, 1521,
    1723, 2049, 2082, 2083, 3000, 3306, 3389, 4444, 5432,
    5900, 5985, 6379, 8080, 8443, 8888, 9200, 9300,
    27017, 27018, 50000,
]

# Full range scan option (1-1024)
FULL_RANGE = list(range(1, 1025))


# ============================================================
# SINGLE PORT SCAN
# ============================================================

def scan_port(host, port, timeout=0.8):
    """
    TCP Connect Scan — tries to complete the 3-way handshake.
    SYN → SYN-ACK → ACK (port open)
    SYN → RST      (port closed)
    SYN → timeout  (port filtered by firewall)
    
    Returns: True if port is open, False otherwise
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        # connect_ex returns 0 on success, errno otherwise
        result = sock.connect_ex((host, port))
        sock.close()
        return result == 0
    except (socket.error, OSError):
        return False


# ============================================================
# BANNER GRABBING
# ============================================================

def grab_banner(host, port, timeout=2.0):
    """
    Banner grabbing = reading the first response from a service.
    Services like SSH, FTP, HTTP send a greeting message that
    reveals the software name and version.
    
    Example banners:
      SSH-2.0-OpenSSH_8.4p1 Ubuntu-5+deb11u1
      220 ProFTPD 1.3.5 Server (ProFTPD Default Installation)
      Server: Apache/2.4.41 (Ubuntu)
    """
    banner = ""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))

        # Craft appropriate probe based on port
        if port in [80, 8080, 8000, 8888]:
            # HTTP request to get Server header
            probe = f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: VulnScanner/1.0\r\n\r\n"
            sock.send(probe.encode())
        elif port in [443, 8443]:
            sock.close()
            return "HTTPS/TLS (SSL encrypted)"
        elif port == 25:
            pass  # SMTP sends banner automatically
        elif port in [110, 143, 21, 22, 23]:
            pass  # These send banners automatically
        else:
            sock.send(b"\r\n")

        data = sock.recv(1024)
        banner = data.decode('utf-8', errors='ignore').strip()
        sock.close()

        # For HTTP, extract just the Server header
        if port in [80, 8080, 8000]:
            server_match = re.search(r'[Ss]erver:\s*(.+)', banner)
            if server_match:
                banner = server_match.group(1).strip()

    except Exception:
        pass

    return banner[:250] if banner else ""


# ============================================================
# VERSION DETECTION FROM BANNER
# ============================================================

def detect_version(banner):
    """
    Parse the banner to find software name and version.
    Returns: (software_name, version_string) or ("Unknown", "")
    """
    if not banner:
        return "Unknown", ""

    for vuln_pattern in VERSION_VULN_PATTERNS:
        match = re.search(vuln_pattern['pattern'], banner, re.IGNORECASE)
        if match:
            return vuln_pattern['name'], match.group(1)

    # Generic version pattern fallback
    version_match = re.search(r'([\w\-]+)[/ ]([\d]+\.[\d]+\.?[\d]*)', banner)
    if version_match:
        return version_match.group(1), version_match.group(2)

    return "Unknown", ""


# ============================================================
# MULTI-THREADED SCANNER
# ============================================================

def threaded_scan(host, ports, timeout=0.8, max_threads=150, verbose=True):
    """
    Scan multiple ports in parallel using threads.
    
    Why threads? Port scanning is I/O-bound — we spend most time
    waiting for network responses. Threads let us wait on hundreds
    of ports simultaneously instead of one at a time.
    
    Sequential scan  of 1000 ports @ 1s timeout = ~1000 seconds
    Threaded scan of 1000 ports @ 150 threads   = ~7 seconds
    """
    open_ports = []
    lock       = threading.Lock()
    port_queue = Queue()
    scanned    = [0]

    for port in ports:
        port_queue.put(port)

    def worker():
        while True:
            try:
                port = port_queue.get(timeout=0.5)
            except Empty:
                break
            try:
                if scan_port(host, port, timeout):
                    with lock:
                        open_ports.append(port)
                        if verbose:
                            svc = PORT_SERVICES.get(port, 'Unknown')
                            print(f"    [OPEN] Port {port:>5}/tcp  →  {svc}")
            finally:
                with lock:
                    scanned[0] += 1
                port_queue.task_done()

    # Launch threads
    threads = []
    num_threads = min(max_threads, len(ports))
    for _ in range(num_threads):
        t = threading.Thread(target=worker, daemon=True)
        t.start()
        threads.append(t)

    for t in threads:
        t.join()

    return sorted(open_ports)


# ============================================================
# PORT INFO BUILDER
# ============================================================

def build_port_info(host, open_ports):
    """
    For each open port: get service name + grab banner.
    Returns a list of dicts with port details.
    """
    port_info = []
    print(f"\n  Grabbing service banners...")

    for port in open_ports:
        service = PORT_SERVICES.get(port, 'Unknown')
        banner  = grab_banner(host, port)
        sw_name, version = detect_version(banner)

        port_info.append({
            'port'    : port,
            'service' : service,
            'banner'  : banner,
            'software': sw_name,
            'version' : version,
            'state'   : 'open',
        })

        ver_str = f"  ({sw_name} {version})" if version else ""
        print(f"    Port {port:>5}/tcp  {service:<18} {ver_str}")

    return port_info
