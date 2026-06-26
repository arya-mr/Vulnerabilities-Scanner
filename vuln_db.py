"""
=============================================================
  vuln_db.py — Vulnerability Rules & CVE Database
  Contains: port danger rules, CVE mappings, version checks,
            risk scoring logic
=============================================================
"""

# ── Risk Level Constants ──────────────────────────────────────
CRITICAL = "CRITICAL"
HIGH     = "HIGH"
MEDIUM   = "MEDIUM"
LOW      = "LOW"
INFO     = "INFO"

RISK_SCORE = {CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0}

# ── Port → Service Name ───────────────────────────────────────
PORT_SERVICES = {
    20: "FTP-Data",   21: "FTP",        22: "SSH",
    23: "Telnet",     25: "SMTP",       53: "DNS",
    67: "DHCP",       68: "DHCP",       69: "TFTP",
    80: "HTTP",       110: "POP3",      111: "RPC",
    119: "NNTP",      135: "MSRPC",     137: "NetBIOS-NS",
    138: "NetBIOS-DG",139: "NetBIOS",   143: "IMAP",
    161: "SNMP",      194: "IRC",       389: "LDAP",
    443: "HTTPS",     445: "SMB",       465: "SMTPS",
    512: "rexec",     513: "rlogin",    514: "rsh",
    515: "LPD",       587: "SMTP-Sub",  631: "IPP",
    993: "IMAPS",     995: "POP3S",     1433: "MSSQL",
    1521: "Oracle",   1723: "PPTP",     2049: "NFS",
    2082: "cPanel",   2083: "cPanel-S", 3000: "Dev-Server",
    3306: "MySQL",    3389: "RDP",      4444: "Metasploit",
    5432: "PostgreSQL",5900: "VNC",     5985: "WinRM",
    6379: "Redis",    8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    8888: "Jupyter",  9200: "Elasticsearch", 9300: "Elasticsearch",
    27017: "MongoDB", 27018: "MongoDB", 50000: "SAP",
}

# ── Port-Based Vulnerability Rules ────────────────────────────
# Each entry maps port → vulnerability info
PORT_VULN_RULES = {
    23: {
        'cve'            : 'N/A (Design Flaw)',
        'name'           : 'Telnet Service Exposed',
        'risk'           : CRITICAL,
        'description'    : 'Telnet transmits ALL data including usernames and passwords in cleartext. Any attacker on the network can sniff and capture credentials instantly.',
        'recommendation' : 'Immediately disable Telnet. Replace with SSH (port 22) which encrypts all communication.',
        'cvss'           : '9.8',
    },
    21: {
        'cve'            : 'CVE-2015-3306',
        'name'           : 'FTP Service Open (Cleartext Protocol)',
        'risk'           : HIGH,
        'description'    : 'FTP transmits credentials and data in plaintext. Vulnerable to credential sniffing, anonymous login abuse, and bounce attacks.',
        'recommendation' : 'Replace with SFTP (SSH File Transfer) or FTPS (FTP over TLS). Disable anonymous FTP login.',
        'cvss'           : '7.5',
    },
    3389: {
        'cve'            : 'CVE-2019-0708 (BlueKeep)',
        'name'           : 'RDP Port Open (Remote Desktop)',
        'risk'           : CRITICAL,
        'description'    : 'RDP exposed to network is a prime target for BlueKeep (unauthenticated RCE), brute force attacks, and ransomware propagation (WannaCry used RDP).',
        'recommendation' : 'Restrict RDP access via firewall to specific IP ranges. Use VPN before RDP. Enable NLA (Network Level Authentication).',
        'cvss'           : '9.8',
    },
    445: {
        'cve'            : 'CVE-2017-0144 (EternalBlue)',
        'name'           : 'SMB Port Open',
        'risk'           : CRITICAL,
        'description'    : 'SMBv1 vulnerability exploited by WannaCry and NotPetya ransomware. EternalBlue allows unauthenticated remote code execution.',
        'recommendation' : 'Disable SMBv1 immediately. Apply MS17-010 patch. Block port 445 at perimeter firewall.',
        'cvss'           : '9.3',
    },
    139: {
        'cve'            : 'CVE-2017-0143',
        'name'           : 'NetBIOS Session Service Open',
        'risk'           : HIGH,
        'description'    : 'NetBIOS exposes Windows network enumeration. Attackers can list shares, users, and workgroups without authentication.',
        'recommendation' : 'Disable NetBIOS over TCP/IP if not needed. Block ports 137-139 at the firewall.',
        'cvss'           : '7.5',
    },
    5900: {
        'cve'            : 'CVE-2015-5239',
        'name'           : 'VNC Service Exposed',
        'risk'           : HIGH,
        'description'    : 'VNC provides remote desktop access. Weak/no authentication allows full graphical control of the system. Common target for botnets.',
        'recommendation' : 'Require strong VNC password. Tunnel VNC through SSH. Restrict access via firewall.',
        'cvss'           : '7.5',
    },
    27017: {
        'cve'            : 'CVE-2017-20169',
        'name'           : 'MongoDB Exposed Without Authentication',
        'risk'           : CRITICAL,
        'description'    : 'MongoDB default config has NO authentication. Any attacker can read, modify, or delete all databases without a password.',
        'recommendation' : 'Enable MongoDB authentication. Bind to localhost (127.0.0.1) only. Never expose MongoDB to the internet.',
        'cvss'           : '9.8',
    },
    6379: {
        'cve'            : 'CVE-2022-0543',
        'name'           : 'Redis Exposed Without Authentication',
        'risk'           : CRITICAL,
        'description'    : 'Redis default config has no password. Attackers can read all cached data, write arbitrary files, and achieve RCE via configuration manipulation.',
        'recommendation' : 'Set Redis password (requirepass). Bind to localhost. Use firewall to restrict access. Update Redis to latest version.',
        'cvss'           : '10.0',
    },
    9200: {
        'cve'            : 'CVE-2015-1427',
        'name'           : 'Elasticsearch Exposed',
        'risk'           : HIGH,
        'description'    : 'Elasticsearch with no authentication exposes all indexed data. Groovy sandbox escape allows RCE. Many data breaches caused by exposed Elasticsearch.',
        'recommendation' : 'Enable X-Pack security / authentication. Bind to localhost. Restrict via firewall.',
        'cvss'           : '9.3',
    },
    4444: {
        'cve'            : 'N/A (Backdoor Indicator)',
        'name'           : 'Metasploit Default Port Open',
        'risk'           : CRITICAL,
        'description'    : 'Port 4444 is the default Metasploit/Meterpreter reverse shell port. An open listener here may indicate an active compromise or intentional backdoor.',
        'recommendation' : 'IMMEDIATE INCIDENT RESPONSE. Isolate the system, investigate all running processes and network connections.',
        'cvss'           : '10.0',
    },
    8888: {
        'cve'            : 'CVE-2020-26215',
        'name'           : 'Jupyter Notebook Exposed',
        'risk'           : HIGH,
        'description'    : 'Jupyter Notebook allows arbitrary Python code execution. If exposed without token/password, anyone can run OS commands on the server.',
        'recommendation' : 'Set Jupyter password. Never expose Jupyter to public internet. Use SSH tunneling to access it locally.',
        'cvss'           : '8.1',
    },
    5985: {
        'cve'            : 'CVE-2021-31166',
        'name'           : 'WinRM Exposed (Windows Remote Management)',
        'risk'           : HIGH,
        'description'    : 'WinRM allows remote PowerShell execution. Exposed WinRM enables lateral movement and is exploited in ransomware attacks.',
        'recommendation' : 'Restrict WinRM access to specific management IPs. Require Kerberos/HTTPS. Disable if not needed.',
        'cvss'           : '9.8',
    },
    161: {
        'cve'            : 'CVE-2017-6736',
        'name'           : 'SNMP Service Open',
        'risk'           : MEDIUM,
        'description'    : 'SNMPv1/v2 uses community strings (default: "public") instead of real authentication. Allows network device enumeration and configuration changes.',
        'recommendation' : 'Use SNMPv3 with authentication. Change default community strings. Restrict SNMP access via ACL.',
        'cvss'           : '6.5',
    },
    1433: {
        'cve'            : 'CVE-2020-0618',
        'name'           : 'MS SQL Server Port Open',
        'risk'           : HIGH,
        'description'    : 'MSSQL exposed to network enables brute force, SQLi exploitation, and xp_cmdshell abuse for OS command execution.',
        'recommendation' : 'Restrict MSSQL to application servers only. Disable sa account. Disable xp_cmdshell. Apply all patches.',
        'cvss'           : '8.8',
    },
    3306: {
        'cve'            : 'CVE-2016-6662',
        'name'           : 'MySQL Port Exposed',
        'risk'           : HIGH,
        'description'    : 'MySQL exposed to network enables remote brute force on root account and exploitation of known MySQL vulnerabilities.',
        'recommendation' : 'Bind MySQL to localhost (127.0.0.1). Use firewall rules. Remove anonymous users. Use strong root password.',
        'cvss'           : '9.8',
    },
    5432: {
        'cve'            : 'CVE-2019-10164',
        'name'           : 'PostgreSQL Port Exposed',
        'risk'           : MEDIUM,
        'description'    : 'PostgreSQL exposed enables remote brute force and exploitation of PostgreSQL vulnerabilities including buffer overflows.',
        'recommendation' : 'Edit pg_hba.conf to restrict connections. Bind to localhost. Apply latest patches.',
        'cvss'           : '6.5',
    },
    2049: {
        'cve'            : 'CVE-2019-3010',
        'name'           : 'NFS (Network File System) Open',
        'risk'           : HIGH,
        'description'    : 'NFS exports files over the network. Misconfigured NFS allows unauthorized access to sensitive files and privilege escalation via UID spoofing.',
        'recommendation' : 'Restrict NFS exports to specific client IPs. Use NFSv4 with Kerberos. Audit /etc/exports carefully.',
        'cvss'           : '7.8',
    },
    514: {
        'cve'            : 'CVE-1999-0651',
        'name'           : 'RSH (Remote Shell) Open — Legacy Service',
        'risk'           : CRITICAL,
        'description'    : 'RSH allows unauthenticated remote command execution based on IP address trust. Completely insecure by modern standards.',
        'recommendation' : 'Disable RSH immediately. Replace with SSH. Remove .rhosts files.',
        'cvss'           : '10.0',
    },
    512: {
        'cve'            : 'CVE-1999-0651',
        'name'           : 'rexec Open — Legacy Service',
        'risk'           : HIGH,
        'description'    : 'rexec sends credentials in cleartext and trusts IP-based authentication. Legacy service with no modern security controls.',
        'recommendation' : 'Disable rexec. Use SSH for all remote access.',
        'cvss'           : '8.1',
    },
    25: {
        'cve'            : 'CVE-2020-7247',
        'name'           : 'SMTP Open Relay Check',
        'risk'           : MEDIUM,
        'description'    : 'Open SMTP server may allow unauthenticated email relay, enabling spam, phishing, and reputation damage.',
        'recommendation' : 'Configure SMTP authentication. Restrict relay to authenticated users only. Implement SPF, DKIM, DMARC.',
        'cvss'           : '5.5',
    },
}

# ── Banner-Based Version Vulnerability Patterns ───────────────
# Regex patterns to extract versions from banners, then check against known vulnerable versions

VERSION_VULN_PATTERNS = [
    {
        'pattern'        : r'Apache[/ ](\d+\.\d+\.\d+)',
        'name'           : 'Apache HTTP Server',
        'vulnerable_if'  : lambda v: _version_lt(v, '2.4.51'),
        'cve'            : 'CVE-2021-41773 / CVE-2021-42013',
        'risk'           : HIGH,
        'description'    : 'Apache versions before 2.4.51 have path traversal and RCE vulnerabilities (CVE-2021-41773). Attacker can read files outside web root.',
        'recommendation' : 'Upgrade Apache to 2.4.54 or later.',
        'cvss'           : '9.8',
    },
    {
        'pattern'        : r'nginx[/ ](\d+\.\d+\.\d+)',
        'name'           : 'nginx Web Server',
        'vulnerable_if'  : lambda v: _version_lt(v, '1.20.0'),
        'cve'            : 'CVE-2021-23017',
        'risk'           : HIGH,
        'description'    : 'nginx before 1.20.0 has a 1-byte memory overwrite vulnerability in DNS resolver that can lead to worker process crash or code execution.',
        'recommendation' : 'Upgrade nginx to 1.20.0 or higher.',
        'cvss'           : '7.7',
    },
    {
        'pattern'        : r'OpenSSH[_/](\d+\.\d+)',
        'name'           : 'OpenSSH Server',
        'vulnerable_if'  : lambda v: _version_lt(v, '8.8'),
        'cve'            : 'CVE-2023-38408',
        'risk'           : HIGH,
        'description'    : 'OpenSSH versions below 8.8 contain vulnerabilities including remote code execution via ssh-agent. Update recommended.',
        'recommendation' : 'Upgrade OpenSSH to 9.0 or later.',
        'cvss'           : '7.8',
    },
    {
        'pattern'        : r'ProFTPD[/ ](\d+\.\d+\.\d+)',
        'name'           : 'ProFTPD',
        'vulnerable_if'  : lambda v: _version_lt(v, '1.3.7'),
        'cve'            : 'CVE-2020-9273',
        'risk'           : CRITICAL,
        'description'    : 'ProFTPD before 1.3.7 has a use-after-free vulnerability allowing remote code execution as root without authentication.',
        'recommendation' : 'Upgrade ProFTPD to 1.3.7a or later immediately.',
        'cvss'           : '9.8',
    },
    {
        'pattern'        : r'vsftpd (\d+\.\d+\.\d+)',
        'name'           : 'vsftpd',
        'vulnerable_if'  : lambda v: v == '2.3.4',
        'cve'            : 'CVE-2011-2523',
        'risk'           : CRITICAL,
        'description'    : 'vsftpd 2.3.4 contains a backdoor that opens a shell on port 6200 when ":)" is sent as username. Classic CTF vulnerability.',
        'recommendation' : 'Remove vsftpd 2.3.4 immediately. Install clean version from official repo.',
        'cvss'           : '10.0',
    },
    {
        'pattern'        : r'MySQL[/ ](\d+\.\d+\.\d+)',
        'name'           : 'MySQL',
        'vulnerable_if'  : lambda v: _version_lt(v, '8.0.26'),
        'cve'            : 'CVE-2021-2307',
        'risk'           : MEDIUM,
        'description'    : 'MySQL versions below 8.0.26 have vulnerabilities allowing privilege escalation and data exposure.',
        'recommendation' : 'Upgrade MySQL to 8.0.30 or later.',
        'cvss'           : '6.1',
    },
    {
        'pattern'        : r'Microsoft-IIS[/ ](\d+\.\d+)',
        'name'           : 'Microsoft IIS',
        'vulnerable_if'  : lambda v: _version_lt(v, '10.0'),
        'cve'            : 'CVE-2017-7269',
        'risk'           : HIGH,
        'description'    : 'IIS versions before 10 have multiple vulnerabilities including buffer overflow in WebDAV (CVE-2017-7269) allowing RCE.',
        'recommendation' : 'Upgrade to IIS 10 (Windows Server 2016/2019). Apply all Windows updates.',
        'cvss'           : '9.8',
    },
]


# ── Helper: Version Comparison ────────────────────────────────

def _version_lt(v_str, threshold_str):
    """Return True if version v_str < threshold_str."""
    try:
        v_parts = [int(x) for x in v_str.split('.')[:3]]
        t_parts = [int(x) for x in threshold_str.split('.')[:3]]
        # Pad to 3 parts
        while len(v_parts) < 3: v_parts.append(0)
        while len(t_parts) < 3: t_parts.append(0)
        return v_parts < t_parts
    except:
        return False


# ── Additional Configuration Rules ────────────────────────────

CONFIG_RULES = [
    {
        'id'             : 'OPEN_PORT_COUNT',
        'name'           : 'Excessive Open Ports',
        'risk'           : MEDIUM,
        'trigger'        : lambda ports: len(ports) > 10,
        'description'    : 'Host has many open ports, increasing the attack surface significantly.',
        'recommendation' : 'Apply principle of least privilege. Close all ports not required for business function.',
        'cvss'           : '5.0',
        'cve'            : 'CWE-1188',
    },
    {
        'id'             : 'NO_HTTPS',
        'name'           : 'HTTP Without HTTPS',
        'risk'           : MEDIUM,
        'trigger'        : lambda ports: 80 in ports and 443 not in ports,
        'description'    : 'Web server running HTTP only (no HTTPS). All traffic including login credentials transmitted in cleartext.',
        'recommendation' : 'Install SSL/TLS certificate (free via Let\'s Encrypt). Redirect all HTTP → HTTPS. Use HSTS.',
        'cvss'           : '5.9',
        'cve'            : 'CWE-319',
    },
    {
        'id'             : 'DB_INTERNET_FACING',
        'name'           : 'Database Port Publicly Accessible',
        'risk'           : HIGH,
        'trigger'        : lambda ports: any(p in ports for p in [3306, 5432, 1433, 27017, 6379]),
        'description'    : 'Database server ports are accessible from the network. Databases should NEVER be directly internet-facing.',
        'recommendation' : 'Move databases behind firewall. Only allow connections from application server IPs. Use private network.',
        'cvss'           : '8.1',
        'cve'            : 'CWE-284',
    },
]


# ── Risk Scoring ──────────────────────────────────────────────

def calculate_overall_risk(vulnerabilities):
    """Calculate an overall risk score from 0-100 for the target."""
    if not vulnerabilities:
        return 0, INFO

    score = 0
    for v in vulnerabilities:
        risk_level = v.get('risk', INFO)
        if risk_level == CRITICAL: score += 30
        elif risk_level == HIGH:   score += 15
        elif risk_level == MEDIUM: score += 8
        elif risk_level == LOW:    score += 3

    score = min(100, score)

    if score >= 70:   return score, CRITICAL
    elif score >= 50: return score, HIGH
    elif score >= 30: return score, MEDIUM
    elif score > 0:   return score, LOW
    else:             return 0, INFO
