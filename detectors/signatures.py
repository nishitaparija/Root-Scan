"""
Known malicious signatures for MBR, kernel modules, and log patterns.
Sources: public threat intel (MITRE, VirusTotal, Mandiant reports).
"""

# ── MBR / Boot Sector ─────────────────────────────────────────────────────────

# Known rootkit MBR byte signatures (hex patterns at specific offsets)
MBR_ROOTKIT_SIGNATURES = {
    "TDL4 / Alureon": [
        b"\x33\xC9\x8A\x07\x3A\x06\x75\x07",   # TDL4 bootstrap decryptor stub
    ],
    "Necurs": [
        b"\xEB\x5A\x90\x4E\x45\x43\x55\x52",   # 'NECUR' marker in bootsector
    ],
    "Mebroot / Sinowal": [
        b"\x55\x8B\xEC\x83\xEC\x0C\x53\x56",   # Mebroot MBR entry stub
    ],
    "Rovnix": [
        b"\xFA\x31\xC0\x8E\xD8\x8E\xD0\xBC",   # Rovnix VBR loader
    ],
    "Gapz": [
        b"\x60\xBE\x00\x7C\xBF\x00\x06\xB9",   # Gapz VBR copy routine
    ],
    "Pitou": [
        b"\x4E\x54\x4C\x44\x52\x00\x02\x08",   # Pitou NTLDR spoof marker
    ],
}

# Valid MBR bootstrap signatures (benign — used as allowlist)
KNOWN_GOOD_MBR_SIGNATURES = {
    "Windows MBR (XP/Vista/7)":  b"\x33\xC0\x8E\xD0\xBC\x00\x7C",
    "Windows MBR (8/10/11)":     b"\x33\xC0\x8E\xD0\xBC\x00\x7C\xFB",
    "GRUB2 Stage1":               b"\xEB\x63\x90\x00\x00\x00\x00\x00",
    "GRUB Legacy":                b"\xEB\x48\x90\x00\x00\x00\x00\x00",
    "Syslinux":                   b"\xEB\x58\x90\x53\x59\x53\x4C\x49",
    "FreeBSD MBR":                b"\x33\xC0\xFA\x8E\xC0\x8E\xD8\x8E",
}

# ── Linux Kernel Modules ──────────────────────────────────────────────────────

# Known rootkit kernel module names
LINUX_ROOTKIT_MODULE_NAMES = {
    "Reptile",
    "Diamorphine",
    "Adore-ng",
    "Azazel",
    "Knark",
    "Rkit",
    "SucKIT",
    "Mood-NT",
    "Superkit",
    "Kbeast",
    "Phalanx2",
    "Vlany",
    "Necurs-km",
    "Agrius",
    "Brokk",
}

# Syscall table entries that should never be modified at runtime
PROTECTED_LINUX_SYSCALLS = [
    "sys_open", "sys_read", "sys_write", "sys_execve",
    "sys_getdents", "sys_getdents64", "sys_kill", "sys_fork",
    "sys_clone", "sys_unlink", "sys_rename", "sys_connect",
]

# ── Windows Kernel / Drivers ─────────────────────────────────────────────────

WINDOWS_ROOTKIT_DRIVER_NAMES = {
    "TDSSserv.sys", "tdl.sys", "tdlwsp.sys",   # TDL / TDSS family
    "mssrv32.sys", "sysdrv32.sys",              # Generic rootkit drivers
    "blackenergy.sys", "be.sys",                # BlackEnergy
    "uroburos.sys", "snake.sys",                # Turla / Snake
    "fltmgr_hook.sys",                          # Generic filter hook
    "ndisuio_rk.sys",                           # Network rootkit
    "necurs.sys", "nec.sys",                    # Necurs
    "zeroaccess.sys", "sirefef.sys",            # ZeroAccess
}

# Windows system drivers that should always be Microsoft-signed
CRITICAL_WINDOWS_DRIVERS = [
    "ntoskrnl.exe", "hal.dll", "kdcom.dll",
    "tcpip.sys", "ndis.sys", "disk.sys",
    "fltmgr.sys", "ksecdd.sys", "storport.sys",
]

# ── Log Pattern Analysis ──────────────────────────────────────────────────────

import re

LOG_MALWARE_PATTERNS = {
    # Execution indicators
    "PowerShell encoded command": re.compile(
        r"powershell.*(-enc|-EncodedCommand|-e\s+[A-Za-z0-9+/]{20,})", re.IGNORECASE
    ),
    "Base64 payload in command": re.compile(
        r"(cmd|bash|sh).*[A-Za-z0-9+/]{50,}={0,2}", re.IGNORECASE
    ),
    "Python reverse shell": re.compile(
        r"python.*socket.*connect|python.*-c.*import\s+os", re.IGNORECASE
    ),
    "Bash reverse shell": re.compile(
        r"bash\s+-i\s+>&?\s*/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+", re.IGNORECASE
    ),
    "Netcat listener / shell": re.compile(
        r"nc\s+(-e|-c)\s+(/bin/sh|/bin/bash|cmd\.exe)", re.IGNORECASE
    ),
    # Persistence indicators
    "Cron persistence": re.compile(
        r"(crontab|/etc/cron\.(d|daily|hourly|weekly)).*\b(wget|curl|nc|ncat|bash|sh)\b",
        re.IGNORECASE
    ),
    "Systemd unit drop": re.compile(
        r"/etc/systemd/system/.*\.service.*ExecStart.*(wget|curl|python|nc)",
        re.IGNORECASE
    ),
    "Windows Run key write": re.compile(
        r"CurrentVersion\\Run.*\.(exe|bat|vbs|ps1|cmd)", re.IGNORECASE
    ),
    # Credential theft
    "LSASS access": re.compile(
        r"(lsass|mimikatz|sekurlsa|logonpasswords)", re.IGNORECASE
    ),
    "/etc/shadow access": re.compile(
        r"(cat|less|more|cp|mv)\s+/etc/(shadow|passwd|sudoers)", re.IGNORECASE
    ),
    # Network indicators
    "Port scan activity": re.compile(
        r"(nmap|masscan|zmap|unicornscan).*(-sS|-sT|-sU|-p\s*\d)", re.IGNORECASE
    ),
    "DNS tunnelling": re.compile(
        r"(iodine|dnscat|dns2tcp|tuns)", re.IGNORECASE
    ),
    "Tor / darknet connection": re.compile(
        r"\.onion|torrc|tor2web|torsocks", re.IGNORECASE
    ),
    "C2 beacon pattern (curl/wget to IP)": re.compile(
        r"(curl|wget)\s+http://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",
        re.IGNORECASE
    ),
    # Privilege escalation
    "SUID binary abuse": re.compile(
        r"chmod\s+[u+]?s\s+/(bin|usr/bin|sbin)/(bash|sh|python|perl|find|vim)",
        re.IGNORECASE
    ),
    "Sudo abuse / bypass": re.compile(
        r"sudo\s+-u\s+root|sudo\s+su|sudo\s+/bin/(bash|sh)", re.IGNORECASE
    ),
    # File system tampering
    "Kernel module load (unexpected)": re.compile(
        r"(insmod|modprobe)\s+\S+\.ko", re.IGNORECASE
    ),
    "LD_PRELOAD hijack": re.compile(
        r"LD_PRELOAD\s*=\s*\S+\.(so|dll)", re.IGNORECASE
    ),
    "Binary replacement (cp over system binary)": re.compile(
        r"cp\s+\S+\s+(/(bin|sbin|usr/bin|usr/sbin)/\w+)", re.IGNORECASE
    ),
}

# Severity mapping for each pattern
LOG_PATTERN_SEVERITY = {
    "PowerShell encoded command":              "HIGH",
    "Base64 payload in command":               "HIGH",
    "Python reverse shell":                    "CRITICAL",
    "Bash reverse shell":                      "CRITICAL",
    "Netcat listener / shell":                 "CRITICAL",
    "Cron persistence":                        "HIGH",
    "Systemd unit drop":                       "HIGH",
    "Windows Run key write":                   "HIGH",
    "LSASS access":                            "CRITICAL",
    "/etc/shadow access":                      "HIGH",
    "Port scan activity":                      "MEDIUM",
    "DNS tunnelling":                          "HIGH",
    "Tor / darknet connection":                "MEDIUM",
    "C2 beacon pattern (curl/wget to IP)":     "HIGH",
    "SUID binary abuse":                       "CRITICAL",
    "Sudo abuse / bypass":                     "MEDIUM",
    "Kernel module load (unexpected)":         "HIGH",
    "LD_PRELOAD hijack":                       "CRITICAL",
    "Binary replacement (cp over system binary)": "CRITICAL",
}
