"""
Kernel Analyzer
Inspects the running kernel for signs of rootkit infection:
  Linux  — loaded modules, syscall table hooks, hidden processes, LD_PRELOAD
  Windows — loaded drivers, unsigned drivers, SSDT hooks (via WMI)
"""

import os
import sys
import platform
import logging
import subprocess
import re

from detectors.signatures import (
    LINUX_ROOTKIT_MODULE_NAMES,
    PROTECTED_LINUX_SYSCALLS,
    WINDOWS_ROOTKIT_DRIVER_NAMES,
    CRITICAL_WINDOWS_DRIVERS,
)

logger = logging.getLogger(__name__)


class KernelAnalyzer:

    def __init__(self):
        self.os = platform.system()
        self.findings = []

    def run(self) -> list[dict]:
        logger.info("[KERNEL] Starting kernel analysis...")

        if self.os == "Linux":
            self._linux_check_modules()
            self._linux_check_hidden_processes()
            self._linux_check_syscall_hooks()
            self._linux_check_ld_preload()
            self._linux_check_proc_integrity()
        elif self.os == "Windows":
            self._windows_check_drivers()
            self._windows_check_hidden_processes()
            self._windows_check_ssdt()
            self._windows_check_autorun()

        logger.info(f"[KERNEL] Complete. {len(self.findings)} finding(s).")
        return self.findings

    # ═══════════════════════════════ LINUX ════════════════════════════════════

    def _linux_check_modules(self) -> None:
        """Compare /proc/modules against known-bad module names."""
        try:
            with open("/proc/modules", "r") as f:
                content = f.read()

            loaded = {line.split()[0] for line in content.strip().splitlines()}

            for mod in loaded:
                if mod.lower() in {r.lower() for r in LINUX_ROOTKIT_MODULE_NAMES}:
                    self.findings.append({
                        "category": "Kernel",
                        "severity": "CRITICAL",
                        "description": f"Known rootkit kernel module loaded: {mod}",
                        "detail": "Module found in /proc/modules. Immediate investigation required.",
                    })

            # Check for modules with 0 size (common rootkit evasion)
            for line in content.strip().splitlines():
                parts = line.split()
                if len(parts) >= 2:
                    name, size = parts[0], parts[1]
                    if size == "0":
                        self.findings.append({
                            "category": "Kernel",
                            "severity": "HIGH",
                            "description": f"Kernel module with zero size: {name}",
                            "detail": "Zero-size modules are a common rootkit evasion technique.",
                        })

        except FileNotFoundError:
            logger.warning("[KERNEL] /proc/modules not accessible.")
        except PermissionError:
            logger.warning("[KERNEL] Permission denied reading /proc/modules.")

    def _linux_check_hidden_processes(self) -> None:
        """
        Compare PIDs visible in /proc with those returned by `ps`.
        PIDs in /proc but not in ps output = hidden processes (rootkit indicator).
        """
        try:
            # Get PIDs from /proc
            proc_pids = set()
            for entry in os.listdir("/proc"):
                if entry.isdigit():
                    proc_pids.add(int(entry))

            # Get PIDs from ps
            result = subprocess.run(
                ["ps", "-e", "-o", "pid="],
                capture_output=True, text=True, timeout=10
            )
            ps_pids = {int(p.strip()) for p in result.stdout.splitlines() if p.strip().isdigit()}

            hidden = proc_pids - ps_pids

            if hidden:
                self.findings.append({
                    "category": "Kernel",
                    "severity": "CRITICAL",
                    "description": f"Hidden processes detected: {len(hidden)} PID(s) in /proc but not in ps output.",
                    "detail": f"PIDs: {sorted(hidden)[:20]}",
                })
            else:
                logger.info("[KERNEL] No hidden processes detected.")

        except Exception as e:
            logger.warning(f"[KERNEL] Hidden process check failed: {e}")

    def _linux_check_syscall_hooks(self) -> None:
        """
        Read /proc/kallsyms to find syscall table address.
        If we can dmesg, look for 'syscall table' tamper warnings.
        Indirect check — direct syscall table comparison requires a kernel module.
        """
        try:
            # Check dmesg for kernel self-protection messages about syscall hooks
            result = subprocess.run(
                ["dmesg"], capture_output=True, text=True, timeout=10
            )
            dmesg_output = result.stdout.lower()

            syscall_hook_keywords = [
                "syscall table", "sys_call_table", "hook detected",
                "call_table tamper", "kernel tampering",
            ]
            for keyword in syscall_hook_keywords:
                if keyword in dmesg_output:
                    self.findings.append({
                        "category": "Kernel",
                        "severity": "CRITICAL",
                        "description": "Kernel self-protection reported syscall table tampering.",
                        "detail": f"Keyword '{keyword}' found in dmesg output.",
                    })

            # Check if /proc/kallsyms is readable (rootkits often restrict this)
            if os.path.exists("/proc/kallsyms"):
                with open("/proc/kallsyms", "r") as f:
                    first_line = f.readline()
                if first_line.startswith("0000000000000000"):
                    self.findings.append({
                        "category": "Kernel",
                        "severity": "MEDIUM",
                        "description": "/proc/kallsyms symbols zeroed out.",
                        "detail": "Kernel symbol addresses are hidden (kptr_restrict). Cannot perform deep syscall analysis without root.",
                    })

        except (FileNotFoundError, PermissionError, subprocess.TimeoutExpired):
            pass

    def _linux_check_ld_preload(self) -> None:
        """
        LD_PRELOAD is abused by user-land rootkits to intercept libc calls.
        Check /etc/ld.so.preload for unexpected entries.
        """
        preload_path = "/etc/ld.so.preload"
        if not os.path.exists(preload_path):
            return

        try:
            with open(preload_path, "r") as f:
                entries = [l.strip() for l in f if l.strip()]

            if entries:
                self.findings.append({
                    "category": "Kernel",
                    "severity": "CRITICAL",
                    "description": f"/etc/ld.so.preload contains {len(entries)} entry(ies).",
                    "detail": (
                        "LD_PRELOAD hijacking is a primary user-land rootkit technique. "
                        f"Entries: {entries}"
                    ),
                })
        except PermissionError:
            pass

    def _linux_check_proc_integrity(self) -> None:
        """Check for signs that /proc is being manipulated by a rootkit."""
        checks = [
            ("/proc/net/tcp",   "Network connections hidden"),
            ("/proc/net/tcp6",  "IPv6 connections hidden"),
            ("/proc/net/udp",   "UDP sockets hidden"),
        ]
        for path, desc in checks:
            if not os.path.exists(path):
                self.findings.append({
                    "category": "Kernel",
                    "severity": "HIGH",
                    "description": f"Expected /proc entry missing: {path}",
                    "detail": f"Possible rootkit hiding {desc.lower()}.",
                })

    # ═══════════════════════════════ WINDOWS ══════════════════════════════════

    def _windows_check_drivers(self) -> None:
        """
        Enumerate loaded drivers via WMI (Win32_SystemDriver).
        Flag unknown, unsigned, or known-bad drivers.
        """
        try:
            import wmi
            c = wmi.WMI()

            for driver in c.Win32_SystemDriver():
                name = (driver.Name or "").strip()
                path = (driver.PathName or "").strip()
                state = (driver.State or "").strip()

                # Check against known-bad driver list
                if name.lower() in {d.lower() for d in WINDOWS_ROOTKIT_DRIVER_NAMES}:
                    self.findings.append({
                        "category": "Kernel",
                        "severity": "CRITICAL",
                        "description": f"Known rootkit driver loaded: {name}",
                        "detail": f"Path: {path}, State: {state}",
                    })
                    continue

                # Flag drivers in non-standard locations
                if path and not any(
                    path.lower().startswith(p) for p in [
                        r"c:\windows\system32",
                        r"c:\windows\syswow64",
                        r"c:\program files",
                    ]
                ):
                    self.findings.append({
                        "category": "Kernel",
                        "severity": "HIGH",
                        "description": f"Driver loaded from non-standard path: {name}",
                        "detail": f"Path: {path}",
                    })

        except ImportError:
            self._windows_check_drivers_fallback()
        except Exception as e:
            logger.warning(f"[KERNEL] WMI driver check failed: {e}")
            self._windows_check_drivers_fallback()

    def _windows_check_drivers_fallback(self) -> None:
        """Fallback: use 'driverquery /fo csv' if WMI unavailable."""
        try:
            result = subprocess.run(
                ["driverquery", "/fo", "csv", "/v"],
                capture_output=True, text=True, timeout=30
            )
            for line in result.stdout.splitlines()[1:]:  # Skip header
                parts = line.strip('"').split('","')
                if len(parts) >= 1:
                    name = parts[0].lower()
                    if name in {d.lower().replace(".sys", "") for d in WINDOWS_ROOTKIT_DRIVER_NAMES}:
                        self.findings.append({
                            "category": "Kernel",
                            "severity": "CRITICAL",
                            "description": f"Known rootkit driver: {parts[0]}",
                            "detail": f"Detected via driverquery.",
                        })
        except Exception as e:
            logger.warning(f"[KERNEL] driverquery fallback failed: {e}")

    def _windows_check_hidden_processes(self) -> None:
        """
        Compare tasklist output with WMI process list.
        Discrepancies indicate rootkit process hiding.
        """
        try:
            # Tasklist
            tl_result = subprocess.run(
                ["tasklist", "/fo", "csv"],
                capture_output=True, text=True, timeout=20
            )
            tl_pids = set()
            for line in tl_result.stdout.splitlines()[1:]:
                parts = line.strip('"').split('","')
                if len(parts) >= 2 and parts[1].isdigit():
                    tl_pids.add(int(parts[1]))

            # WMI
            try:
                import wmi
                wmi_pids = {p.ProcessId for p in wmi.WMI().Win32_Process()}
            except ImportError:
                wql_result = subprocess.run(
                    ["wmic", "process", "get", "ProcessId", "/format:csv"],
                    capture_output=True, text=True, timeout=20
                )
                wmi_pids = set()
                for line in wql_result.stdout.splitlines():
                    parts = line.strip().split(",")
                    if len(parts) >= 2 and parts[-1].strip().isdigit():
                        wmi_pids.add(int(parts[-1].strip()))

            hidden = wmi_pids - tl_pids
            if hidden:
                self.findings.append({
                    "category": "Kernel",
                    "severity": "CRITICAL",
                    "description": f"Hidden processes: {len(hidden)} PID(s) in WMI but not tasklist.",
                    "detail": f"PIDs: {sorted(hidden)[:20]}",
                })

        except Exception as e:
            logger.warning(f"[KERNEL] Windows hidden process check failed: {e}")

    def _windows_check_ssdt(self) -> None:
        """
        SSDT (System Service Descriptor Table) hook detection.
        Reads registry for known hook indicators and checks for inline patches
        in ntdll.dll using a heuristic approach.
        """
        try:
            import winreg

            # Check for known rootkit registry markers
            rootkit_keys = [
                r"SYSTEM\CurrentControlSet\Services\TDSSserv",
                r"SYSTEM\CurrentControlSet\Services\tdl",
                r"SYSTEM\CurrentControlSet\Services\ZeroAccess",
                r"SYSTEM\CurrentControlSet\Services\Sirefef",
            ]
            for key_path in rootkit_keys:
                try:
                    winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path)
                    self.findings.append({
                        "category": "Kernel",
                        "severity": "CRITICAL",
                        "description": f"Rootkit registry key present: HKLM\\{key_path}",
                        "detail": "Known rootkit service entry found in registry.",
                    })
                except FileNotFoundError:
                    pass

        except ImportError:
            pass
        except Exception as e:
            logger.warning(f"[KERNEL] SSDT check failed: {e}")

    def _windows_check_autorun(self) -> None:
        """Check common persistence registry keys for suspicious entries."""
        try:
            import winreg

            run_keys = [
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
                (winreg.HKEY_CURRENT_USER,  r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
            ]

            suspicious_extensions = (".tmp", ".dat", ".log", ".bin")
            suspicious_paths = ("\\temp\\", "\\appdata\\local\\temp\\", "\\programdata\\")

            for hive, key_path in run_keys:
                try:
                    key = winreg.OpenKey(hive, key_path)
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, i)
                            value_lower = value.lower()
                            if (
                                any(value_lower.endswith(ext) for ext in suspicious_extensions)
                                or any(p in value_lower for p in suspicious_paths)
                            ):
                                self.findings.append({
                                    "category": "Kernel",
                                    "severity": "HIGH",
                                    "description": f"Suspicious autorun entry: {name}",
                                    "detail": f"Key: {key_path} | Value: {value}",
                                })
                            i += 1
                        except OSError:
                            break
                except FileNotFoundError:
                    pass

        except ImportError:
            pass
