"""
Boot Sector Analyzer
Reads the MBR (Master Boot Record) and VBR (Volume Boot Record) from
physical disks and checks for known rootkit signatures.

Requires:
  Linux  — root (reads /dev/sdX directly)
  Windows — Administrator (uses \\\\.\\PhysicalDrive0)
"""

import os
import sys
import struct
import hashlib
import platform
import logging

from detectors.signatures import (
    MBR_ROOTKIT_SIGNATURES,
    KNOWN_GOOD_MBR_SIGNATURES,
)

logger = logging.getLogger(__name__)

MBR_SIZE       = 512
PARTITION_TABLE_OFFSET = 446
MBR_SIGNATURE_OFFSET   = 510
VALID_MBR_SIGNATURE    = b"\x55\xAA"


class BootSectorAnalyzer:

    def __init__(self):
        self.os = platform.system()
        self.findings = []

    def run(self) -> list[dict]:
        """Entry point. Returns list of finding dicts."""
        logger.info("[BOOT] Starting boot sector analysis...")

        disk_path = self._get_disk_path()
        mbr = self._read_mbr(disk_path)

        if mbr is None:
            self.findings.append({
                "category": "Boot Sector",
                "severity": "ERROR",
                "description": "Could not read MBR — run as Administrator/root.",
                "detail": "",
            })
            return self.findings

        self._check_mbr_signature(mbr)
        self._check_rootkit_signatures(mbr)
        self._check_partition_table(mbr)
        self._check_mbr_hash(mbr)

        if self.os == "Linux":
            self._check_vbr_linux()

        logger.info(f"[BOOT] Complete. {len(self.findings)} finding(s).")
        return self.findings

    # ── Disk access ──────────────────────────────────────────────────────────

    def _get_disk_path(self) -> str:
        if self.os == "Windows":
            return r"\\.\PhysicalDrive0"
        elif self.os == "Linux":
            # Try common disk paths
            for dev in ["/dev/sda", "/dev/vda", "/dev/nvme0n1", "/dev/hda"]:
                if os.path.exists(dev):
                    return dev
            return "/dev/sda"
        else:
            return "/dev/disk0"  # macOS fallback

    def _read_mbr(self, disk_path: str) -> bytes | None:
        try:
            if self.os == "Windows":
                import ctypes
                GENERIC_READ    = 0x80000000
                OPEN_EXISTING   = 3
                FILE_SHARE_READ = 0x00000001
                FILE_SHARE_WRITE = 0x00000002

                kernel32 = ctypes.windll.kernel32
                handle = kernel32.CreateFileW(
                    disk_path,
                    GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    None,
                    OPEN_EXISTING,
                    0,
                    None,
                )
                if handle == -1:
                    logger.error("[BOOT] Could not open disk handle — run as Administrator.")
                    return None

                buf = ctypes.create_string_buffer(MBR_SIZE)
                bytes_read = ctypes.c_ulong(0)
                kernel32.ReadFile(handle, buf, MBR_SIZE, ctypes.byref(bytes_read), None)
                kernel32.CloseHandle(handle)
                return buf.raw

            else:  # Linux / macOS
                with open(disk_path, "rb") as f:
                    return f.read(MBR_SIZE)

        except PermissionError:
            logger.error("[BOOT] Permission denied — run as root/Administrator.")
            return None
        except Exception as e:
            logger.error(f"[BOOT] Failed to read MBR: {e}")
            return None

    # ── Checks ───────────────────────────────────────────────────────────────

    def _check_mbr_signature(self, mbr: bytes) -> None:
        """MBR must end with 0x55AA — absence means corruption or tampering."""
        sig = mbr[MBR_SIGNATURE_OFFSET:MBR_SIGNATURE_OFFSET + 2]
        if sig != VALID_MBR_SIGNATURE:
            self.findings.append({
                "category": "Boot Sector",
                "severity": "CRITICAL",
                "description": "Invalid MBR boot signature.",
                "detail": f"Expected 0x55AA at offset 510, found: {sig.hex().upper()}",
            })
        else:
            logger.info("[BOOT] MBR signature valid (0x55AA).")

    def _check_rootkit_signatures(self, mbr: bytes) -> None:
        """Scan MBR bytes against known rootkit byte patterns."""
        for rootkit_name, patterns in MBR_ROOTKIT_SIGNATURES.items():
            for pattern in patterns:
                if pattern in mbr:
                    offset = mbr.find(pattern)
                    self.findings.append({
                        "category": "Boot Sector",
                        "severity": "CRITICAL",
                        "description": f"Known rootkit signature detected: {rootkit_name}",
                        "detail": (
                            f"Pattern {pattern.hex().upper()} "
                            f"found at MBR offset {offset}"
                        ),
                    })
                    return  # One hit is enough — report and move on

        # Check if bootstrap code matches a known-good signature
        bootstrap = mbr[:8]
        matched_good = False
        for name, sig in KNOWN_GOOD_MBR_SIGNATURES.items():
            if mbr[:len(sig)] == sig:
                matched_good = True
                logger.info(f"[BOOT] Bootstrap matches known-good: {name}")
                break

        if not matched_good:
            self.findings.append({
                "category": "Boot Sector",
                "severity": "HIGH",
                "description": "MBR bootstrap code does not match any known-good signature.",
                "detail": (
                    f"First 8 bytes: {bootstrap.hex().upper()} — "
                    "may indicate a custom bootloader or tampering. Manual review advised."
                ),
            })

    def _check_partition_table(self, mbr: bytes) -> None:
        """
        Parse the 4 partition table entries (16 bytes each, offset 446).
        Flags: active partitions other than the first, unusual partition types.
        """
        suspicious_types = {
            0xEB: "Oberon (unusual)", 0xED: "Reserved", 0xEE: "GPT protective",
            0xDA: "Non-FS data", 0xDB: "CP/M", 0xFF: "XENIX bad track",
        }

        active_count = 0
        for i in range(4):
            entry_offset = PARTITION_TABLE_OFFSET + (i * 16)
            entry = mbr[entry_offset:entry_offset + 16]
            if len(entry) < 16:
                break

            status    = entry[0]
            part_type = entry[4]
            lba_start = struct.unpack_from("<I", entry, 8)[0]
            lba_size  = struct.unpack_from("<I", entry, 12)[0]

            if status == 0x80:
                active_count += 1

            if part_type in suspicious_types and lba_size > 0:
                self.findings.append({
                    "category": "Boot Sector",
                    "severity": "MEDIUM",
                    "description": f"Partition {i+1} has unusual type: {suspicious_types[part_type]}",
                    "detail": (
                        f"Type: 0x{part_type:02X}, "
                        f"LBA start: {lba_start}, Size: {lba_size} sectors"
                    ),
                })

        if active_count > 1:
            self.findings.append({
                "category": "Boot Sector",
                "severity": "HIGH",
                "description": f"Multiple active (bootable) partitions found: {active_count}",
                "detail": "Only one partition should be marked active. Rootkits sometimes create hidden bootable partitions.",
            })

    def _check_mbr_hash(self, mbr: bytes) -> None:
        """Record the MBR SHA-256 hash for audit trail."""
        mbr_hash = hashlib.sha256(mbr).hexdigest()
        logger.info(f"[BOOT] MBR SHA-256: {mbr_hash}")
        # In production, compare against a stored baseline hash
        self.findings.append({
            "category": "Boot Sector",
            "severity": "INFO",
            "description": "MBR hash recorded for baseline comparison.",
            "detail": f"SHA-256: {mbr_hash}",
        })

    def _check_vbr_linux(self) -> None:
        """
        Linux only: Read the VBR (first sector of the first partition)
        and check for VBR-level rootkit signatures (Rovnix, Gapz, etc.).
        """
        try:
            vbr_path = None
            for dev in ["/dev/sda1", "/dev/vda1", "/dev/nvme0n1p1"]:
                if os.path.exists(dev):
                    vbr_path = dev
                    break

            if not vbr_path:
                return

            with open(vbr_path, "rb") as f:
                vbr = f.read(MBR_SIZE)

            for rootkit_name, patterns in MBR_ROOTKIT_SIGNATURES.items():
                for pattern in patterns:
                    if pattern in vbr:
                        self.findings.append({
                            "category": "Boot Sector",
                            "severity": "CRITICAL",
                            "description": f"VBR rootkit signature: {rootkit_name}",
                            "detail": f"Detected in {vbr_path}",
                        })

        except (PermissionError, FileNotFoundError):
            pass
