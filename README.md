# rootkit-scanner

Kernel-level rootkit and malware detection tool for Linux and Windows. Produces a self-contained HTML dashboard on completion.

---

## What it scans

| Module | What it checks |
|---|---|
| **Boot Sector** | MBR/VBR byte signatures vs known rootkit patterns (TDL4, Necurs, Mebroot, Rovnix, Gapz, Pitou), partition table anomalies, MBR hash baseline |
| **Kernel** | Loaded kernel modules vs rootkit names, zero-size modules, hidden processes (ps vs /proc), LD_PRELOAD hijacking, syscall hook indicators, Windows drivers vs known-bad list, SSDT registry markers, suspicious autorun entries |
| **Log Analysis** | 19 malware pattern signatures across syslog, auth.log, kern.log, audit.log (Linux) and System/Security/Application event logs (Windows) |

---

## Requirements

- **Python 3.11+**
- **Linux:** Run as `root`
- **Windows:** Run as `Administrator`

```bash
pip install -r requirements.txt
```

Windows only — installs `pywin32` and `wmi` for driver enumeration. No external dependencies on Linux (uses stdlib only).

---

## Usage

```bash
# Full scan (all 3 modules) — opens dashboard in browser automatically
sudo python scanner.py                        # Linux
python scanner.py                             # Windows (run as Admin)

# Individual modules
sudo python scanner.py --boot-only
sudo python scanner.py --kernel-only
sudo python scanner.py --logs-only

# Custom output path
sudo python scanner.py --output /tmp/report.html

# Suppress auto-open browser
sudo python scanner.py --no-browser
```

---

## Output

- **`report/dashboard.html`** — self-contained HTML dashboard, opens automatically
- **`scanner.log`** — full scan log with timestamps

### Dashboard sections
- **Risk score** (0–100, weighted: Critical ×25, High ×10, Medium ×3)
- **Stat cards** — Critical / High / Medium / Info counts
- **Charts** — severity donut, category bar chart
- **Findings table** — filterable by severity, full detail per finding

---

## Project Structure

```
rootkit-scanner/
├── scanner.py                  # Entry point
├── requirements.txt
├── core/
│   ├── bootsector_analyzer.py  # MBR/VBR raw disk analysis
│   ├── kernel_analyzer.py      # Kernel module, process, driver checks
│   └── log_analyzer.py         # System log pattern matching
├── detectors/
│   └── signatures.py           # All signatures and regex patterns
└── report/
    └── report_generator.py     # Self-contained HTML dashboard generator
```

---

## Detection Coverage

### Boot Sector Rootkits
TDL4/Alureon, Necurs, Mebroot/Sinowal, Rovnix, Gapz, Pitou

### Linux Kernel Rootkits
Reptile, Diamorphine, Adore-ng, Azazel, Knark, SucKIT, Kbeast, Phalanx2, Vlany, and 6 others

### Windows Kernel Rootkits
TDSS family, BlackEnergy, Turla/Snake, ZeroAccess/Sirefef, Necurs driver

### Log Patterns (19 signatures)
Reverse shells (bash, Python, netcat), encoded PowerShell, cron/systemd persistence, LSASS access, credential file access, port scanning, DNS tunnelling, C2 beacons, SUID abuse, LD_PRELOAD hijacking, kernel module loading, binary replacement

---

## Limitations

- MBR analysis requires raw disk read access (root/Administrator)
- Direct SSDT memory comparison requires a signed kernel driver (not included) — registry-based heuristics used instead
- Log analysis is pattern-based, not behavioural — reduce false positives by reviewing findings in context
- Does not modify, quarantine, or remediate — detection and reporting only
