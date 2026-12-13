# SENTINEL-X-ULTIMATE-V2.0.0
## Installation and Usage

SENTINEL X ULTIMATE is a Windows-only tool (Windows 10/11).

### 1. Install Python

1. Download Python 3.10 or newer from [python.org](https://www.python.org/downloads/).
2. During installation, check **"Add python.exe to PATH"**.
3. Verify the installation by opening a terminal and running:

   ```bash
   python --version
   ```

### 2. Get the code

Clone the repository or download the ZIP from GitHub:

```bash
git clone https://github.com/<your-username>/<your-repo>.git
cd <your-repo>
```

### 3. Install the dependencies

```bash
python -m pip install --upgrade psutil
```

Optional, for extra features:

```bash
python -m pip install --upgrade pefile yara-x
```

- **psutil** (required): reads running processes and network connections.
- **pefile** (optional): parses Windows PE files to inspect sections and imported APIs.
- **yara-x** (optional): enables YARA rule matching.

### 4. Run the tool

You can run the script from any Python editor (VS Code, PyCharm, IDLE, etc.) or from a terminal:

```bash
python sentinel_x.py
```

For best results, run the terminal as **Administrator**. Without it, some processes and network connections may not be visible.

#### Command-line options

| Option | Description | Default |
|---|---|---|
| `--scan-path PATH` | Folder or file to scan. Can be used multiple times. | Your Downloads folder (asked interactively) |
| `--interval SECONDS` | CPU sampling interval (0.2 to 10). | `2.0` |
| `--max-file-mb MB` | Skip files larger than this size. | `100` |
| `--yara FILE.yar` | Use a custom YARA rules file. | Built-in rules |
| `--no-prompt` | Report only. Never asks to stop processes or quarantine files. | Off |
| `--output DIR` | Folder where reports are saved. | `SENTINEL_X_Reports` |

Example:

```bash
python sentinel_x.py --scan-path "C:\Users\You\Downloads" --no-prompt
```

### What the tool shows

The tool runs in two stages:

1. **Live process scan:** It samples running processes and flags suspicious ones, for example a known cryptominer, a system process name running outside `System32`, or a connection to common mining or backdoor ports. For each flagged process it shows the PID, name, risk score (0 to 100), level (`HIGH` or `REVIEW`), and reasons. In interactive mode, you must type the PID to confirm before the process tree is stopped. Core Windows processes are protected and cannot be stopped.

2. **File scan:** It scans the selected folder and reports suspicious files based on:
   - Sensitive Windows API imports (process injection, keylogging, persistence, encryption)
   - Suspicious strings (ransom note phrases, shadow copy deletion commands)
   - High-entropy PE sections (possible packing or encryption)
   - YARA rule matches, if yara-x is installed

   Each flagged file shows its path, verdict (`HIGH`, `REVIEW`, or `CLEAN`), score, and indicators. In interactive mode, you are asked before a file is moved to quarantine.

### Where results are saved

All output goes to the folder set by `--output`, which defaults to `SENTINEL_X_Reports` in the directory where you run the script.

- `sentinel_report_YYYYMMDD_HHMMSS.json`: full machine-readable report, including Defender status, summary, process findings, file findings, and files that could not be scanned.
- `sentinel_report_YYYYMMDD_HHMMSS.html`: the same results in a readable dark-theme HTML page. Open it in any browser.
- `Quarantine/`: files you chose to quarantine. They are renamed to `<sha256 prefix>_<filename>.quarantined`. Quarantine never touches protected Windows system paths.

### Notes

- Nothing is stopped or moved without your confirmation, unless you use `--no-prompt`, which disables all actions.
- Files are only read as bytes. They are never executed.
- This tool is a helper, not a complete antivirus. Use it alongside Microsoft Defender and keep your system updated.
