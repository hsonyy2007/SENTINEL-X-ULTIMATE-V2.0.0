from __future__ import annotations

import argparse
import hashlib
import html
import json
import math
import os
import platform
import re
import shutil
import subprocess
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import psutil  # type: ignore[import-not-found,import-untyped]
except ImportError:
    raise SystemExit(
        "Missing required dependency 'psutil'. Install it with: "
        "python -m pip install --upgrade psutil"
    )

try:
    import pefile  # type: ignore[import-not-found,import-untyped]
except ImportError:
    pefile = None

try:
    import importlib

    yara_x = importlib.import_module("yara_x")
except ImportError:
    yara_x = None

APP = "SENTINEL X ULTIMATE (Windows)"
VERSION = "2.0.0"
REPARSE_POINT = 0x400
SYSTEM_ROOT = str(Path(os.environ.get("SystemRoot", r"C:\Windows")).resolve()).lower()
SYSTEM_DIRS = (SYSTEM_ROOT + "\\system32\\", SYSTEM_ROOT + "\\syswow64\\")
PS_EXE = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"

# عمليات النظام الحرجة: يُمنع إيقافها لحماية استقرار ويندوز
NEVER_STOP_PROCESSES = {
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe",
    "services.exe", "lsass.exe", "winlogon.exe", "dwm.exe", "explorer.exe",
}

MINER_NAMES = {
    "xmrig.exe", "xmrig", "minerd.exe", "cpuminer.exe", "ethminer.exe",
    "nbminer.exe", "t-rex.exe", "phoenixminer.exe", "lolminer.exe",
}
MINER_ARGS = ("stratum+tcp://", "stratum+ssl://", "stratum2+tcp://", "--donate-level")
SYSTEM_NAMES = {
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe",
    "services.exe", "wininit.exe", "smss.exe",
}
SUSPICIOUS_PORTS = {3333, 4444, 5555, 6666, 7777, 1337, 14444, 31337}

IMPORT_GROUPS = {
    "process_memory": {
        "OpenProcess", "VirtualAllocEx", "WriteProcessMemory",
        "ReadProcessMemory", "CreateRemoteThread", "QueueUserAPC",
    },
    "input_capture": {"GetAsyncKeyState", "SetWindowsHookExA", "SetWindowsHookExW"},
    "persistence": {"RegSetValueExA", "RegSetValueExW", "CreateServiceA", "CreateServiceW"},
    "crypto": {"CryptEncrypt", "CryptGenKey", "BCryptEncrypt"},
}

STRING_PATTERNS = {
    "ransom_note_terms": [
        rb"your files have been encrypted",
        rb"all your files are encrypted",
        rb"decrypt[_ -]?instructions",
        rb"\.onion",
    ],
    "recovery_disruption": [
        rb"vssadmin(?:\.exe)?\s+delete\s+shadows",
        rb"wbadmin(?:\.exe)?.{0,80}delete",
        rb"shadowcopy\s+delete",
        rb"recoveryenabled\s+no",
    ],
}

YARA_SOURCE = r"""
rule EICAR_Test_String {
    strings:
        $e = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $e
}
rule Suspicious_PowerShell_Encoded {
    strings:
        $p = "powershell" nocase
        $enc = /\s-enc(odedcommand)?[\s"']/ nocase
        $hidden = /-windowstyle\s+hidden/i
    condition:
        $p and 1 of ($enc, $hidden)
}
"""


def safe(fn, default=None):
    try:
        return fn()
    except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
        return default


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return round(max(0.0, -sum((v / n) * math.log2(v / n) for v in counts.values())), 4)


def compile_yara(custom: str | None):
    if yara_x is None:
        return None, "yara-x not installed"
    try:
        source_code = Path(custom).read_text(encoding="utf-8") if custom else YARA_SOURCE
        return yara_x.compile(source_code), None
    except Exception as exc:
        return None, str(exc)


def process_snapshot(interval: float):
    procs = list(psutil.process_iter())
    for p in procs:
        safe(lambda p=p: p.cpu_percent(None), 0)
    time.sleep(interval)
    rows = []
    for p in procs:
        with p.oneshot():
            create_time = safe(p.create_time)
            if create_time is None:
                continue
            cpu = safe(lambda: p.cpu_percent(None), 0) or 0
            exe_val = safe(p.exe, "") or ""
            cmd_val = safe(p.cmdline, []) or []
            rows.append({
                "pid": p.pid,
                "create_time": create_time,
                "name": safe(p.name, "") or "",
                "exe": exe_val,
                "cmdline": cmd_val,
                "username": safe(p.username, "") or "",
                "ppid": safe(p.ppid),
                "cpu": round(cpu, 1),
                "visibility": "complete" if (exe_val and cmd_val) else "partial",
            })

    ports = defaultdict(set)
    connections_complete = True
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.pid and c.raddr and c.status == psutil.CONN_ESTABLISHED:
                ports[c.pid].add(int(c.raddr.port))
    except psutil.AccessDenied:
        connections_complete = False

    return rows, ports, connections_complete


def assess_process(row: dict, remote_ports: set[int]) -> dict | None:
    name = row["name"].lower()
    exe = row["exe"].lower()
    cmd = " ".join(row["cmdline"]).lower()
    reasons, score = [], 0

    if name in MINER_NAMES:
        score += 65
        reasons.append("Process name matches a known cryptominer")
    if any(arg in cmd for arg in MINER_ARGS):
        score += 50
        reasons.append("Command line contains mining-pool parameters")
    matched_ports = sorted(remote_ports & SUSPICIOUS_PORTS)
    if matched_ports:
        score += 20
        reasons.append(f"Connected to suspicious remote port(s): {matched_ports}")
    if name in SYSTEM_NAMES and exe and not exe.startswith(SYSTEM_DIRS):
        score += 75
        reasons.append("Windows system process name running outside System32/SysWOW64")
    if row["cpu"] >= 85 and score > 0:
        score += 10
        reasons.append(f"Sustained high CPU usage ({row['cpu']}%)")

    if score == 0:
        return None

    return {
        **row,
        "remote_ports": sorted(remote_ports),
        "score": min(score, 100),
        "level": "HIGH" if score >= 60 else "REVIEW",
        "reasons": reasons,
        "protected": (name in NEVER_STOP_PROCESSES and (not exe or exe.startswith(SYSTEM_ROOT))),
        "action": "none",
    }


def still_same_process(f: dict) -> tuple[bool, str]:
    try:
        proc = psutil.Process(f["pid"])
        if abs(proc.create_time() - f["create_time"]) > 0.01:
            return False, "PID reused by another process; aborted for safety."
        current_exe = (safe(proc.exe, "") or "").lower()
        if f["exe"] and current_exe != f["exe"].lower():
            return False, "Executable path changed; aborted for safety."
        return True, ""
    except psutil.NoSuchProcess:
        return False, "Process already exited."
    except psutil.AccessDenied:
        return False, "Access denied (run PowerShell as Administrator)."


def stop_process_tree(f: dict) -> str:
    try:
        proc = psutil.Process(f["pid"])
        children = proc.children(recursive=True)
        for c in children + [proc]:
            safe(c.terminate)
        _, alive = psutil.wait_procs(children + [proc], timeout=5)
        for p in alive:
            safe(p.kill)
        return f"Stopped (including {len(children)} child process(es))"
    except psutil.NoSuchProcess:
        return "Already exited"
    except psutil.AccessDenied:
        return "Access denied (Administrator required)"


def safe_walk(root: Path, max_files: int, max_depth: int):
    files, errors, seen = [], [], set()
    stack = [(Path(root).resolve(), 0)]
    truncated = False
    while stack:
        current, depth = stack.pop()
        try:
            st = current.stat()
            ident = (st.st_dev, st.st_ino)
            if ident in seen:
                continue
            seen.add(ident)
            if getattr(st, "st_file_attributes", 0) & REPARSE_POINT:
                continue
            if depth > max_depth:
                errors.append({"path": str(current), "error": "Max directory depth reached"})
                continue
            with os.scandir(current) as entries:
                for e in entries:
                    try:
                        if e.is_symlink():
                            continue
                        est = e.stat(follow_symlinks=False)
                        if getattr(est, "st_file_attributes", 0) & REPARSE_POINT:
                            continue
                        if e.is_dir(follow_symlinks=False):
                            stack.append((Path(e.path), depth + 1))
                        elif e.is_file(follow_symlinks=False):
                            files.append(Path(e.path))
                            if len(files) >= max_files:
                                return files, errors, True
                    except OSError as exc:
                        errors.append({"path": e.path, "error": str(exc)})
        except OSError as exc:
            errors.append({"path": str(current), "error": str(exc)})
    return files, errors, truncated


def parse_pe(data: bytes) -> dict[str, Any]:
    result = {"is_pe": data[:2] == b"MZ", "status": "not_pe", "sections": [], "imports": []}
    if not result["is_pe"] or pefile is None:
        return result
    pe = None
    try:
        pe = pefile.PE(data=data, fast_load=False)
        result["status"] = "parsed"
        for s in pe.sections:
            raw = s.get_data()
            if len(raw) >= 4096:
                result["sections"].append({
                    "name": s.Name.rstrip(b"\0").decode("ascii", "replace"),
                    "entropy": entropy(raw),
                })
        names = set()
        for directory in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
            for entry in getattr(pe, directory, []):
                for item in entry.imports:
                    if item.name:
                        names.add(item.name.decode("ascii", "replace"))
        result["imports"] = sorted(names)
    except Exception:
        result["status"] = "parse_error"
    finally:
        if pe is not None:
            try:
                pe.close()
            except Exception:
                pass
    return result


def scan_file(path: Path, max_mb: int, rules) -> dict[str, Any]:
    out: dict[str, Any] = {"path": str(path), "status": "error", "score": 0, "indicators": [], "action": "none"}
    try:
        if path.is_symlink():
            raise ValueError("Symlink skipped")
        size = path.stat().st_size
        if size <= 0:
            out["status"], out["error"] = "skipped", "Empty file"
            return out
        if size > max_mb * 1024 * 1024:
            out["status"], out["error"] = "skipped", f"Larger than {max_mb} MB limit"
            return out

        data = path.read_bytes()
        out["sha256"] = hashlib.sha256(data).hexdigest()
        pe = parse_pe(data)
        score = 0  

        imports = set(pe["imports"])
        for group, apis in IMPORT_GROUPS.items():
            hits = sorted(imports & apis)
            if len(hits) >= 2:
                score += 20
                out["indicators"].append(f"Sensitive Win32 APIs ({group}): {', '.join(hits)}")

        for category, patterns in STRING_PATTERNS.items():
            matched = []
            for pat in patterns:
                m = re.search(pat, data, re.IGNORECASE)
                if m:
                    matched.append(m.group(0)[:80].decode("ascii", "replace"))
            if matched:
                score += 35
                out["indicators"].append(f"Suspicious strings ({category}): {', '.join(matched)}")

        high_ent = [s["name"] for s in pe["sections"] if s["entropy"] >= 7.2]
        if high_ent:
            score += 15
            out["indicators"].append(f"High entropy PE section(s): {', '.join(high_ent)}")

        if rules:
            try:
                scan_res = rules.scan(data)
                if scan_res.matching_rules:
                    score += 75
                    matched_names = ", ".join(r.identifier for r in scan_res.matching_rules)
                    out["indicators"].append(f"YARA Rule Match: {matched_names}")
            except Exception as exc:
                out["yara_error"] = str(exc)

        score = min(score, 100)
        out["score"] = score
        out["status"] = "scanned"
        out["verdict"] = "HIGH" if score >= 60 else ("REVIEW" if out["indicators"] else "CLEAN")
    except Exception as exc:
        out["error"] = str(exc)
    return out


def quarantine_file(item: dict, quarantine_dir: Path) -> str:
    src = Path(item["path"])
    if not src.exists():
        return "File already removed"
    if str(src.resolve()).lower().startswith(SYSTEM_ROOT):
        return "Skipped: Protected Windows system path"

    quarantine_dir.mkdir(parents=True, exist_ok=True)
    dest = quarantine_dir / f"{item['sha256'][:12]}_{src.name}.quarantined"
    try:
        shutil.move(str(src), str(dest))
        return f"Quarantined -> {dest}"
    except Exception as exc:
        return f"Failed: {exc}"


def defender_status() -> dict:
    if not PS_EXE.is_file():
        return {"status": "unavailable"}
    cmd = (
        "try { Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,"
        "@{n='SignatureUpdated';e={$_.AntivirusSignatureLastUpdated.ToString('o')}} | "
        "ConvertTo-Json -Compress } catch { exit 1 }"
    )
    
    try:
        p = subprocess.run(
            [str(PS_EXE), "-NoProfile", "-NonInteractive", "-Command", cmd],
            capture_output=True, text=True, timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if p.returncode == 0 and p.stdout.strip():
            return {"status": "ok", "data": json.loads(p.stdout.strip())}
    except Exception:
        pass
    return {"status": "unavailable"}


def html_report(report: dict) -> str:
    pr = "".join(
        f"<tr><td>{x['pid']}</td><td>{html.escape(x['name'])}</td><td>{x['score']}</td>"
        f"<td>{html.escape(x['action'])}</td><td>{html.escape('; '.join(x['reasons']))}</td></tr>"
        for x in report["process_findings"]
    )
    fr = "".join(
        f"<tr><td>{html.escape(x['path'])}</td><td>{html.escape(x.get('verdict', 'ERR'))}</td>"
        f"<td>{x.get('score', 0)}</td><td>{html.escape(x.get('action', 'none'))}</td>"
        f"<td>{html.escape('; '.join(x.get('indicators', [])))}</td></tr>"
        for x in report["file_findings"]
    )
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>SENTINEL X ULTIMATE</title>"
        "<style>body{font:14px Segoe UI,Arial;margin:2rem;background:#0f172a;color:#e2e8f0}"
        "table{border-collapse:collapse;width:100%;background:#1e293b;margin-bottom:2rem}"
        "td,th{border:1px solid #334155;padding:8px;text-align:left}th{background:#0284c7;color:#fff}"
        "pre{background:#1e293b;padding:1rem;border-radius:6px}</style></head><body>"
        f"<h1>{APP} v{VERSION}</h1><p>Generated: {html.escape(report['generated_at'])}</p>"
        f"<h2>Summary</h2><pre>{html.escape(json.dumps(report['summary'], indent=2))}</pre>"
        "<h2>Process Findings</h2><table><tr><th>PID</th><th>Name</th><th>Score</th><th>Action</th><th>Reasons</th></tr>"
        f"{pr or '<tr><td colspan=5>No suspicious processes detected.</td></tr>'}</table>"
        "<h2>File Findings</h2><table><tr><th>Path</th><th>Verdict</th><th>Score</th><th>Action</th><th>Indicators</th></tr>"
        f"{fr or '<tr><td colspan=5>No suspicious files detected.</td></tr>'}</table></body></html>"
    )


def main() -> int:
    if platform.system() != "Windows":
        print("[!] This tool is built specifically for Windows 10/11.")
        return 1

    ap = argparse.ArgumentParser(description=f"{APP} {VERSION}")
    ap.add_argument("--scan-path", action="append", default=[], help="Folder or file path to scan")
    ap.add_argument("--interval", type=float, default=2.0, help="CPU sampling interval (1-10s)")
    ap.add_argument("--max-file-mb", type=int, default=100)
    ap.add_argument("--yara", default=None, help="Optional custom .yar rules file")
    ap.add_argument("--no-prompt", action="store_true", help="Report only; never prompt for stop/quarantine")
    ap.add_argument("--output", default="SENTINEL_X_Reports")
    args = ap.parse_args()
    if not 0.2 <= args.interval <= 10:
        print("[!] --interval must be between 0.2 and 10s; falling back to 2.0")
        args.interval = 2.0

    print("=" * 60)
    print(f"  {APP} v{VERSION}")
    print("  Interactive Mode: Nothing is stopped/moved without confirmation.")
    print("=" * 60)

    # 1. فحص العمليات الحية
    print(f"\n[1/2] Sampling live Windows processes ({args.interval}s)...")
    rows, ports, conns_ok = process_snapshot(args.interval)
    if not conns_ok:
        print("[!] Tip: Run PowerShell as Administrator for full network & system visibility.")

    proc_findings = []
    for r in rows:
        res = assess_process(r, ports.get(r["pid"], set()))
        if res:
            proc_findings.append(res)
    proc_findings.sort(key=lambda x: x["score"], reverse=True)

    if not proc_findings:
        print("[+] Clean: No suspicious running processes found.")
    else:
        print(f"[!] Found {len(proc_findings)} process(es) requiring review:")
        for f in proc_findings:
            print(f"\n  -> PID {f['pid']} | {f['name']} | Score: {f['score']}/100 [{f['level']}]")
            print(f"     Path: {f['exe'] or 'Access Denied'}")
            for reason in f["reasons"]:
                print(f"     * {reason}")

            if f["protected"]:
                print("     [Protected core Windows process - cannot be stopped]")
                f["action"] = "protected_skipped"
                continue

            if not args.no_prompt:
                ans = input("     Stop this process tree? [y/N]: ").strip().lower()
                if ans == "y":
                    confirm_pid = input(f"     Type PID ({f['pid']}) to confirm: ").strip()
                    if confirm_pid == str(f["pid"]):
                        ok, msg = still_same_process(f)
                        f["action"] = stop_process_tree(f) if ok else msg
                        print(f"     Result: {f['action']}")
                    else:
                        print("     Skipped: PID did not match, nothing was stopped.")

    # 2. فحص الملفات الساكنة
    scan_paths = args.scan_path
    if not scan_paths and not args.no_prompt:
        default_dl = Path(os.environ.get("USERPROFILE", "")) / "Downloads"
        user_input = input(f"\n[2/2] Enter folder path to scan (Press Enter for '{default_dl}'): ").strip().strip('"')
        scan_paths = [user_input] if user_input else ([str(default_dl)] if default_dl.exists() else [])

    rules, yara_err = compile_yara(args.yara)
    if yara_err:
        print(f"[!] Warning: YARA rules disabled ({yara_err})")

    all_file_results, flagged_files, unreadable = [], [], []

    for raw in scan_paths:
        target = Path(os.path.expandvars(os.path.expanduser(raw)))
        if not target.exists():
            print(f"[!] Path not found: {target}")
            continue
        paths = [target] if target.is_file() else safe_walk(target, 10000, 32)[0]
        print(f"[*] Scanning {len(paths)} file(s) in: {target} ...")
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda p: scan_file(p, args.max_file_mb, rules), paths))
            all_file_results.extend(results)
            flagged_files.extend([x for x in results if x.get("verdict") in ("HIGH", "REVIEW")])
            unreadable.extend([x for x in results if x.get("status") != "scanned"])

    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)

    if flagged_files:
        print(f"\n[!] Found {len(flagged_files)} suspicious file(s):")
        for item in flagged_files:
            print(f"\n  -> File: {item['path']} | Score: {item['score']}/100 [{item['verdict']}]")
            for ind in item["indicators"]:
                print(f"     * {ind}")
            if not args.no_prompt:
                ans = input("     Move this file to Quarantine folder? [y/N]: ").strip().lower()
                if ans == "y":
                    item["action"] = quarantine_file(item, out_dir / "Quarantine")
                    print(f"     Result: {item['action']}")
    elif scan_paths:
        print("[+] Clean: No suspicious files detected in scanned path(s).")

    if unreadable:
        print(f"[!] {len(unreadable)} file(s) were NOT scanned (locked, oversized, empty, or access denied):")
        for item in unreadable[:10]:
            print(f"     - {item['path']}: {item.get('error', 'unknown error')}")
        if len(unreadable) > 10:
            print(f"     ... and {len(unreadable) - 10} more (see JSON report)")

    # حفظ التقارير
    report = {
        "product": APP,
        "version": VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "host": platform.node(),
        "defender": defender_status(),
        "summary": {
            "processes_checked": len(rows),
            "processes_flagged": len(proc_findings),
            "files_scanned": sum(1 for x in all_file_results if x.get("status") == "scanned"),
            "files_not_scanned": len(unreadable),
            "files_flagged": len(flagged_files),
        },
        "process_findings": proc_findings,
        "file_findings": flagged_files,
        "file_errors": unreadable,
    }

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    jp = out_dir / f"sentinel_report_{stamp}.json"
    hp = out_dir / f"sentinel_report_{stamp}.html"
    jp.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    hp.write_text(html_report(report), encoding="utf-8")

    print("\n" + "=" * 60)
    print(f"[+] HTML Report saved: {hp.resolve()}")
    print(f"[+] JSON Report saved: {jp.resolve()}")
    print("=" * 60)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())