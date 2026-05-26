#!/usr/bin/env python3
"""
CVE-2026-48172 — LiteSpeed cPanel Plugin Privilege Escalation
Defensive Detection & Triage Script

PURPOSE:
    This script helps server administrators determine whether their server
    was targeted or compromised by CVE-2026-48172. It does NOT exploit
    anything — it only reads logs, checks versions, and reports findings.

USAGE:
    sudo python3 cve_2026_48172_check.py
    sudo python3 cve_2026_48172_check.py --json          # JSON output
    sudo python3 cve_2026_48172_check.py --output report.txt

REQUIREMENTS:
    - Must be run as root (log access)
    - Python 3.6+
    - No external dependencies

Author: for defensive use only
"""

import os
import re
import sys
import json
import glob
import argparse
import subprocess
from datetime import datetime
from pathlib import Path


# ─── ANSI colors ──────────────────────────────────────────────────────────────

class C:
    RED    = "\033[91m"
    YELLOW = "\033[93m"
    GREEN  = "\033[92m"
    CYAN   = "\033[96m"
    BOLD   = "\033[1m"
    RESET  = "\033[0m"

def no_color():
    for attr in vars(C):
        if not attr.startswith("_"):
            setattr(C, attr, "")


# ─── Constants ────────────────────────────────────────────────────────────────

CVE_ID          = "CVE-2026-48172"
CVSS            = "10.0"
PATCHED_CPANEL  = (2, 4, 7)
PATCHED_WHM     = (5, 3, 1, 0)

IOC_PATTERN     = re.compile(r"cpanel_jsonapi_func=redisAble", re.IGNORECASE)

LOG_PATHS = [
    "/var/cpanel/logs",
    "/usr/local/cpanel/logs",
]

PLUGIN_VERSION_PATHS = [
    "/usr/local/lsws/cpanel/version",
    "/usr/local/lsws/whm/version",
    "/var/cpanel/easy/apache/profile/litespeed_version",
]

PERSISTENCE_CHECKS = {
    "root_crontab"    : "/var/spool/cron/root",
    "cron_d"          : "/etc/cron.d/",
    "authorized_keys" : "/root/.ssh/authorized_keys",
    "passwd_shadow"   : "/etc/passwd",
}

SAFE_SHELLS = {"/bin/bash", "/bin/sh", "/usr/bin/bash", "/usr/bin/sh",
               "/bin/zsh", "/usr/bin/zsh", "/bin/fish", "/usr/bin/fish"}


# ─── Helpers ──────────────────────────────────────────────────────────────────

def banner():
    print(f"""
{C.BOLD}{C.CYAN}╔══════════════════════════════════════════════════════════╗
║   {CVE_ID} — Detection & Triage Script          ║
║   LiteSpeed cPanel Plugin — Privilege Escalation (CVSS {CVSS})  ║
║   For defensive / incident-response use only             ║
╚══════════════════════════════════════════════════════════╝{C.RESET}
""")


def section(title: str):
    print(f"\n{C.BOLD}{C.CYAN}{'─'*60}{C.RESET}")
    print(f"{C.BOLD}  {title}{C.RESET}")
    print(f"{C.CYAN}{'─'*60}{C.RESET}")


def ok(msg):    print(f"  {C.GREEN}[✔]{C.RESET} {msg}")
def warn(msg):  print(f"  {C.YELLOW}[!]{C.RESET} {msg}")
def bad(msg):   print(f"  {C.RED}[✘]{C.RESET} {msg}")
def info(msg):  print(f"  {C.CYAN}[i]{C.RESET} {msg}")


def run(cmd: list[str]) -> tuple[int, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return r.returncode, r.stdout.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return -1, ""


def parse_version(s: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", s)
    return tuple(int(p) for p in parts) if parts else ()


# ─── Checks ───────────────────────────────────────────────────────────────────

def check_root() -> bool:
    if os.geteuid() != 0:
        print(f"{C.RED}[ERROR]{C.RESET} This script must be run as root.")
        print("       sudo python3 cve_2026_48172_check.py")
        return False
    return True


def check_cpanel_present() -> bool:
    section("1 — Environment Check")
    if Path("/usr/local/cpanel/cpanel").exists():
        ok("cPanel installation detected")
        _, ver = run(["/usr/local/cpanel/cpanel", "-V"])
        if ver:
            info(f"cPanel version: {ver}")
        return True
    else:
        warn("cPanel not detected on this system — checks may not apply")
        return False


def check_plugin_version() -> dict:
    section("2 — Plugin Version Check")
    results = {}

    for path in PLUGIN_VERSION_PATHS:
        p = Path(path)
        if p.exists():
            try:
                raw = p.read_text().strip()
                ver = parse_version(raw)
                results[path] = {"raw": raw, "parsed": ver}
                info(f"Found version file: {path} → {raw}")
            except Exception:
                pass

    # Try lscmctl
    _, out = run(["/usr/local/lsws/admin/misc/lscmctl", "version"])
    if out:
        info(f"lscmctl version output:\n{out}")
        for line in out.splitlines():
            if "cpanel" in line.lower():
                ver = parse_version(line)
                if ver:
                    results["lscmctl_cpanel"] = {"raw": line, "parsed": ver}
            if "whm" in line.lower():
                ver = parse_version(line)
                if ver:
                    results["lscmctl_whm"] = {"raw": line, "parsed": ver}

    # Evaluate
    found_any = False
    vulnerable = False
    for key, val in results.items():
        ver = val["parsed"]
        if not ver:
            continue
        found_any = True
        if "whm" in key.lower():
            if ver < PATCHED_WHM:
                bad(f"WHM plugin {val['raw']} is VULNERABLE (patched: {'.'.join(map(str, PATCHED_WHM))})")
                vulnerable = True
            else:
                ok(f"WHM plugin {val['raw']} appears patched")
        else:
            if ver < PATCHED_CPANEL:
                bad(f"cPanel plugin {val['raw']} is VULNERABLE (patched: {'.'.join(map(str, PATCHED_CPANEL))})")
                vulnerable = True
            else:
                ok(f"cPanel plugin {val['raw']} appears patched")

    if not found_any:
        warn("Could not determine plugin version — check manually")

    return {"vulnerable": vulnerable, "versions": results}


def scan_logs() -> list[dict]:
    section("3 — IOC Log Scan  (cpanel_jsonapi_func=redisAble)")
    hits = []

    log_files = []
    for base in LOG_PATHS:
        if Path(base).exists():
            log_files += glob.glob(f"{base}/**/*", recursive=True)
            log_files += glob.glob(f"{base}/*")

    log_files = [f for f in log_files if Path(f).is_file()]

    if not log_files:
        warn("No cPanel log files found")
        return hits

    info(f"Scanning {len(log_files)} log file(s)...")

    for log_file in log_files:
        try:
            with open(log_file, "r", errors="replace") as fh:
                for lineno, line in enumerate(fh, 1):
                    if IOC_PATTERN.search(line):
                        hit = {
                            "file"   : log_file,
                            "line"   : lineno,
                            "content": line.strip(),
                        }
                        hits.append(hit)
                        bad(f"HIT in {log_file}:{lineno}")
                        print(f"      {C.RED}{line.strip()[:120]}{C.RESET}")
        except PermissionError:
            warn(f"Permission denied: {log_file}")
        except Exception as e:
            warn(f"Could not read {log_file}: {e}")

    if not hits:
        ok("No exploitation IOCs found in logs")
    else:
        bad(f"{len(hits)} potential exploitation attempt(s) detected!")

    return hits


def check_persistence() -> dict:
    section("4 — Persistence / Backdoor Indicators")
    findings = {}

    # New accounts with shell access created recently
    suspicious_users = []
    try:
        with open("/etc/passwd") as fh:
            for line in fh:
                parts = line.strip().split(":")
                if len(parts) < 7:
                    continue
                username, _, uid, gid, _, home, shell = parts
                # Non-standard UID 0 accounts
                if uid == "0" and username != "root":
                    suspicious_users.append(f"UID-0 account: {username}")
                    bad(f"Non-root UID 0 account found: {username}")
                # Shell accounts with unusual UIDs
                if shell in SAFE_SHELLS and int(uid or 0) > 1000:
                    pass  # normal user, skip
    except Exception as e:
        warn(f"Could not read /etc/passwd: {e}")
    findings["suspicious_users"] = suspicious_users

    # root authorized_keys
    ak_path = Path("/root/.ssh/authorized_keys")
    if ak_path.exists():
        try:
            keys = [l.strip() for l in ak_path.read_text().splitlines()
                    if l.strip() and not l.startswith("#")]
            if keys:
                warn(f"root authorized_keys contains {len(keys)} key(s) — review manually:")
                for k in keys:
                    info(f"  {k[:80]}...")
            else:
                ok("root authorized_keys is empty")
            findings["root_ssh_keys"] = len(keys)
        except Exception as e:
            warn(f"Could not read authorized_keys: {e}")
    else:
        ok("No root authorized_keys file found")
        findings["root_ssh_keys"] = 0

    # Cron jobs
    cron_suspicious = []
    cron_paths = ["/var/spool/cron/root", "/etc/cron.d/", "/etc/crontab"]
    for cp in cron_paths:
        p = Path(cp)
        files = [p] if p.is_file() else list(p.glob("*")) if p.is_dir() else []
        for f in files:
            try:
                content = f.read_text(errors="replace")
                # Look for wget/curl/base64/nc in cron jobs — common backdoor indicators
                suspicious_patterns = re.findall(
                    r".*(wget|curl|base64|nc |ncat|/tmp/|bash -i|python -c|perl -e).*",
                    content, re.IGNORECASE
                )
                if suspicious_patterns:
                    for match in suspicious_patterns:
                        cron_suspicious.append(f"{f}: {match}")
                        bad(f"Suspicious cron entry in {f}: {match[:100]}")
            except Exception:
                pass

    if not cron_suspicious:
        ok("No obviously suspicious cron jobs found")
    findings["suspicious_cron"] = cron_suspicious

    # Recently modified files in sensitive locations
    section_title = "Recently modified files in /etc /root /tmp (last 24h)"
    info(section_title)
    _, recent = run(["find", "/etc", "/root", "/tmp", "-mtime", "-1",
                     "-type", "f", "-not", "-path", "*/proc/*"])
    if recent:
        for f in recent.splitlines()[:20]:
            warn(f"Recently modified: {f}")
        if len(recent.splitlines()) > 20:
            warn(f"... and {len(recent.splitlines()) - 20} more")
    else:
        ok("No recently modified sensitive files found")
    findings["recently_modified"] = recent.splitlines() if recent else []

    return findings


def check_litespeed_running() -> bool:
    section("5 — LiteSpeed Process Check")
    _, out = run(["pgrep", "-a", "lshttpd"])
    if out:
        warn(f"LiteSpeed is running:\n  {out[:200]}")
        return True
    else:
        ok("LiteSpeed does not appear to be running")
        return False


# ─── Reporting ────────────────────────────────────────────────────────────────

def print_summary(log_hits, version_result, persistence):
    section("SUMMARY & RECOMMENDED ACTIONS")

    compromised_indicators = 0
    if log_hits:
        compromised_indicators += len(log_hits)
    if version_result.get("vulnerable"):
        compromised_indicators += 1
    if persistence.get("suspicious_users"):
        compromised_indicators += len(persistence["suspicious_users"])
    if persistence.get("suspicious_cron"):
        compromised_indicators += len(persistence["suspicious_cron"])

    if log_hits:
        print(f"\n{C.RED}{C.BOLD}  ⚠  EXPLOITATION ATTEMPTS DETECTED IN LOGS{C.RESET}")
        print(f"{C.RED}  Treat this host as COMPROMISED.{C.RESET}\n")
        print("  Immediate steps:")
        print("   1. Take a forensic snapshot before making changes")
        print("   2. Isolate the server from the network if possible")
        print("   3. Rotate ALL credentials: root, SSH keys, cPanel, databases")
        print("   4. Audit /etc/passwd for new accounts (especially UID 0)")
        print("   5. Check /root/.ssh/authorized_keys for unknown keys")
        print("   6. Review all cron jobs: crontab -l && ls /etc/cron.d/")
        print("   7. Notify affected tenants — their data may be exposed")
        print("   8. Rebuild from a known-good snapshot if available")
    elif version_result.get("vulnerable"):
        print(f"\n{C.YELLOW}{C.BOLD}  ⚠  VULNERABLE VERSION INSTALLED — patch immediately{C.RESET}\n")
        print("  No exploitation evidence found in logs, but the server is at risk.")
        print("  Run:  /scripts/upcp --force")
    else:
        print(f"\n{C.GREEN}{C.BOLD}  ✔  No exploitation indicators found{C.RESET}\n")
        print("  Ensure plugin is on v2.4.7+ and monitor logs regularly.")

    print(f"\n  Patch commands:")
    print(f"  {C.CYAN}# Full cPanel update (recommended){C.RESET}")
    print(f"  /scripts/upcp --force\n")
    print(f"  {C.CYAN}# Emergency: remove plugin without upgrading{C.RESET}")
    print(f"  /usr/local/lsws/admin/misc/lscmctl cpanelplugin --uninstall\n")
    print(f"  Reference: https://blog.litespeedtech.com/2026/05/21/security-update-for-litespeed-cpanel-plugin/")


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description=f"Defensive detection script for {CVE_ID}"
    )
    parser.add_argument("--json",   action="store_true", help="Output results as JSON")
    parser.add_argument("--output", metavar="FILE",      help="Save report to file")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    args = parser.parse_args()

    if args.no_color:
        no_color()

    if not check_root():
        sys.exit(1)

    banner()
    info(f"Scan started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    info(f"Hostname: {os.uname().nodename}")

    cpanel_present = check_cpanel_present()
    version_result = check_plugin_version()
    log_hits       = scan_logs()
    persistence    = check_persistence()
    ls_running     = check_litespeed_running()

    print_summary(log_hits, version_result, persistence)

    # JSON output
    report = {
        "cve"            : CVE_ID,
        "scan_time"      : datetime.now().isoformat(),
        "hostname"       : os.uname().nodename,
        "cpanel_present" : cpanel_present,
        "plugin_versions": version_result,
        "log_hits"       : log_hits,
        "persistence"    : persistence,
        "litespeed_running": ls_running,
        "verdict"        : (
            "COMPROMISED"  if log_hits else
            "VULNERABLE"   if version_result.get("vulnerable") else
            "LIKELY_SAFE"
        )
    }

    if args.json:
        print(json.dumps(report, indent=2))

    if args.output:
        with open(args.output, "w") as fh:
            fh.write(f"CVE-2026-48172 Detection Report\n")
            fh.write(f"Generated: {report['scan_time']}\n")
            fh.write(f"Host: {report['hostname']}\n")
            fh.write(f"Verdict: {report['verdict']}\n\n")
            fh.write(f"Log hits: {len(log_hits)}\n")
            for h in log_hits:
                fh.write(f"  {h['file']}:{h['line']} — {h['content'][:120]}\n")
            fh.write(json.dumps(report, indent=2))
        ok(f"Report saved to {args.output}")


if __name__ == "__main__":
    main()
