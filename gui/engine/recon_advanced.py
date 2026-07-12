"""Advanced OSINT / recon helpers (split from advanced.py)."""
from gui.engine._core import *  # noqa: F401,F403


# ---------------------------------------------------------------------------
# Wayback Machine — list snapshots of a domain
# ---------------------------------------------------------------------------
def wayback_urls(domain: str, limit: int, log: Logger) -> list[str]:
    """Query the Internet Archive CDX API for historical URLs of a domain."""
    import requests
    log(f"[*] Querying Wayback CDX for {domain}", "cyan")
    api = (f"http://web.archive.org/cdx/search/cdx?url={domain}/*"
           f"&output=json&fl=original&collapse=urlkey&limit={limit}")
    try:
        resp = requests.get(api, timeout=30,
                            headers={"User-Agent": random_ua()})
    except requests.RequestException as exc:
        log(f"[-] {exc}", "err"); return []
    if resp.status_code != 200:
        log(f"[-] Wayback returned HTTP {resp.status_code}", "err")
        return []
    try:
        data = resp.json()
    except ValueError:
        log("[-] Non-JSON response", "err"); return []
    # First row is the column header
    urls = [row[0] for row in data[1:]] if data else []
    interesting = [u for u in urls
                   if any(s in u.lower()
                          for s in (".env", ".bak", ".git", "config", "admin",
                                    "backup", "secret", "key", "/api/", ".sql",
                                    ".log", "dump"))]
    for u in urls[:30]:
        log(f"  {u}", "info")
    if len(urls) > 30:
        log(f"  ... +{len(urls) - 30} more", "muted")
    if interesting:
        log(f"[+] {len(interesting)} potentially interesting URL(s):", "ok")
        for u in interesting[:25]:
            log(f"    ★ {u}", "accent")
    log(f"[*] Total: {len(urls)} unique URLs", "cyan")
    return urls


# ---------------------------------------------------------------------------
# 25. GitHub Dorking
# ---------------------------------------------------------------------------
GITHUB_DORKS = [
    '"{domain}" password',
    '"{domain}" secret',
    '"{domain}" api_key',
    '"{domain}" apikey',
    '"{domain}" token',
    '"{domain}" AWS_SECRET_ACCESS_KEY',
    '"{domain}" private_key',
    '"{domain}" BEGIN RSA PRIVATE KEY',
    '"{domain}" jdbc:',
    '"{domain}" smtp',
]


def github_dorking(domain: str, log: Logger) -> list[dict]:
    """Search GitHub for leaked secrets related to a domain."""
    import requests
    log(f"[*] GitHub dorking for: {domain}", "cyan")
    findings: list[dict] = []

    sess = requests.Session()
    sess.headers.update({"User-Agent": random_ua(),
                         "Accept": "application/vnd.github.v3+json"})

    for dork_template in GITHUB_DORKS:
        if _should_stop():
            break
        query = dork_template.format(domain=domain)
        try:
            resp = sess.get(
                "https://api.github.com/search/code",
                params={"q": query, "per_page": 5},
                timeout=15)
        except requests.RequestException as exc:
            log(f"  [-] {exc}", "muted")
            continue

        if resp.status_code == 403:
            log("[!] GitHub rate limit reached — try again later or use a token", "warn")
            break
        if resp.status_code != 200:
            continue

        data = resp.json()
        total = data.get("total_count", 0)
        if total > 0:
            log(f"[+] '{query[:50]}' → {total} result(s)", "err")
            for item in data.get("items", [])[:3]:
                repo = item.get("repository", {}).get("full_name", "")
                path = item.get("path", "")
                findings.append({"query": query, "repo": repo, "path": path,
                                 "url": item.get("html_url", "")})
                log(f"    {repo}/{path}", "info")
        time.sleep(2)  # Respect rate limits

    log(f"[*] {len(findings)} potential leak(s) found", "warn" if findings else "ok")
    sess.close()
    return findings


# ---------------------------------------------------------------------------
# 26. Paste Site Monitor
# ---------------------------------------------------------------------------
def paste_monitor(domain: str, log: Logger) -> list[dict]:
    """Check paste sites for leaked data related to a domain."""
    import requests
    log(f"[*] Paste site monitoring for: {domain}", "cyan")
    findings: list[dict] = []
    sess = requests.Session()
    sess.headers.update({"User-Agent": random_ua()})

    # Search via Google dorking (paste sites)
    paste_dorks = [
        f"site:pastebin.com \"{domain}\"",
        f"site:paste.ee \"{domain}\"",
        f"site:ghostbin.com \"{domain}\"",
        f"site:hastebin.com \"{domain}\"",
        f"site:dpaste.org \"{domain}\"",
    ]

    # Check Pastebin scraping API (if available)
    try:
        resp = sess.get(
            f"https://psbdmp.ws/api/v3/search/{domain}",
            timeout=15)
        if resp.status_code == 200:
            try:
                data = resp.json()
                if isinstance(data, list) and data:
                    log(f"[+] Found {len(data)} paste(s) mentioning {domain}", "err")
                    for paste in data[:10]:
                        paste_id = paste.get("id", "")
                        paste_time = paste.get("time", "")
                        findings.append({"source": "psbdmp", "id": paste_id,
                                         "time": paste_time,
                                         "url": f"https://pastebin.com/{paste_id}"})
                        log(f"    {paste_time} — pastebin.com/{paste_id}", "info")
            except ValueError:
                pass
    except requests.RequestException:
        log("  psbdmp.ws not reachable", "muted")

    # Additional: IntelX (if no key, just report the search URL)
    intelx_url = f"https://intelx.io/?s={domain}"
    log(f"  Manual search: {intelx_url}", "info")

    log(f"[*] {len(findings)} paste(s) found", "warn" if findings else "ok")
    sess.close()
    return findings


# ---------------------------------------------------------------------------
# 27. Domain Reputation Check
# ---------------------------------------------------------------------------
def domain_reputation(target: str, log: Logger) -> dict:
    """Aggregate reputation data from multiple sources."""
    import requests
    log(f"[*] Domain/IP reputation check: {target}", "cyan")
    results: dict = {"target": target, "sources": {}}
    sess = requests.Session()
    sess.headers.update({"User-Agent": random_ua()})

    # AbuseIPDB (no key = limited)
    try:
        resp = sess.get("https://api.abuseipdb.com/api/v2/check",
                        params={"ipAddress": target},
                        headers={"Key": "", "Accept": "application/json"},
                        timeout=REQUEST_TIMEOUT)
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            score = data.get("abuseConfidenceScore", 0)
            results["sources"]["abuseipdb"] = {"score": score}
            tag = "err" if score > 50 else ("warn" if score > 0 else "ok")
            log(f"  AbuseIPDB: confidence score {score}%", tag)
    except requests.RequestException:
        log("  AbuseIPDB: not reachable", "muted")

    # VirusTotal (no key = domain info only)
    try:
        resp = sess.get(f"https://www.virustotal.com/api/v3/domains/{target}",
                        timeout=REQUEST_TIMEOUT)
        if resp.status_code == 200:
            log("  VirusTotal: domain info available", "info")
            results["sources"]["virustotal"] = {"available": True}
        else:
            log("  VirusTotal: API key required for full results", "muted")
    except requests.RequestException:
        pass

    # Shodan InternetDB (free, no key)
    try:
        resp = sess.get(f"https://internetdb.shodan.io/{target}", timeout=REQUEST_TIMEOUT)
        if resp.status_code == 200:
            data = resp.json()
            ports = data.get("ports", [])
            vulns = data.get("vulns", [])
            hostnames = data.get("hostnames", [])
            results["sources"]["shodan"] = {"ports": ports, "vulns": vulns,
                                            "hostnames": hostnames}
            log(f"  Shodan: {len(ports)} port(s), {len(vulns)} vuln(s)", "info")
            if vulns:
                log(f"  [!] Known vulns: {', '.join(vulns[:5])}", "err")
            if ports:
                log(f"  Ports: {', '.join(map(str, ports[:20]))}", "info")
    except requests.RequestException:
        log("  Shodan InternetDB: not reachable", "muted")

    # ThreatCrowd
    try:
        resp = sess.get("https://www.threatcrowd.org/searchApi/v2/domain/report/",
                        params={"domain": target}, timeout=REQUEST_TIMEOUT)
        if resp.status_code == 200:
            data = resp.json()
            votes = data.get("votes", 0)
            results["sources"]["threatcrowd"] = {"votes": votes}
            tag = "err" if votes < 0 else "ok"
            log(f"  ThreatCrowd: votes={votes}", tag)
    except requests.RequestException:
        pass

    sess.close()
    return results


# ---------------------------------------------------------------------------
# 28. Reverse Shell Generator — ALREADY EXISTS (REVERSE_SHELL_TEMPLATES)
# ---------------------------------------------------------------------------
# (No new function needed — templates are at line ~168)


# ---------------------------------------------------------------------------
# 29. Privilege Escalation Checklist
# ---------------------------------------------------------------------------
PRIVESC_CHECKS_LINUX = [
    ("SUID binaries", "find / -perm -4000 -type f 2>/dev/null"),
    ("World-writable files", "find / -perm -o+w -type f 2>/dev/null | head -20"),
    ("Sudo rights", "sudo -l 2>/dev/null"),
    ("Cron jobs", "cat /etc/crontab 2>/dev/null; ls -la /etc/cron.* 2>/dev/null"),
    ("Kernel version", "uname -a"),
    ("/etc/passwd writable?", "ls -la /etc/passwd"),
    ("Docker group", "id | grep docker"),
    ("Capabilities", "getcap -r / 2>/dev/null | head -20"),
    ("SSH keys", "find / -name 'id_rsa' -o -name '*.pem' 2>/dev/null"),
    ("Config files with passwords", "grep -rl 'password' /etc/ 2>/dev/null | head -10"),
]

PRIVESC_CHECKS_WINDOWS = [
    ("Current privileges", "whoami /priv"),
    ("User info", "whoami /all"),
    ("Unquoted service paths", 'wmic service get name,displayname,pathname,startmode | findstr /i "auto" | findstr /i /v "c:\\windows"'),
    ("Scheduled tasks", "schtasks /query /fo LIST /v | findstr /i \"Task To Run\""),
    ("AlwaysInstallElevated", "reg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated 2>nul"),
    ("Stored credentials", "cmdkey /list"),
    ("Writable service dirs", "icacls \"C:\\Program Files\\*\" 2>nul | findstr /i \"(F)\" | findstr /i \"BUILTIN\\Users\""),
    ("AutoLogon creds", "reg query \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\" 2>nul"),
    ("SAM/SYSTEM backup", "dir /s /b C:\\Windows\\repair\\SAM C:\\Windows\\System32\\config\\RegBack\\SAM 2>nul"),
    ("Network config", "ipconfig /all"),
]


def privesc_checklist(platform: str, log: Logger) -> dict:
    """Run privilege escalation enumeration commands."""
    import shlex
    import subprocess

    is_windows = platform.lower().startswith("win")
    checks = PRIVESC_CHECKS_WINDOWS if is_windows else PRIVESC_CHECKS_LINUX
    log(f"[*] Privilege escalation checklist ({'Windows' if is_windows else 'Linux'})", "cyan")
    results: dict = {"platform": platform, "checks": []}

    for name, cmd in checks:
        if _should_stop():
            break
        log(f"\n  ─── {name} ───", "cyan")
        try:
            # Use shell=True on Windows (cmd built-ins need it), shlex.split on Linux
            if is_windows:
                proc = subprocess.run(cmd, shell=True, capture_output=True,
                                      text=True, timeout=15)
            else:
                proc = subprocess.run(shlex.split(cmd), capture_output=True,
                                      text=True, timeout=15)
            output = proc.stdout.strip()
            if output:
                for line in output.splitlines()[:15]:
                    log(f"  {line}", "info")
                if len(output.splitlines()) > 15:
                    log(f"  ... +{len(output.splitlines()) - 15} more lines", "muted")
                results["checks"].append({"name": name, "output": output[:2000],
                                          "status": "data"})
            else:
                log("  (no output)", "muted")
                results["checks"].append({"name": name, "output": "",
                                          "status": "empty"})
        except subprocess.TimeoutExpired:
            log("  (timed out)", "muted")
            results["checks"].append({"name": name, "status": "timeout"})
        except OSError as exc:
            log(f"  {exc}", "muted")
            results["checks"].append({"name": name, "status": "error",
                                      "error": str(exc)})

    return results
