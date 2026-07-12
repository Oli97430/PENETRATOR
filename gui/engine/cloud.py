"""Cloud service exposure checks (split from advanced.py)."""
from gui.engine._core import *  # noqa: F401,F403


# ---------------------------------------------------------------------------
# Cloud metadata IMDS reachability check
# ---------------------------------------------------------------------------
IMDS_ENDPOINTS: list[tuple[str, str, str]] = [
    ("AWS IMDSv1",     "http://169.254.169.254/latest/meta-data/", "ami-id"),
    ("AWS IMDSv2 (ping)", "http://169.254.169.254/latest/api/token", "PUT"),
    ("Azure",          "http://169.254.169.254/metadata/instance?api-version=2021-02-01", "compute"),
    ("GCP",            "http://metadata.google.internal/computeMetadata/v1/", ""),
    ("Alibaba",        "http://100.100.100.200/latest/meta-data/", ""),
    ("DigitalOcean",   "http://169.254.169.254/metadata/v1/", ""),
    ("Oracle Cloud",   "http://169.254.169.254/opc/v1/instance/", ""),
    ("Hetzner",        "http://169.254.169.254/hetzner/v1/metadata", ""),
]


def imds_check(via_url: str, log: Logger) -> list[dict]:
    """If the target is vulnerable to SSRF, see if cloud IMDS endpoints are
    reachable through it. ``via_url`` should be a URL with an SSRF parameter
    placeholder ``{TARGET}`` — e.g. ``https://victim/proxy?u={TARGET}``.
    If no placeholder is given, probe directly (only useful from inside a VM).
    """
    import requests
    direct = "{TARGET}" not in via_url
    log(f"[*] IMDS probe ({'direct' if direct else 'via SSRF'})", "cyan")
    findings: list[dict] = []
    for name, target, marker in IMDS_ENDPOINTS:
        if _should_stop():
            break
        url = target if direct else via_url.replace("{TARGET}", target)
        try:
            if "GCP" in name or "Hetzner" in name:
                resp = requests.get(url, timeout=5,
                                    headers={"Metadata-Flavor": "Google",
                                             "User-Agent": random_ua()})
            elif "Azure" in name:
                resp = requests.get(url, timeout=5,
                                    headers={"Metadata": "true",
                                             "User-Agent": random_ua()})
            elif "IMDSv2" in name:
                resp = requests.put(url, timeout=5,
                                    headers={"X-aws-ec2-metadata-token-ttl-seconds": "60",
                                             "User-Agent": random_ua()})
            else:
                resp = requests.get(url, timeout=5,
                                    headers={"User-Agent": random_ua()})
        except requests.RequestException as exc:
            log(f"  [-] {name}: {exc}", "muted"); continue
        ok = (resp.status_code == 200
              and (not marker or marker in resp.text or marker == "PUT"))
        tag = "err" if ok else "muted"
        log(f"  [{resp.status_code}] {name}  {url[:70]}", tag)
        findings.append({"service": name, "url": url,
                         "status": resp.status_code, "reachable": ok,
                         "preview": resp.text[:200] if ok else ""})
    return findings


# ---------------------------------------------------------------------------
# 18. S3 Bucket Enumerator
# ---------------------------------------------------------------------------
def s3_bucket_enum(domain: str, log: Logger) -> list[dict]:
    """Try common S3 bucket name variations derived from the domain."""
    import requests
    base = domain.replace(".", "-").replace("www-", "")
    parts = domain.split(".")
    company = parts[0] if parts[0] != "www" else (parts[1] if len(parts) > 1 else parts[0])

    bucket_names = [
        company, f"{company}-backup", f"{company}-bak", f"{company}-dev",
        f"{company}-staging", f"{company}-prod", f"{company}-assets",
        f"{company}-uploads", f"{company}-data", f"{company}-logs",
        f"{company}-static", f"{company}-media", f"{company}-files",
        f"{company}-public", f"{company}-private", f"{company}-internal",
        f"{company}-test", f"{company}-temp", f"{company}-archive",
        base, f"{base}-backup", f"{base}-dev", f"{base}-assets",
    ]

    log(f"[*] S3 bucket enumeration ({len(bucket_names)} variations)", "cyan")
    found: list[dict] = []
    sess = requests.Session()
    sess.headers.update({"User-Agent": random_ua()})

    for name in bucket_names:
        if _should_stop():
            break
        url = f"https://{name}.s3.amazonaws.com"
        try:
            resp = sess.get(url, timeout=REQUEST_TIMEOUT)
        except requests.RequestException:
            continue

        if resp.status_code == 200:
            log(f"[+] {url} — PUBLIC (listable!)", "err")
            found.append({"bucket": name, "url": url, "status": "public",
                          "preview": resp.text[:300]})
        elif resp.status_code == 403:
            log(f"[~] {url} — exists but access denied", "warn")
            found.append({"bucket": name, "url": url, "status": "exists_private"})
        elif resp.status_code == 301:
            log(f"[~] {url} — redirected (different region)", "info")
            found.append({"bucket": name, "url": url, "status": "redirect"})

    log(f"[*] {len(found)} bucket(s) found", "warn" if found else "ok")
    sess.close()
    return found


# ---------------------------------------------------------------------------
# 19. Azure Blob Checker
# ---------------------------------------------------------------------------
def azure_blob_check(domain: str, log: Logger) -> list[dict]:
    """Check for publicly accessible Azure Blob Storage containers."""
    import requests
    company = domain.split(".")[0]
    if company == "www" and len(domain.split(".")) > 1:
        company = domain.split(".")[1]

    account_names = [company, f"{company}storage", f"{company}data",
                     f"{company}blob", f"{company}files", f"{company}backup"]
    containers = ["$web", "public", "uploads", "data", "backup", "assets",
                  "media", "files", "images", "documents", "logs"]

    log(f"[*] Azure Blob check ({len(account_names)}×{len(containers)} combinations)", "cyan")
    found: list[dict] = []
    sess = requests.Session()
    sess.headers.update({"User-Agent": random_ua()})

    for account in account_names:
        if _should_stop():
            break
        for container in containers:
            if _should_stop():
                break
            url = f"https://{account}.blob.core.windows.net/{container}?restype=container&comp=list"
            try:
                resp = sess.get(url, timeout=REQUEST_TIMEOUT)
            except requests.RequestException:
                continue
            if resp.status_code == 200 and "EnumerationResults" in resp.text:
                log(f"[+] {account}/{container} — PUBLIC (listable!)", "err")
                found.append({"account": account, "container": container,
                              "url": url, "status": "public"})
            elif resp.status_code == 404:
                pass  # doesn't exist
            elif resp.status_code == 409:
                log(f"[~] {account}/{container} — exists (access denied)", "info")

    log(f"[*] {len(found)} accessible container(s)", "warn" if found else "ok")
    sess.close()
    return found


# ---------------------------------------------------------------------------
# 21. Firebase DB Scanner
# ---------------------------------------------------------------------------
def firebase_scan(target: str, log: Logger) -> dict:
    """Check if a Firebase Realtime Database has open read rules."""
    import requests
    # Normalize to Firebase URL
    if ".firebaseio.com" not in target:
        target = f"https://{target}.firebaseio.com"
    if not target.startswith("http"):
        target = "https://" + target
    target = target.rstrip("/")

    log(f"[*] Firebase open-rules check: {target}", "cyan")
    results: dict = {"url": target, "readable": False, "writable": False}

    # Test read
    try:
        resp = requests.get(f"{target}/.json", timeout=REQUEST_TIMEOUT,
                            headers={"User-Agent": random_ua()})
        if resp.status_code == 200:
            data = resp.json() if resp.text.strip() else None
            if data is not None:
                log(f"[!] Database is READABLE! ({len(resp.text)} bytes)", "err")
                log(f"    Preview: {resp.text[:200]}", "info")
                results["readable"] = True
                results["data_size"] = len(resp.text)
            else:
                log("[+] Readable but empty", "warn")
                results["readable"] = True
        elif resp.status_code == 401:
            log("[+] Read access denied (rules configured)", "ok")
        else:
            log(f"  HTTP {resp.status_code}", "info")
    except requests.RequestException as exc:
        log(f"[-] {exc}", "err")

    # Test write (with harmless probe)
    try:
        resp = requests.put(
            f"{target}/_penetrator_test/.json",
            json={"test": True}, timeout=REQUEST_TIMEOUT,
            headers={"User-Agent": random_ua()})
        if resp.status_code == 200:
            log("[!] Database is WRITABLE! (critical!)", "err")
            results["writable"] = True
            # Clean up
            requests.delete(f"{target}/_penetrator_test/.json", timeout=5)
        elif resp.status_code == 401:
            log("[+] Write access denied", "ok")
    except requests.RequestException:
        pass

    return results
