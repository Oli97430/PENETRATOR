from gui.engine._core import *
from gui.engine.recon import get_service, find_subdomains
from gui.engine.web import buster, sqli_detect, xss_reflected, check_security_headers
from gui.engine.advanced import cors_test, open_redirect_test, waf_detect, WAF_SIGNATURES
from gui.engine.discovery import TECH_SIGNATURES

# ---------------------------------------------------------------------------
# Async helper — safe coroutine execution (handles nested event loops)
# ---------------------------------------------------------------------------
def _run_async(coro_fn):
    """Run an async coroutine safely, even if called from inside an event loop.

    Prefers asyncio.run(); falls back to a new event loop only when the specific
    'cannot be called from a running event loop' error is detected.
    """
    import asyncio
    try:
        asyncio.run(coro_fn())
    except RuntimeError as exc:
        if "running event loop" not in str(exc) and "cannot" not in str(exc):
            raise  # Re-raise unrelated RuntimeErrors
        loop = asyncio.new_event_loop()
        try:
            loop.run_until_complete(coro_fn())
        finally:
            loop.close()


# ---------------------------------------------------------------------------
# Async port scanner — asyncio replaces the thread pool for ~5x speed
# ---------------------------------------------------------------------------
def scan_ports_async(target: str, start: int, end: int, concurrency: int,
                     timeout: float, log: Logger) -> list[int]:
    """Asyncio-based TCP scan. Massive speedup vs scan_ports() on big ranges."""
    import asyncio
    import socket as _socket

    try:
        ip = _socket.gethostbyname(target)
    except _socket.gaierror as exc:
        log(f"[-] Cannot resolve {target}: {exc}", "err")
        return []

    log(f"[*] Async scan {target} ({ip})  ports {start}-{end}  "
        f"concurrency={concurrency}", "cyan")

    open_ports: list[int] = []
    sem = None  # set inside the coroutine

    async def probe(port: int) -> None:
        """Attempt a TCP connection to a single port."""
        async with sem:
            if _should_stop():
                return
            try:
                fut = asyncio.open_connection(ip, port)
                reader, writer = await asyncio.wait_for(fut, timeout=timeout)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception as exc:
                    log(f"  [-] {port}/tcp writer close: {exc}", "muted")
                open_ports.append(port)
                log(f"[+] {port:>5}/tcp   {get_service(port)}", "ok")
            except (asyncio.TimeoutError, OSError, ConnectionError):
                pass
            except Exception as exc:
                log(f"  [-] {port}/tcp: {exc}", "muted")

    async def runner() -> None:
        """Launch all port probes with a concurrency semaphore."""
        nonlocal sem
        sem = asyncio.Semaphore(concurrency)
        await asyncio.gather(*(probe(p) for p in range(start, end + 1)),
                             return_exceptions=True)

    t0 = time.time()
    _run_async(runner)
    log(f"[*] Found {len(open_ports)} open port(s) in {time.time() - t0:.2f}s "
        "(async)", "cyan")
    sorted_ports = sorted(open_ports)
    session_set("last_target", target)
    session_set("last_open_ports", sorted_ports)
    return sorted_ports


def scan_port_list_async(target: str, ports, concurrency: int,
                         timeout: float, log: Logger) -> list[int]:
    """Async TCP scan of an EXPLICIT set of ports (e.g. ``80,443,8080``).

    Same concurrency model as scan_ports_async but for a sparse list, so the
    API's comma-separated path no longer probes one port at a time.
    """
    import asyncio
    import socket as _socket

    port_list = sorted({int(p) for p in ports})
    if not port_list:
        return []
    try:
        ip = _socket.gethostbyname(target)
    except _socket.gaierror as exc:
        log(f"[-] Cannot resolve {target}: {exc}", "err")
        return []

    log(f"[*] Async scan {target} ({ip})  {len(port_list)} port(s)  "
        f"concurrency={concurrency}", "cyan")

    open_ports: list[int] = []
    sem = None

    async def probe(port: int) -> None:
        """Attempt a TCP connection to a single port."""
        async with sem:
            if _should_stop():
                return
            try:
                fut = asyncio.open_connection(ip, port)
                reader, writer = await asyncio.wait_for(fut, timeout=timeout)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                open_ports.append(port)
                log(f"[+] {port:>5}/tcp   {get_service(port)}", "ok")
            except (asyncio.TimeoutError, OSError, ConnectionError):
                pass
            except Exception as exc:
                log(f"  [-] {port}/tcp: {exc}", "muted")

    async def runner() -> None:
        nonlocal sem
        sem = asyncio.Semaphore(concurrency)
        await asyncio.gather(*(probe(p) for p in port_list),
                             return_exceptions=True)

    t0 = time.time()
    _run_async(runner)
    log(f"[*] Found {len(open_ports)} open port(s) in {time.time() - t0:.2f}s "
        "(async)", "cyan")
    sorted_ports = sorted(open_ports)
    session_set("last_target", target)
    session_set("last_open_ports", sorted_ports)
    return sorted_ports


# ---------------------------------------------------------------------------
# Async directory buster
# ---------------------------------------------------------------------------
def buster_async(url: str, paths: list[str], concurrency: int,
                 log: Logger) -> list[tuple[int, str]]:
    """Asyncio-based directory buster — far faster on big wordlists."""
    import asyncio
    try:
        import aiohttp  # type: ignore
    except ImportError:
        log("[!] aiohttp not installed — falling back to threaded buster", "warn")
        import gui.engine as _eng
        return _eng.buster(url, paths, max(concurrency // 5, 10), log)

    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    url = url.rstrip("/") + "/"

    found: list[tuple[int, str]] = []
    log(f"[*] Async-busting {url} with {len(paths)} paths "
        f"concurrency={concurrency}", "cyan")

    async def runner() -> None:
        """Run all directory probes concurrently via aiohttp."""
        sem = asyncio.Semaphore(concurrency)
        timeout = aiohttp.ClientTimeout(total=8)
        async with aiohttp.ClientSession(
            timeout=timeout,
            headers=merge_auth(),
            cookies=auth_cookies() or None,
        ) as session:
            async def probe(path: str) -> None:
                """Probe a single path via HEAD/GET."""
                async with sem:
                    if _should_stop():
                        return
                    target = url + path.lstrip("/")
                    try:
                        async with session.head(target,
                                                allow_redirects=False) as r:
                            status = r.status
                        if status == 405:
                            async with session.get(target,
                                                   allow_redirects=False) as r:
                                status = r.status
                    except Exception as exc:
                        log(f"  [-] {exc}", "muted")
                        return
                    if status in (200, 201, 202, 204, 301, 302, 307, 401, 403):
                        found.append((status, target))
                        log(f"[+] {status}  {target}", "ok")

            await asyncio.gather(*(probe(p) for p in paths),
                                 return_exceptions=True)

    t0 = time.time()
    _run_async(runner)
    log(f"[*] Discovered {len(found)} endpoint(s) in {time.time()-t0:.2f}s "
        "(async)", "cyan")
    return sorted(found)


# ---------------------------------------------------------------------------
# Async subdomain finder
# ---------------------------------------------------------------------------
def find_subdomains_async(domain: str, concurrency: int,
                          log: Logger) -> list[tuple[str, str]]:
    """Asyncio DNS resolution of common subdomains."""
    import asyncio
    import socket as _socket

    found: list[tuple[str, str]] = []
    log(f"[*] Async subdomain enum for {domain} ({len(COMMON_SUBDOMAINS)} probes)",
        "cyan")

    loop = None  # set in runner

    async def probe(sub: str) -> None:
        """Resolve a single subdomain asynchronously."""
        if _should_stop():
            return
        host = f"{sub}.{domain}"
        try:
            ip = await loop.getaddrinfo(host, None,
                                        family=_socket.AF_INET,
                                        type=_socket.SOCK_STREAM)
            ip_str = ip[0][4][0]
            found.append((sub, ip_str))
            log(f"[+] {host} -> {ip_str}", "ok")
        except (_socket.gaierror, OSError):
            pass

    async def runner() -> None:
        """Launch all subdomain probes with a concurrency semaphore."""
        nonlocal loop
        loop = asyncio.get_running_loop()
        sem = asyncio.Semaphore(concurrency)

        async def bounded(sub):
            """Wrap probe() with a semaphore for concurrency control."""
            async with sem:
                await probe(sub)

        await asyncio.gather(*(bounded(s) for s in COMMON_SUBDOMAINS),
                             return_exceptions=True)

    t0 = time.time()
    _run_async(runner)
    log(f"[*] {len(found)} subdomain(s) in {time.time()-t0:.2f}s (async)",
        "cyan")
    return sorted(found)


# ---------------------------------------------------------------------------
# Async SQLi detection
# ---------------------------------------------------------------------------
def sqli_detect_async(url: str, concurrency: int,
                      log: Logger) -> list[tuple[str, str, str]]:
    """Async SQL injection scanner — tests all params × payloads concurrently."""
    import asyncio
    from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
    try:
        import aiohttp
    except ImportError:
        log("[!] aiohttp not installed — falling back to threaded sqli_detect", "warn")
        import gui.engine as _eng
        return _eng.sqli_detect(url, log)

    parsed = urlparse(url)
    params = dict(parse_qsl(parsed.query))
    if not params:
        log("[-] URL has no query parameters to test.", "err")
        return []

    findings: list[tuple[str, str, str]] = []
    log(f"[*] Async SQLi scan on {len(params)} param(s) × {len(SQL_PAYLOADS)} payloads "
        f"concurrency={concurrency}", "cyan")

    async def runner() -> None:
        """Run all SQLi probes concurrently via aiohttp."""
        sem = asyncio.Semaphore(concurrency)
        timeout = aiohttp.ClientTimeout(total=10)
        async with aiohttp.ClientSession(
            timeout=timeout,
            headers=merge_auth(),
            cookies=auth_cookies() or None,
        ) as session:
            async def probe(param: str, payload: str) -> None:
                """Test one parameter with one payload."""
                async with sem:
                    if _should_stop():
                        return
                    mutated = dict(params)
                    mutated[param] = params[param] + payload
                    test_url = urlunparse(
                        parsed._replace(query=urlencode(mutated)))
                    try:
                        async with session.get(test_url,
                                               allow_redirects=False) as r:
                            body = (await r.text()).lower()
                    except Exception as exc:
                        log(f"  [-] {exc}", "muted")
                        return
                    for sig in SQL_ERROR_SIGNATURES:
                        if sig in body:
                            findings.append((param, payload, sig))
                            log(f"[+] {param}  payload={payload}  indicator={sig}",
                                "ok")
                            break

            tasks = [probe(p, pl) for p in params for pl in SQL_PAYLOADS]
            await asyncio.gather(*tasks, return_exceptions=True)

    t0 = time.time()
    _run_async(runner)
    log(f"[*] SQLi scan done in {time.time() - t0:.2f}s (async)", "cyan")
    if not findings:
        log("[!] No obvious SQL injection indicator found", "warn")
    session_set("last_sqli_result", findings)
    return findings


# ---------------------------------------------------------------------------
# Async XSS reflected scanner
# ---------------------------------------------------------------------------
def xss_reflected_async(url: str, concurrency: int,
                        log: Logger) -> list[tuple[str, str]]:
    """Async reflected XSS scanner — tests all params × payloads concurrently."""
    import asyncio
    from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
    try:
        import aiohttp
    except ImportError:
        log("[!] aiohttp not installed — falling back to threaded xss_reflected", "warn")
        import gui.engine as _eng
        return _eng.xss_reflected(url, log)

    parsed = urlparse(url)
    params = dict(parse_qsl(parsed.query))
    if not params:
        log("[-] URL has no query parameters to test.", "err")
        return []

    findings: list[tuple[str, str]] = []
    marker = "penetx1337"
    log(f"[*] Async XSS scan on {len(params)} param(s) × {len(XSS_PAYLOADS_BASIC)} payloads "
        f"concurrency={concurrency}", "cyan")

    async def runner() -> None:
        """Run all XSS probes concurrently via aiohttp."""
        sem = asyncio.Semaphore(concurrency)
        timeout = aiohttp.ClientTimeout(total=8)
        async with aiohttp.ClientSession(
            timeout=timeout,
            headers=merge_auth(),
            cookies=auth_cookies() or None,
        ) as session:
            async def probe(param: str, payload: str) -> None:
                """Test one parameter with one payload for reflection."""
                async with sem:
                    if _should_stop():
                        return
                    marked = payload.replace("alert(1)", f"alert('{marker}')")
                    mutated = dict(params)
                    mutated[param] = marked
                    test_url = urlunparse(
                        parsed._replace(
                            query=urlencode(mutated, safe="<>\"'/=()")))
                    try:
                        async with session.get(test_url,
                                               allow_redirects=False) as r:
                            body = await r.text()
                    except Exception as exc:
                        log(f"  [-] {exc}", "muted")
                        return
                    if marked in body:
                        findings.append((param, marked))
                        log(f"[+] Reflected: {marked}", "ok")

            tasks = [probe(p, pl) for p in params for pl in XSS_PAYLOADS_BASIC]
            await asyncio.gather(*tasks, return_exceptions=True)

    t0 = time.time()
    _run_async(runner)
    log(f"[*] XSS scan done in {time.time() - t0:.2f}s (async)", "cyan")
    if not findings:
        log("[!] No reflected payloads detected", "warn")
    session_set("last_xss_result", findings)
    return findings


# ---------------------------------------------------------------------------
# Async CORS misconfiguration tester
# ---------------------------------------------------------------------------
def cors_test_async(url: str, concurrency: int,
                    log: Logger) -> dict:
    """Async CORS misconfiguration tester — probes origins concurrently."""
    import asyncio
    from urllib.parse import urlparse
    try:
        import aiohttp
    except ImportError:
        log("[!] aiohttp not installed — falling back to threaded cors_test", "warn")
        import gui.engine as _eng
        return _eng.cors_test(url, log)

    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    parsed = urlparse(url)
    origins = [
        "https://evil.com",
        f"https://{parsed.hostname}.evil.com",
        "null",
        f"http://attacker.{parsed.hostname}",
        "https://" + (parsed.hostname or "") + ".attacker.io",
    ]
    findings: list[dict] = []
    log(f"[*] Async CORS test {url}  ({len(origins)} origins)", "cyan")

    async def runner() -> None:
        """Probe all origins concurrently."""
        sem = asyncio.Semaphore(concurrency)
        timeout = aiohttp.ClientTimeout(total=8)
        async with aiohttp.ClientSession(
            timeout=timeout,
            headers=merge_auth(),
            cookies=auth_cookies() or None,
        ) as session:
            async def probe(origin: str) -> None:
                """Test one origin header for CORS misconfiguration."""
                async with sem:
                    if _should_stop():
                        return
                    try:
                        async with session.get(
                            url,
                            headers={"Origin": origin},
                            allow_redirects=True,
                        ) as r:
                            acao = r.headers.get("Access-Control-Allow-Origin")
                            acac = r.headers.get("Access-Control-Allow-Credentials")
                    except Exception as exc:
                        log(f"  [-] {origin}: {exc}", "muted")
                        return
                    info = _analyze_cors(parsed.hostname, origin, acao, acac)
                    tag = "err" if info["risky"] else "info"
                    log(f"  Origin={origin}  ACAO={acao}  ACAC={acac}  "
                        f"{' / '.join(info['notes'])}", tag)
                    findings.append(info)

            await asyncio.gather(*(probe(o) for o in origins),
                                 return_exceptions=True)

    t0 = time.time()
    _run_async(runner)
    risky_n = sum(1 for f in findings if f.get("risky"))
    log(f"[*] {risky_n} risky CORS config(s) in {time.time() - t0:.2f}s (async)",
        "warn" if risky_n else "ok")
    result = {"findings": findings}
    session_set("last_cors_result", result)
    return result


# ---------------------------------------------------------------------------
# Async open-redirect tester
# ---------------------------------------------------------------------------
def open_redirect_test_async(url: str, concurrency: int,
                             log: Logger) -> list[tuple[str, str]]:
    """Async open-redirect scanner — tests params × payloads concurrently."""
    import asyncio
    from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
    try:
        import aiohttp
    except ImportError:
        log("[!] aiohttp not installed — falling back to threaded open_redirect_test",
            "warn")
        import gui.engine as _eng
        return _eng.open_redirect_test(url, log)

    parsed = urlparse(url)
    params = dict(parse_qsl(parsed.query))
    if not params:
        log("[-] URL has no query parameters to test.", "err")
        return []

    redirect_payloads = [
        "https://evil.example.com",
        "//evil.example.com",
        "/\\evil.example.com",
        "https:%2f%2fevil.example.com",
        "https://example.com@evil.example.com",
    ]
    findings: list[tuple[str, str]] = []
    log(f"[*] Async redirect test on {len(params)} param(s) × "
        f"{len(redirect_payloads)} payloads  concurrency={concurrency}", "cyan")

    async def runner() -> None:
        """Run all redirect probes concurrently."""
        sem = asyncio.Semaphore(concurrency)
        timeout = aiohttp.ClientTimeout(total=8)
        async with aiohttp.ClientSession(
            timeout=timeout,
            headers=merge_auth(),
            cookies=auth_cookies() or None,
        ) as session:
            async def probe(param: str, payload: str) -> None:
                """Test one param+payload combo for open redirect."""
                async with sem:
                    if _should_stop():
                        return
                    mut = dict(params)
                    mut[param] = payload
                    test_url = urlunparse(
                        parsed._replace(query=urlencode(mut)))
                    try:
                        async with session.get(
                            test_url,
                            allow_redirects=False,
                        ) as r:
                            loc = r.headers.get("Location", "")
                    except Exception as exc:
                        log(f"  [-] {exc}", "muted")
                        return
                    if loc and "evil.example.com" in loc:
                        findings.append((param, payload))
                        log(f"[+] Redirect via {param}={payload}  "
                            f"Location={loc}", "err")

            tasks = [probe(p, pl) for p in params for pl in redirect_payloads]
            await asyncio.gather(*tasks, return_exceptions=True)

    t0 = time.time()
    _run_async(runner)
    log(f"[*] Redirect test done in {time.time() - t0:.2f}s (async)", "cyan")
    if not findings:
        log("[+] No open-redirect indicator found", "ok")
    session_set("last_open_redirect", findings)
    return findings


# ---------------------------------------------------------------------------
# Async security headers check
# ---------------------------------------------------------------------------
def check_security_headers_async(url: str, log: Logger) -> dict:
    """Async version of check_security_headers using aiohttp."""
    import asyncio
    try:
        import aiohttp
    except ImportError:
        log("[!] aiohttp not installed — falling back to sync check_security_headers", "warn")
        return check_security_headers(url, log)

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    cache_key = f"headers:{url}"
    cached = cache_get(cache_key)
    if cached is not None:
        log("[*] Returning cached security-headers result", "cyan")
        return cached

    result: dict = {}

    async def runner():
        timeout = aiohttp.ClientTimeout(total=REQUEST_TIMEOUT)
        async with aiohttp.ClientSession(
            timeout=timeout,
            headers=merge_auth(),
            cookies=auth_cookies() or None,
        ) as session:
            try:
                async with session.get(url, allow_redirects=True,
                                       ssl=TLS_VERIFY) as resp:
                    for header, purpose in SECURITY_HEADERS.items():
                        value = resp.headers.get(header)
                        result[header] = value
                        if value:
                            log(f"[+] {header}: {value}", "ok")
                        else:
                            log(f"[-] missing: {header}  ({purpose})", "warn")
            except aiohttp.ClientError as exc:
                log(f"[-] {exc}", "err")

    t0 = time.time()
    _run_async(runner)
    log(f"[*] Headers check done in {time.time() - t0:.2f}s (async)", "cyan")
    session_set("last_security_headers", result)
    if result:
        cache_set(cache_key, result)
    return result


# ---------------------------------------------------------------------------
# Async tech fingerprinting
# ---------------------------------------------------------------------------
def tech_fingerprint_async(url: str, log: Logger) -> dict:
    """Async version of tech_fingerprint using aiohttp."""
    import asyncio
    try:
        import aiohttp
    except ImportError:
        log("[!] aiohttp not installed — falling back to sync tech_fingerprint", "warn")
        from gui.engine.discovery import tech_fingerprint
        return tech_fingerprint(url, log)

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    cache_key = f"techfp:{url}"
    cached = cache_get(cache_key)
    if cached is not None:
        log("[*] Returning cached tech-fingerprint result", "cyan")
        return cached

    log(f"[*] Async technology fingerprinting: {url}", "cyan")
    result: dict = {"url": url, "technologies": [], "details": {}}
    found: set[str] = set()

    async def runner():
        timeout = aiohttp.ClientTimeout(total=15)
        async with aiohttp.ClientSession(
            timeout=timeout,
            headers=merge_auth(),
            cookies=auth_cookies() or None,
        ) as session:
            try:
                async with session.get(url, allow_redirects=True,
                                       ssl=TLS_VERIFY) as resp:
                    body = (await resp.text())[:200000]
                    headers = resp.headers
                    cookies = resp.cookies

                    for header_name, techs in TECH_SIGNATURES["headers"].items():
                        header_val = headers.get(header_name, "")
                        if header_val:
                            for tech, pattern in techs.items():
                                if re.search(pattern, header_val, re.IGNORECASE):
                                    found.add(tech)
                                    result["details"][tech] = f"Header {header_name}: {header_val[:60]}"

                    for tech, pattern in TECH_SIGNATURES["html"].items():
                        if re.search(pattern, body, re.IGNORECASE):
                            found.add(tech)
                            if tech not in result["details"]:
                                result["details"][tech] = "HTML pattern match"

                    cookie_names = {c.lower() for c in cookies}
                    for tech, cookie in TECH_SIGNATURES["cookies"].items():
                        if cookie.lower() in cookie_names:
                            found.add(tech)
                            if tech not in result["details"]:
                                result["details"][tech] = f"Cookie: {cookie}"
            except aiohttp.ClientError as exc:
                log(f"[-] {exc}", "err")

    t0 = time.time()
    _run_async(runner)

    result["technologies"] = sorted(found)
    for tech in sorted(found):
        log(f"  [+] {tech} — {result['details'].get(tech, '')}", "ok")
    if not found:
        log("[-] No technologies fingerprinted", "muted")
    else:
        log(f"[*] {len(found)} technology(ies) in {time.time() - t0:.2f}s (async)", "cyan")
    session_set("last_tech_fp", result)
    cache_set(cache_key, result)
    return result


# ---------------------------------------------------------------------------
# Async WAF detection
# ---------------------------------------------------------------------------
def waf_detect_async(url: str, log: Logger) -> list[str]:
    """Async version of waf_detect using aiohttp."""
    import asyncio
    try:
        import aiohttp
    except ImportError:
        log("[!] aiohttp not installed — falling back to sync waf_detect", "warn")
        return waf_detect(url, log)

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    detected: set[str] = set()
    baseline_status = [0]
    noisy_status = [0]

    async def runner():
        timeout = aiohttp.ClientTimeout(total=REQUEST_TIMEOUT)
        async with aiohttp.ClientSession(
            timeout=timeout,
            headers=merge_auth(),
            cookies=auth_cookies() or None,
        ) as session:
            try:
                async with session.get(url, allow_redirects=True,
                                       ssl=TLS_VERIFY) as resp:
                    baseline_status[0] = resp.status
                    cookies_str = "\n".join(name + "=" for name in resp.cookies)
                    _check_waf_resp(resp.headers, cookies_str, resp.status,
                                    (await resp.text())[:50000], detected)

                noisy_url = url + "?id=1' OR 1=1--&xss=<script>alert(1)</script>"
                async with session.get(noisy_url, allow_redirects=True,
                                       ssl=TLS_VERIFY) as resp:
                    noisy_status[0] = resp.status
                    cookies_str = "\n".join(name + "=" for name in resp.cookies)
                    _check_waf_resp(resp.headers, cookies_str, resp.status,
                                    (await resp.text())[:50000], detected)
            except aiohttp.ClientError as exc:
                log(f"[-] {exc}", "err")

    t0 = time.time()
    _run_async(runner)

    if noisy_status[0] in (403, 406, 429, 501) and baseline_status[0] == 200:
        detected.add(f"Generic WAF (blocked noisy request: HTTP {noisy_status[0]})")

    if detected:
        for name in sorted(detected):
            log(f"[+] WAF detected: {name}", "ok")
    else:
        log("[!] No WAF signature matched", "warn")
    log(f"[*] WAF detection done in {time.time() - t0:.2f}s (async)", "cyan")
    return sorted(detected)


def _check_waf_resp(headers, cookies_str: str, status: int,
                    body: str, detected: set[str]):
    """Check response headers/body against WAF signatures via the shared
    matcher in _core, accumulating hits into ``detected``."""
    headers_str = "\n".join(f"{k.lower()}: {v}" for k, v in headers.items())
    server = headers.get("Server", "").lower()
    detected |= _match_waf(headers_str, cookies_str, server, body)

