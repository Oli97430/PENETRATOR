"""Cryptography / PKI analysis helpers (split from advanced.py)."""
from gui.engine._core import *  # noqa: F401,F403


# ---------------------------------------------------------------------------
# 15. Cipher Suite Grader
# ---------------------------------------------------------------------------
def cipher_suite_grade(host: str, port: int, log: Logger) -> dict:
    """Analyze TLS cipher suites and assign a security grade."""
    import ssl
    import socket as _socket

    port = port or 443
    log(f"[*] TLS cipher suite analysis: {host}:{port}", "cyan")

    WEAK_CIPHERS = {"RC4", "DES", "3DES", "NULL", "EXPORT", "MD5", "anon"}
    GOOD_CIPHERS = {"AES256-GCM", "CHACHA20", "AES128-GCM"}

    results: dict = {"host": host, "port": port, "ciphers": [], "grade": "?"}

    sock = None
    ssock = None
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_ciphers("ALL:COMPLEMENTOFALL")
        sock = _socket.create_connection((host, port), timeout=REQUEST_TIMEOUT)
        ssock = ctx.wrap_socket(sock, server_hostname=host)
        negotiated = ssock.cipher()
        all_ciphers = ctx.get_ciphers()
    except Exception as exc:
        log(f"[-] {exc}", "err")
        return results
    finally:
        if ssock:
            ssock.close()
        elif sock:
            sock.close()

    log(f"  Negotiated: {negotiated[0]} ({negotiated[2]} bits)", "info")
    results["negotiated"] = {"name": negotiated[0], "protocol": negotiated[1],
                             "bits": negotiated[2]}

    weak_found = []
    strong_found = []
    for c in all_ciphers:
        name = c.get("name", "")
        if any(w in name.upper() for w in WEAK_CIPHERS):
            weak_found.append(name)
        elif any(g in name.upper() for g in GOOD_CIPHERS):
            strong_found.append(name)

    # Grading
    if not weak_found and strong_found:
        grade = "A"
    elif not weak_found:
        grade = "B"
    elif len(weak_found) <= 2:
        grade = "C"
    elif len(weak_found) <= 5:
        grade = "D"
    else:
        grade = "F"

    results["grade"] = grade
    results["weak"] = weak_found
    results["strong"] = strong_found

    if weak_found:
        log(f"[!] {len(weak_found)} weak cipher(s):", "warn")
        for c in weak_found[:10]:
            log(f"    {c}", "err")
    if strong_found:
        log(f"[+] {len(strong_found)} strong cipher(s) available", "ok")
    log(f"[*] Grade: {grade}", "cyan" if grade in ("A", "B") else "warn")
    return results


# ---------------------------------------------------------------------------
# 16. RSA Key Analyzer
# ---------------------------------------------------------------------------
def rsa_key_analyze(key_text: str, log: Logger) -> dict:
    """Analyze an RSA public key for weaknesses."""
    import math

    log("[*] RSA key analysis", "cyan")
    results: dict = {"issues": []}

    # Try to parse the key
    try:
        # Remove PEM headers
        lines = [l for l in key_text.splitlines()
                 if not l.startswith("-----")]
        b64_data = "".join(lines)
        der = base64.b64decode(b64_data)
    except Exception as exc:
        log(f"[-] Failed to decode key: {exc}", "err")
        return results

    # Extract modulus (simplified DER parsing for RSA)
    # Look for large integers
    n = None
    e = None
    try:
        # Attempt to use cryptography library
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        key_bytes = key_text.encode()
        pub_key = load_pem_public_key(key_bytes)
        numbers = pub_key.public_numbers()
        n = numbers.n
        e = numbers.e
    except ImportError:
        log("[!] 'cryptography' library not installed — limited analysis", "warn")
        # Try basic extraction from DER
        # Just check key size from the DER length
        key_bits = (len(der) - 38) * 8  # rough estimate (DER overhead ~38 bytes)
        results["estimated_bits"] = key_bits
        if key_bits < 2048:
            results["issues"].append("Key appears shorter than 2048 bits")
            log("[!] Key appears shorter than 2048 bits", "err")
    except Exception as exc:
        log(f"[-] Key parsing error: {exc}", "err")
        return results

    if n is not None and e is not None:
        bit_length = n.bit_length()
        results["bit_length"] = bit_length
        results["exponent"] = e
        log(f"  Modulus: {bit_length} bits", "info")
        log(f"  Exponent: {e}", "info")

        # Check 1: Key size
        if bit_length < 2048:
            results["issues"].append(f"Weak key size: {bit_length} bits (minimum 2048)")
            log(f"[!] Weak key size: {bit_length} bits", "err")
        elif bit_length < 3072:
            log(f"[~] Key size OK for now ({bit_length}), 3072+ recommended", "warn")

        # Check 2: Small exponent
        if e == 1:
            results["issues"].append("Exponent is 1 (trivial)")
            log("[!] Exponent = 1 — trivially broken!", "err")
        elif e < 65537:
            results["issues"].append(f"Small exponent: {e}")
            log(f"[!] Small exponent ({e}) — may be vulnerable to attacks", "warn")

        # Check 3: Fermat factorization (for close primes)
        if bit_length <= 512:
            log("  Attempting Fermat factorization...", "info")
            a = math.isqrt(n) + 1
            for i in range(100000):
                if i % 10000 == 0 and _should_stop():
                    break
                b2 = a * a - n
                b = math.isqrt(b2)
                if b * b == b2:
                    p = a + b
                    q = a - b
                    results["factored"] = True
                    results["issues"].append(f"FACTORED! p={p}, q={q}")
                    log(f"[!] KEY FACTORED: p={p}, q={q}", "err")
                    break
                a += 1
            else:
                log("  Fermat: not easily factorable", "ok")

    if not results["issues"]:
        log("[+] No obvious weaknesses found", "ok")
    else:
        log(f"[!] {len(results['issues'])} issue(s) found", "warn")
    return results


# ---------------------------------------------------------------------------
# 17. Certificate Transparency Monitor
# ---------------------------------------------------------------------------
def ct_monitor(domain: str, log: Logger) -> list[dict]:
    """Query Certificate Transparency logs for recent certificates."""
    import requests
    log(f"[*] CT log query for {domain}", "cyan")
    certs: list[dict] = []

    # Use crt.sh API
    try:
        resp = requests.get(
            f"https://crt.sh/?q=%25.{domain}&output=json",
            timeout=20, headers={"User-Agent": random_ua()})
        if resp.status_code != 200:
            log(f"[-] crt.sh returned HTTP {resp.status_code}", "err")
            return []
        data = resp.json()
    except requests.RequestException as exc:
        log(f"[-] {exc}", "err")
        return []
    except ValueError:
        log("[-] Invalid JSON from crt.sh", "err")
        return []

    # Show most recent certs
    seen_names: set[str] = set()
    for entry in sorted(data, key=lambda x: x.get("id", 0), reverse=True)[:50]:
        if _should_stop():
            break
        name = entry.get("name_value", "")
        issuer = entry.get("issuer_name", "")
        not_before = entry.get("not_before", "")
        if name in seen_names:
            continue
        seen_names.add(name)
        certs.append({"name": name, "issuer": issuer, "not_before": not_before})
        log(f"  {not_before}  {name}  (issuer: {issuer[:50]})", "info")

    log(f"[*] {len(certs)} unique certificate(s) found", "cyan")

    # Flag wildcards and suspicious patterns
    wildcards = [c for c in certs if "*" in c["name"]]
    if wildcards:
        log(f"[!] {len(wildcards)} wildcard cert(s) detected", "warn")

    return certs
