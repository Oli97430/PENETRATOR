"""Network / protocol scanners (split from advanced.py)."""
from gui.engine._core import *  # noqa: F401,F403


# ---------------------------------------------------------------------------
# 6. UDP Port Scanner
# ---------------------------------------------------------------------------
UDP_TOP_PORTS = [
    53, 67, 68, 69, 111, 123, 135, 137, 138, 139, 161, 162, 445,
    500, 514, 520, 631, 1434, 1900, 4500, 5353, 5060, 11211,
]

UDP_SERVICE_MAP = {
    53: "dns", 67: "dhcp-server", 68: "dhcp-client", 69: "tftp",
    111: "rpcbind", 123: "ntp", 135: "msrpc", 137: "netbios-ns",
    138: "netbios-dgm", 139: "netbios-ssn", 161: "snmp", 162: "snmptrap",
    445: "microsoft-ds", 500: "isakmp", 514: "syslog", 520: "rip",
    631: "ipp", 1434: "ms-sql-m", 1900: "ssdp", 4500: "nat-t",
    5353: "mdns", 5060: "sip", 11211: "memcached",
}


def udp_scan(host: str, ports: list[int] | None, log: Logger) -> list[dict]:
    """UDP port scanner — sends empty datagrams and protocol-specific probes."""
    import socket as _socket
    if not ports:
        ports = UDP_TOP_PORTS
    log(f"[*] UDP scan {host} — {len(ports)} ports", "cyan")
    open_ports: list[dict] = []

    probes: dict[int, bytes] = {
        53: b"\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00",  # DNS
        123: b"\x1b" + b"\x00" * 47,  # NTP
        161: (b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04"
              b"\x00\x00\x00\x00\x02\x01\x00\x02\x01\x00\x30\x0b"
              b"\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00"),  # SNMP
        1900: b"M-SEARCH * HTTP/1.1\r\nHost:239.255.255.250:1900\r\nST:ssdp:all\r\nMX:1\r\nMan:\"ssdp:discover\"\r\n\r\n",
    }

    for port in ports:
        if _should_stop():
            break
        probe = probes.get(port, b"\x00")
        try:
            sock = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
            sock.settimeout(2)
            sock.sendto(probe, (host, port))
            data, _ = sock.recvfrom(1024)
            svc = UDP_SERVICE_MAP.get(port, "unknown")
            log(f"[+] {port}/udp OPEN ({svc}) — {len(data)} bytes response", "ok")
            open_ports.append({"port": port, "service": svc, "banner": data[:80].hex()})
        except _socket.timeout:
            pass  # filtered or closed
        except OSError:
            pass
        finally:
            try:
                sock.close()
            except Exception as exc:
                log(f"  [-] {exc}", "muted")

    log(f"[*] {len(open_ports)} open UDP port(s) found", "cyan")
    return open_ports


# ---------------------------------------------------------------------------
# 7. IPv6 Scanner
# ---------------------------------------------------------------------------
def ipv6_scan(subnet: str, log: Logger) -> list[dict]:
    """Discover live IPv6 hosts on a /64 using ICMPv6 neighbor solicitation
    (falls back to TCP connect on common ports if raw sockets not available)."""
    import socket as _socket

    log(f"[*] IPv6 host discovery on {subnet}", "cyan")
    # For practical purposes, try connecting to common ports
    hosts_found: list[dict] = []

    # Generate addresses to probe (link-local + common suffixes)
    base = subnet.rstrip("/").split("/")[0]
    suffixes = ["::1", "::2", "::a", "::f", "::100", "::dead:beef",
                "::1:1", "::ffff:1", "::cafe", "::d00d"]
    targets = []
    for s in suffixes:
        if "::" in base:
            targets.append(base.rsplit("::", 1)[0] + s)
        else:
            targets.append(base + s)
    targets.append(base)

    for addr in targets:
        if _should_stop():
            break
        for port in (80, 443, 22, 445):
            sock = None
            try:
                sock = _socket.socket(_socket.AF_INET6, _socket.SOCK_STREAM)
                sock.settimeout(2)
                sock.connect((addr, port))
                log(f"[+] {addr} — port {port} open", "ok")
                hosts_found.append({"address": addr, "port": port})
                break
            except OSError:
                pass
            finally:
                if sock:
                    sock.close()

    log(f"[*] {len(hosts_found)} IPv6 host(s) responded", "cyan")
    return hosts_found


# ---------------------------------------------------------------------------
# 8. DNS Zone Transfer (AXFR)
# ---------------------------------------------------------------------------
def dns_axfr(domain: str, log: Logger) -> list[str]:
    """Attempt a DNS zone transfer on the domain's nameservers."""
    import socket as _socket

    log(f"[*] DNS zone transfer (AXFR) attempt on {domain}", "cyan")
    records: list[str] = []

    # First resolve NS records
    try:
        import dns.resolver
        import dns.zone
        import dns.query
        HAS_DNSPYTHON = True
    except ImportError:
        HAS_DNSPYTHON = False

    if HAS_DNSPYTHON:
        try:
            ns_records = dns.resolver.resolve(domain, "NS")
            nameservers = [str(r.target).rstrip(".") for r in ns_records]
        except Exception as exc:
            log(f"[-] NS lookup failed: {exc}", "err")
            return []

        for ns in nameservers:
            if _should_stop():
                break
            log(f"  Trying AXFR on {ns}...", "info")
            try:
                zone = dns.zone.from_xfr(dns.query.xfr(ns, domain, timeout=REQUEST_TIMEOUT))
                for name, node in zone.nodes.items():
                    record_str = f"{name}.{domain}"
                    records.append(record_str)
                    log(f"[+] {record_str}", "ok")
                log(f"[!] Zone transfer SUCCESSFUL on {ns}! ({len(records)} records)", "err")
                break
            except Exception as exc:
                log(f"  [-] {ns}: {exc}", "muted")
    else:
        # Fallback: raw socket AXFR attempt
        log("[!] dnspython not installed — using basic AXFR probe", "warn")
        try:
            ns_addrs = _socket.getaddrinfo(domain, 53)
            ns_ip = ns_addrs[0][4][0] if ns_addrs else None
        except _socket.gaierror:
            ns_ip = None
        if ns_ip:
            # Build minimal AXFR query
            import struct as _struct
            txid = secrets.token_bytes(2)
            labels = domain.split(".")
            qname = b""
            for label in labels:
                qname += bytes([len(label)]) + label.encode()
            qname += b"\x00"
            query = txid + b"\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            query += qname + b"\x00\xfc\x00\x01"  # AXFR, IN
            length = _struct.pack("!H", len(query))
            sock = None
            try:
                sock = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
                sock.settimeout(10)
                sock.connect((ns_ip, 53))
                sock.sendall(length + query)
                resp = sock.recv(4096)
                if len(resp) > 14:
                    log(f"[+] Received {len(resp)} bytes — zone transfer may be possible", "warn")
                    records.append(f"raw_response_{len(resp)}_bytes")
                else:
                    log("[-] Zone transfer refused", "ok")
            except OSError as exc:
                log(f"[-] {exc}", "muted")
            finally:
                if sock:
                    sock.close()

    if not records:
        log("[+] Zone transfer refused on all nameservers (good)", "ok")
    return records


# ---------------------------------------------------------------------------
# 9. SNMP Walker
# ---------------------------------------------------------------------------
SNMP_COMMUNITIES = ["public", "private", "community", "snmp", "default",
                    "admin", "monitor", "read", "write", "cisco", "secret"]


def snmp_walk(host: str, community: str, log: Logger) -> list[dict]:
    """Enumerate SNMP OIDs using common community strings."""
    import socket as _socket

    if not community:
        communities = SNMP_COMMUNITIES
    else:
        communities = [community]

    log(f"[*] SNMP walk on {host} ({len(communities)} community string(s))", "cyan")
    results: list[dict] = []

    def build_snmp_get(comm: str, oid: bytes = b"\x2b\x06\x01\x02\x01\x01\x01\x00") -> bytes:
        """Build a minimal SNMPv1 GET-REQUEST for sysDescr."""
        comm_bytes = comm.encode()
        # OID: 1.3.6.1.2.1.1.1.0 (sysDescr)
        varbind = b"\x30" + bytes([len(oid) + 4]) + b"\x06" + bytes([len(oid)]) + oid + b"\x05\x00"
        varbind_list = b"\x30" + bytes([len(varbind)]) + varbind
        request_id = b"\x02\x01\x01"
        error = b"\x02\x01\x00"
        error_idx = b"\x02\x01\x00"
        pdu_content = request_id + error + error_idx + varbind_list
        pdu = b"\xa0" + bytes([len(pdu_content)]) + pdu_content
        version = b"\x02\x01\x00"  # SNMPv1
        community_tlv = b"\x04" + bytes([len(comm_bytes)]) + comm_bytes
        message_content = version + community_tlv + pdu
        message = b"\x30" + bytes([len(message_content)]) + message_content
        return message

    for comm in communities:
        if _should_stop():
            break
        try:
            sock = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
            sock.settimeout(3)
            packet = build_snmp_get(comm)
            sock.sendto(packet, (host, 161))
            data, _ = sock.recvfrom(4096)
            # If we got a response, community string is valid
            log(f"[+] Community '{comm}' — {len(data)} bytes response", "ok")
            # Try to extract sysDescr string
            desc = ""
            try:
                # Find the octet string in response
                idx = data.find(b"\x04", 20)
                if idx > 0 and idx + 1 < len(data):
                    slen = data[idx + 1]
                    desc = data[idx + 2:idx + 2 + slen].decode("utf-8", errors="replace")
            except Exception as exc:
                log(f"  [-] {exc}", "muted")
            if desc:
                log(f"    sysDescr: {desc[:200]}", "info")
            results.append({"community": comm, "response_len": len(data),
                            "sysDescr": desc})
        except _socket.timeout:
            log(f"  '{comm}' — no response", "muted")
        except OSError as exc:
            log(f"  '{comm}' — {exc}", "muted")
        finally:
            try:
                sock.close()
            except Exception as exc:
                log(f"  [-] {exc}", "muted")

    log(f"[*] {len(results)} valid community string(s)", "warn" if results else "ok")
    return results


# ---------------------------------------------------------------------------
# 10. ARP Spoofing Detector
# ---------------------------------------------------------------------------
def arp_spoof_detect(interface: str, log: Logger) -> list[dict]:
    """Detect ARP spoofing by checking for duplicate MAC-to-IP mappings
    in the local ARP table."""
    import subprocess

    log("[*] ARP spoofing detection — reading ARP table", "cyan")
    conflicts: list[dict] = []

    try:
        result = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=REQUEST_TIMEOUT)
        lines = result.stdout.splitlines()
    except (OSError, subprocess.TimeoutExpired) as exc:
        log(f"[-] {exc}", "err")
        return []

    # Parse ARP table: IP → MAC mapping
    ip_to_mac: dict[str, str] = {}
    mac_to_ips: dict[str, list[str]] = {}

    for line in lines:
        parts = line.split()
        if len(parts) >= 3:
            # Windows format: IP   MAC   type
            ip_candidate = parts[0].strip("()")
            mac_candidate = ""
            for p in parts[1:]:
                if re.match(r"([0-9a-f]{2}[:-]){2,5}[0-9a-f]{2}", p, re.I):
                    mac_candidate = p.lower().replace("-", ":")
                    break
            if mac_candidate and re.match(r"\d+\.\d+\.\d+\.\d+", ip_candidate):
                ip_to_mac[ip_candidate] = mac_candidate
                mac_to_ips.setdefault(mac_candidate, []).append(ip_candidate)

    log(f"  Found {len(ip_to_mac)} ARP entries", "info")

    # Check for one MAC serving multiple IPs (potential spoofing)
    for mac, ips in mac_to_ips.items():
        if len(ips) > 1 and mac != "ff:ff:ff:ff:ff:ff":
            log(f"[!] MAC {mac} → {', '.join(ips)} (potential ARP spoof!)", "err")
            conflicts.append({"mac": mac, "ips": ips})

    if not conflicts:
        log("[+] No ARP conflicts detected", "ok")
    else:
        log(f"[!] {len(conflicts)} potential ARP spoofing conflict(s)", "warn")
    return conflicts


# ---------------------------------------------------------------------------
# 22. LDAP Anonymous Bind
# ---------------------------------------------------------------------------
def ldap_anonymous_check(host: str, port: int, log: Logger) -> dict:
    """Test if LDAP server allows anonymous binding."""
    import socket as _socket

    port = port or 389
    log(f"[*] LDAP anonymous bind test: {host}:{port}", "cyan")
    results: dict = {"host": host, "port": port, "anonymous_bind": False, "entries": []}

    try:
        # Try using ldap3 if available
        import ldap3
        server = ldap3.Server(host, port=port, get_info=ldap3.DSA)
        conn = ldap3.Connection(server, auto_bind=True)
        log("[+] Anonymous bind SUCCESSFUL!", "err")
        results["anonymous_bind"] = True

        # Try to enumerate
        try:
            conn.search("", "(objectClass=*)", search_scope=ldap3.BASE,
                        attributes=["*"])
            if conn.entries:
                for entry in conn.entries[:10]:
                    log(f"  {entry.entry_dn}", "info")
                    results["entries"].append(str(entry.entry_dn))
        except Exception as exc:
            log(f"  [-] {exc}", "muted")

        # Try common base DNs
        for base in ["dc=local", "dc=corp", "dc=domain", "dc=company"]:
            try:
                conn.search(base, "(objectClass=person)",
                            search_scope=ldap3.SUBTREE,
                            attributes=["cn", "mail", "sAMAccountName"],
                            size_limit=20)
                if conn.entries:
                    log(f"[+] Found {len(conn.entries)} entries under {base}", "err")
                    for entry in conn.entries[:5]:
                        log(f"    {entry}", "info")
                        results["entries"].append(str(entry))
                    break
            except Exception as exc:
                log(f"  [-] {exc}", "muted")
        conn.unbind()
    except ImportError:
        # Fallback: raw socket
        log("[!] ldap3 not installed — basic TCP probe only", "warn")
        sock = None
        try:
            sock = _socket.create_connection((host, port), timeout=REQUEST_TIMEOUT)
            # Send minimal LDAP bind request (anonymous)
            bind_request = (
                b"\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03\x04\x00\x80\x00"
            )
            sock.sendall(bind_request)
            sock.settimeout(5)
            resp = sock.recv(1024)
            if resp and b"\x61" in resp[:5]:
                # Check result code
                if b"\x0a\x01\x00" in resp:
                    log("[+] Anonymous bind appears successful!", "err")
                    results["anonymous_bind"] = True
                else:
                    log("[-] Bind rejected", "ok")
            else:
                log("[-] No valid LDAP response", "muted")
        except OSError as exc:
            log(f"[-] {exc}", "err")
        finally:
            if sock:
                sock.close()
    except Exception as exc:
        log(f"[-] {exc}", "err")

    return results


# ---------------------------------------------------------------------------
# 23. SMB Share Enumerator
# ---------------------------------------------------------------------------
def smb_enum(host: str, log: Logger) -> list[dict]:
    """Enumerate SMB shares via null session."""
    import subprocess
    log(f"[*] SMB share enumeration: {host}", "cyan")
    shares: list[dict] = []

    # Method 1: Try net view (Windows)
    try:
        result = subprocess.run(
            ["net", "view", f"\\\\{host}", "/all"],
            capture_output=True, text=True, timeout=15)
        if result.returncode == 0:
            in_shares = False
            for line in result.stdout.splitlines():
                stripped = line.strip()
                # Skip header/footer lines
                if not stripped or stripped.startswith("-"):
                    if stripped.startswith("-"):
                        in_shares = True  # separator marks start of share data
                    continue
                if not in_shares:
                    continue
                if stripped.lower().startswith("the command completed"):
                    break
                parts = stripped.split()
                if parts and parts[0] not in ("Share", "Shared"):
                    share_name = parts[0]
                    share_type = parts[1] if len(parts) > 1 else "?"
                    log(f"[+] \\\\{host}\\{share_name} ({share_type})", "ok")
                    shares.append({"name": share_name, "type": share_type})
        else:
            log(f"  net view failed: {result.stderr.strip()[:100]}", "muted")
    except (OSError, subprocess.TimeoutExpired) as exc:
        log(f"  net view: {exc}", "muted")

    # Method 2: Try smbclient if available
    try:
        import shutil
        if shutil.which("smbclient"):
            result = subprocess.run(
                ["smbclient", "-N", "-L", f"//{host}"],
                capture_output=True, text=True, timeout=15)
            for line in result.stdout.splitlines():
                if "Disk" in line or "IPC" in line or "Printer" in line:
                    parts = line.strip().split()
                    if parts:
                        name = parts[0]
                        if name not in [s["name"] for s in shares]:
                            shares.append({"name": name, "type": "smb"})
                            log(f"[+] //{host}/{name}", "ok")
    except (OSError, subprocess.TimeoutExpired):
        pass

    # Method 3: Direct SMB null session (port 445)
    if not shares:
        import socket as _socket
        try:
            sock = _socket.create_connection((host, 445), timeout=5)
            sock.close()
            log("  Port 445 open — SMB service available", "info")
            log("  Install 'smbclient' or 'impacket' for full enumeration", "warn")
        except OSError:
            try:
                sock = _socket.create_connection((host, 139), timeout=5)
                sock.close()
                log("  Port 139 open — NetBIOS/SMB available", "info")
            except OSError:
                log("[-] SMB ports (445/139) not reachable", "muted")

    log(f"[*] {len(shares)} share(s) found", "warn" if shares else "ok")
    return shares


# ---------------------------------------------------------------------------
# 24. Kerberos User Enumeration
# ---------------------------------------------------------------------------
def kerberos_enum(host: str, domain: str, userlist: list[str],
                  log: Logger) -> list[dict]:
    """Enumerate valid Kerberos users via AS-REQ responses."""
    import socket as _socket
    import struct as _struct

    log(f"[*] Kerberos user enumeration: {host} (domain: {domain})", "cyan")
    valid_users: list[dict] = []

    # Try using impacket if available
    try:
        from impacket.krb5.kerberosv5 import getKerberosTGT
        from impacket.krb5 import constants
        from impacket.krb5.types import Principal
        HAS_IMPACKET = True
    except ImportError:
        HAS_IMPACKET = False

    if HAS_IMPACKET:
        for username in userlist:
            if _should_stop():
                break
            try:
                principal = Principal(username, type=constants.PrincipalNameType.NT_PRINCIPAL.value)
                try:
                    getKerberosTGT(principal, "", domain,
                                   None, None, None, host)
                    log(f"[+] {username}@{domain} — VALID (got TGT!)", "err")
                    valid_users.append({"user": username, "status": "valid_tgt"})
                except Exception as e:
                    err_str = str(e)
                    if "KDC_ERR_PREAUTH_REQUIRED" in err_str:
                        log(f"[+] {username}@{domain} — VALID (preauth required)", "ok")
                        valid_users.append({"user": username, "status": "valid_preauth"})
                    elif "KDC_ERR_C_PRINCIPAL_UNKNOWN" in err_str:
                        log(f"  {username} — not found", "muted")
                    else:
                        log(f"  {username} — {err_str[:60]}", "muted")
            except Exception as exc:
                log(f"  [-] {exc}", "muted")
    else:
        log("[!] impacket not installed — basic port check only", "warn")
        try:
            sock = _socket.create_connection((host, 88), timeout=5)
            sock.close()
            log(f"[+] Kerberos port 88 is open on {host}", "info")
            log("  Install 'impacket' for user enumeration: pip install impacket", "warn")
        except OSError as exc:
            log(f"[-] Cannot reach Kerberos (port 88): {exc}", "err")

    log(f"[*] {len(valid_users)} valid user(s) found", "warn" if valid_users else "ok")
    return valid_users
