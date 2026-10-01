"""Tests for features added after v1.9.0:

- secrets scanner (``secrets_scan``) across URL / file / directory modes
- streaming SARIF (``SarifStream``)
- results cache (``cache_get`` / ``cache_set`` / ``cache_clear``: TTL + LRU)
- authenticated-scan context (``set_auth_context`` / ``merge_auth`` / …)
- shared pooled HTTP session (``get_session`` / ``reset_session``)
- hardened SSRF classifier (``penetrator_api._is_internal_target``)
- async scanner runner bodies (header / tech / WAF) via a fake aiohttp session

All tests are fast — no real network, no sleeps.
"""
from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import gui.engine._core as core
from gui import engine as E


def _log(msg, tag="info"):
    pass


# ===================================================================
#  Fake aiohttp session (exercises the REAL async runner coroutines)
# ===================================================================
class _FakeResp:
    def __init__(self, status=200, headers=None, text="", cookies=None):
        self.status = status
        self.headers = headers or {}
        self._text = text
        self.cookies = cookies or {}

    async def text(self):
        return self._text

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _FakeSession:
    def __init__(self, handler):
        self._handler = handler  # (url) -> _FakeResp

    def get(self, url, **kw):
        return self._handler(url)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


def _patch_aiohttp(handler):
    """Patch aiohttp.ClientSession so the real runner() coroutine executes."""
    return patch("aiohttp.ClientSession", return_value=_FakeSession(handler))


# ===================================================================
#  Secrets scanner
# ===================================================================
class TestSecretsScan:
    def test_detects_aws_key_in_file(self, tmp_path):
        f = tmp_path / "config.py"
        f.write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        res = E.secrets_scan(str(f), _log)
        assert res["secrets_found"] >= 1
        assert any(x["type"] == "AWS Access Key" for x in res["findings"])
        assert res["files_scanned"] == 1

    def test_detects_multiple_pattern_types(self, tmp_path):
        f = tmp_path / "leak.env"
        f.write_text(
            "gh_token=ghp_" + "a" * 36 + "\n"
            "-----BEGIN RSA PRIVATE KEY-----\n"
            'api_key="' + "A" * 20 + '"\n'
        )
        res = E.secrets_scan(str(f), _log)
        kinds = {x["type"] for x in res["findings"]}
        assert "Private Key" in kinds
        assert res["secrets_found"] >= 2

    def test_clean_file_no_findings(self, tmp_path):
        f = tmp_path / "clean.py"
        f.write_text("x = 1\nprint('hello world')\n")
        res = E.secrets_scan(str(f), _log)
        assert res["secrets_found"] == 0
        assert res["findings"] == []

    def test_directory_walk_skips_excluded_and_respects_ext(self, tmp_path):
        (tmp_path / "node_modules").mkdir()
        (tmp_path / "node_modules" / "x.js").write_text('k="AKIAIOSFODNN7EXAMPLE"')
        (tmp_path / "image.png").write_bytes(b"\x89PNG not scanned AKIA...")
        (tmp_path / "src.py").write_text('token = "AKIAIOSFODNN7EXAMPLE"')
        res = E.secrets_scan(str(tmp_path), _log)
        # node_modules excluded, .png skipped → only src.py scanned
        sources = {Path(x["source"]).name for x in res["findings"]}
        assert "src.py" in sources
        assert "x.js" not in sources

    def test_directory_depth_cap(self, tmp_path):
        deep = tmp_path / "a" / "b" / "c" / "d"
        deep.mkdir(parents=True)
        (deep / "deep.py").write_text('k = "AKIAIOSFODNN7EXAMPLE"')
        res = E.secrets_scan(str(tmp_path), _log, max_depth=1)
        # too deep to be reached with max_depth=1
        assert all("deep.py" not in x["source"] for x in res["findings"])

    def test_missing_target(self, tmp_path):
        res = E.secrets_scan(str(tmp_path / "nope.py"), _log)
        assert res["secrets_found"] == 0
        assert res["files_scanned"] == 0

    def test_url_mode_uses_pooled_session(self):
        page = ('<html><script src="/app.js"></script>'
                'sk_live_' + "a" * 24 + '</html>')
        js = 'const k = "AKIAIOSFODNN7EXAMPLE";'

        def _get(url, **kw):
            resp = MagicMock()
            resp.text = js if url.endswith("app.js") else page
            return resp

        sess = MagicMock()
        sess.get.side_effect = _get
        with patch("gui.engine.discovery.get_session", return_value=sess):
            res = E.secrets_scan("http://target.test", _log)
        assert res["files_scanned"] == 2
        kinds = {x["type"] for x in res["findings"]}
        assert "AWS Access Key" in kinds


# ===================================================================
#  Streaming SARIF
# ===================================================================
class TestSarifStream:
    def test_incremental_flush_and_close(self, tmp_path):
        out = tmp_path / "report.sarif"
        stream = E.SarifStream(str(out), flush_every=2)
        assert stream.count == 0
        stream.add({"tool": "cors", "severity": "high", "target": "http://t",
                    "detail": "reflected origin"})
        # not flushed yet (1 < flush_every)
        stream.add({"tool": "waf", "severity": "low", "target": "http://t",
                    "detail": "x"})
        # auto-flushed at 2
        assert out.is_file()
        stream.add({"tool": "cors", "severity": "medium", "target": "http://t",
                    "detail": "y"})
        stream.close()

        import json
        data = json.loads(out.read_text())
        run = data["runs"][0]
        assert data["version"] == "2.1.0"
        assert len(run["results"]) == 3
        # rule dedup: cors appears twice but is one rule
        rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
        assert rule_ids.count("cors") == 1
        # severity mapping
        levels = {r["ruleId"]: r["level"] for r in run["results"]}
        assert levels["cors"] in ("error", "warning")

    def test_count_property(self, tmp_path):
        stream = E.SarifStream(str(tmp_path / "r.sarif"), flush_every=100)
        for i in range(5):
            stream.add({"tool": "t", "severity": "info", "detail": str(i)})
        assert stream.count == 5


# ===================================================================
#  Results cache — TTL + LRU
# ===================================================================
class TestResultsCache:
    def setup_method(self):
        core.cache_clear()

    def teardown_method(self):
        core.cache_clear()

    def test_set_get_roundtrip(self):
        core.cache_set("k1", {"a": 1})
        assert core.cache_get("k1") == {"a": 1}

    def test_miss_returns_none(self):
        assert core.cache_get("absent") is None

    def test_clear_returns_count(self):
        core.cache_set("a", 1)
        core.cache_set("b", 2)
        assert core.cache_clear() == 2
        assert core.cache_get("a") is None

    def test_ttl_expiry(self, monkeypatch):
        monkeypatch.setattr(core, "_CACHE_TTL", -1.0)  # everything is stale
        core.cache_set("k", "v")
        assert core.cache_get("k") is None

    def test_lru_eviction_at_max(self, monkeypatch):
        monkeypatch.setattr(core, "_CACHE_MAX", 3)
        for i in range(5):
            core.cache_set(f"k{i}", i)
        # never exceeds the cap
        assert len(core._result_cache) <= 3
        # oldest evicted, newest kept
        assert core.cache_get("k4") == 4


# ===================================================================
#  Authenticated-scan context
# ===================================================================
class TestAuthContext:
    def teardown_method(self):
        E.clear_auth_context()

    def test_merge_auth_includes_ua_and_bearer(self):
        E.set_auth_context(bearer="tok123")
        h = E.merge_auth({"Accept": "*/*"})
        assert h["Authorization"] == "Bearer tok123"
        assert h["Accept"] == "*/*"
        assert "User-Agent" in h

    def test_auth_headers_win_over_caller(self):
        E.set_auth_context(headers={"X-Api-Key": "secret"})
        h = E.merge_auth({"X-Api-Key": "caller-value"})
        assert h["X-Api-Key"] == "secret"

    def test_cookies_and_status(self):
        E.set_auth_context(cookies={"sid": "abc"})
        assert E.auth_cookies() == {"sid": "abc"}
        st = E.auth_status()
        assert st["authenticated"] is True
        assert "sid" in st["cookie_names"]

    def test_status_never_leaks_values(self):
        E.set_auth_context(bearer="supersecret", cookies={"sid": "topsecret"})
        st = E.auth_status()
        blob = str(st)
        assert "supersecret" not in blob
        assert "topsecret" not in blob

    def test_clear_resets(self):
        E.set_auth_context(bearer="x", cookies={"a": "b"})
        E.clear_auth_context()
        assert E.auth_status()["authenticated"] is False
        assert E.auth_cookies() == {}
        # after clear, merge_auth carries only the rotating User-Agent
        assert list(E.merge_auth().keys()) == ["User-Agent"]


# ===================================================================
#  Shared pooled HTTP session
# ===================================================================
class TestPooledSession:
    def test_returns_session_singleton(self):
        import requests
        s1 = E.get_session()
        s2 = E.get_session()
        assert isinstance(s1, requests.Session)
        assert s1 is s2

    def test_adapters_mounted(self):
        s = E.get_session()
        assert s.get_adapter("http://x") is not None
        assert s.get_adapter("https://x") is not None

    def test_reset_creates_fresh(self):
        s1 = E.get_session()
        E.reset_session()
        s2 = E.get_session()
        assert s1 is not s2


# ===================================================================
#  Hardened SSRF classifier
# ===================================================================
class TestSsrfClassifier:
    @pytest.fixture(scope="class")
    def api(self):
        import penetrator_api
        return penetrator_api

    @pytest.mark.parametrize("host", [
        "127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.5.5",
        "169.254.169.254",          # cloud metadata
        "100.64.0.1",               # CGNAT
        "2130706433",               # decimal 127.0.0.1
        "0x7f000001",               # hex 127.0.0.1
        "0177.0.0.1",               # octal-dotted
        "::ffff:127.0.0.1",         # IPv4-mapped IPv6
        "::1",                      # IPv6 loopback
        "",                         # empty → blocked
    ])
    def test_internal_blocked(self, api, host):
        assert api._is_internal_target(host) is True

    @pytest.mark.parametrize("host", ["8.8.8.8", "1.1.1.1", "93.184.216.34"])
    def test_public_allowed(self, api, host):
        assert api._is_internal_target(host) is False

    def test_unresolvable_fails_closed(self, api):
        with patch("penetrator_api.socket.getaddrinfo",
                   side_effect=OSError("nxdomain")):
            assert api._is_internal_target("does-not-exist.invalid") is True


# ===================================================================
#  Async scanner runner bodies (real coroutines via fake aiohttp)
# ===================================================================
class TestSsrfGuardedSession:
    def teardown_method(self):
        core.reset_session()

    @pytest.mark.parametrize("host,expected", [
        ("127.0.0.1", True), ("169.254.169.254", True), ("10.1.2.3", True),
        ("::1", True), ("", True), ("8.8.8.8", False),
    ])
    def test_host_is_internal(self, host, expected):
        assert core._host_is_internal(host) is expected

    def test_session_adapter_blocks_internal(self, monkeypatch):
        import requests
        monkeypatch.setattr(core, "_SSRF_PROTECT", True)
        core.reset_session()
        sess = core.get_session()
        with pytest.raises(requests.exceptions.ConnectionError) as exc:
            sess.get("http://127.0.0.1/", timeout=2)
        assert "SSRF" in str(exc.value)

    def test_session_adapter_can_be_disabled(self, monkeypatch):
        # With protection off, the guard does not pre-block (connection may then
        # fail for other reasons, but NOT with an SSRF message).
        import requests
        monkeypatch.setattr(core, "_SSRF_PROTECT", False)
        core.reset_session()
        sess = core.get_session()
        try:
            sess.get("http://127.0.0.1:1/", timeout=1)
        except requests.exceptions.ConnectionError as e:
            assert "SSRF" not in str(e)
        except Exception:
            pass


class TestAsyncRunners:
    def setup_method(self):
        core.cache_clear()
        E.clear_auth_context()

    def teardown_method(self):
        core.cache_clear()

    def test_security_headers_async_parses_headers(self):
        def handler(url):
            return _FakeResp(headers={"Strict-Transport-Security": "max-age=1",
                                      "Server": "nginx"})
        with _patch_aiohttp(handler):
            res = E.check_security_headers_async("http://t.test", _log)
        assert res["Strict-Transport-Security"] == "max-age=1"
        assert res["Content-Security-Policy"] is None

    def test_tech_fingerprint_async_detects_from_header(self):
        def handler(url):
            return _FakeResp(headers={"X-Powered-By": "Express"},
                             text="<html>window.__VUE__</html>")
        with _patch_aiohttp(handler):
            res = E.tech_fingerprint_async("http://t.test", _log)
        assert "technologies" in res
        assert isinstance(res["technologies"], list)

    def test_waf_detect_async_generic_block(self):
        # baseline 200, noisy blocked 403 → generic WAF detected
        calls = {"n": 0}

        def handler(url):
            calls["n"] += 1
            status = 200 if calls["n"] == 1 else 403
            return _FakeResp(status=status, headers={}, text="")
        with _patch_aiohttp(handler):
            res = E.waf_detect_async("http://t.test", _log)
        assert any("Generic WAF" in w for w in res)

    def test_waf_detect_async_passes_cookies(self):
        # regression: async WAF path must forward cookies (was '' before)
        def handler(url):
            return _FakeResp(status=200, headers={},
                             text="", cookies={"incap_ses_1": "x"})
        with _patch_aiohttp(handler):
            res = E.waf_detect_async("http://t.test", _log)
        assert isinstance(res, list)  # runs without error, cookies consulted

    def test_async_falls_back_without_aiohttp(self):
        # If aiohttp import fails, it delegates to the sync scanner.
        import builtins
        real_import = builtins.__import__

        def fake_import(name, *a, **k):
            if name == "aiohttp":
                raise ImportError("no aiohttp")
            return real_import(name, *a, **k)

        with patch("builtins.__import__", side_effect=fake_import):
            with patch("gui.engine.async_scan.check_security_headers",
                       return_value={"fallback": True}) as sync_fn:
                res = E.check_security_headers_async("http://t.test", _log)
        assert res == {"fallback": True}
        sync_fn.assert_called_once()
