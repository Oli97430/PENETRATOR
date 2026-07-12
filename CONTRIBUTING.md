# Contributing to PENETRATOR

Thanks for your interest in improving PENETRATOR! This document explains how to
get a working dev environment, the project's coding conventions, and how to
submit changes.

---

## 🛠️  Dev setup

```powershell
# clone
git clone https://github.com/Oli97430/PENETRATOR.git
cd PENETRATOR

# install
install.bat                    # one-click
# or, manually:
pip install -r requirements.txt
pip install ruff pytest pip-audit pre-commit
pre-commit install             # enable git hooks

# run
python penetrator.py           # GUI
python penetrator_cli.py       # classic CLI

# test
python -m pytest tests/ -v
python tests/check_locales.py  # verify locales are complete
```

---

## 🧱 Project layout

```
core/            # CLI helpers (banner, i18n, menu, utils)
gui/             # CustomTkinter GUI
  app.py         # main App shell (sidebar + header + content + log + status bar)
  engine/        # pure-logic package (15 sub-modules), each fn takes a `log(msg, tag)` callback
                 #   __init__.py re-exports every public name; sub-modules include
                 #   _core, recon, passwords, web, forensic, osint, network, async_scan,
                 #   advanced, automation, integrations, defense, auth, discovery, reporting
  tools.py       # one frame builder per category (assembles InputForms)
  widgets.py     # reusable widgets
  theme.py       # palette, fonts, geometry constants
penetrator_api.py # REST API + /ws/scan WebSocket (FastAPI)
modules/         # CLI tool modules (one per category)
locales/         # en.json / fr.json / zh.json / es.json / de.json
docs/            # GitHub Pages site (index.html landing page, dashboard.html)
assets/          # logo.svg, logo.ico, screenshots
tests/           # pytest suite + locale checker
```

---

## ✍️  Adding a new tool

1. Add the **pure-logic function** to the appropriate `gui/engine/` sub-module
   (e.g. `web.py`, `network.py`, `advanced.py`, `discovery.py`, …). It must accept
   a `log: Callable[..., None]` callback as last argument and call it for output.
   Pure logic = no `print`, no `input`, no `tkinter`. The engine is a package —
   `gui/engine/__init__.py` re-exports every public name, so it stays importable
   as `from gui.engine import your_func` with no extra wiring.
2. Add **i18n keys** in all five locales (`en.json`, `fr.json`, `zh.json`,
   `es.json`, `de.json`) under the appropriate `modules.<category>.*` section.
3. In `gui/tools.py`, register a `ToolCard` in the category's builder with a
   list of `FormField` and an `on_run` callback that calls your engine function.
4. (Optional) In `modules/<category>.py`, add a CLI menu item that calls the
   same engine function.
5. Add at least one test covering the pure-logic function. Engine tests live in
   `tests/test_engine.py`, `tests/test_engine_coverage.py`, and
   `tests/test_engine_mocked.py` (network-mocked); API/DB/CLI/plugin tests live
   in `tests/test_api.py`, `tests/test_db.py`, `tests/test_cli.py`, and
   `tests/test_plugins.py`. New engine functions usually go in
   `tests/test_engine_mocked.py`.

---

## 🌍 Adding a new language

PENETRATOR currently ships five locales: **en, fr, zh, es, de**. To add another:

1. Copy `locales/en.json` → `locales/<code>.json` (e.g., `it.json`).
2. Translate every string. Run `python tests/check_locales.py` to verify
   no key is missing.
3. Update `core/i18n.py::I18n.SUPPORTED` and `gui/app.py::LANG_LABELS`.
4. Open a PR — the CI will validate completeness.

---

## ✅ Coding conventions

- **Python 3.9+**. We use `from __future__ import annotations` everywhere.
- **Format / lint** via `ruff` (configured in `pyproject.toml`).
- **No new top-level prints**. Engine functions speak only via the `log` callback.
- **No new external binary requirements** unless gracefully degraded with
  `shutil.which` and a clear "missing tool" message.
- **No phishing kits, hidden RATs, keyloggers, spycams, DDoS tools** — these
  categories are intentionally excluded; PRs adding them will be rejected.

---

## 🚀 Pull requests

- **One topic per PR.** Easier to review & revert.
- **Update CHANGELOG.md** under `[Unreleased]`.
- **Pass CI green.** The CI runs compile-check, ruff (advisory), mypy (advisory),
  pytest with a **60% coverage gate** (`--cov-fail-under=60`), and the locale
  check on Python 3.10, 3.11 and 3.12.
- **Be friendly.** First-time contributors get extra patience.

---

## ⚖️  Legal

By contributing you affirm your code is **your work** (or properly attributed),
that you have the right to license it under MIT, and that you understand
PENETRATOR is a tool for **education / authorized pentest / CTF** — your
contribution must respect that scope.

Thanks for making PENETRATOR better! 🗡️
