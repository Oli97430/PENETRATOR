"""Backwards-compatibility shim.

The former monolithic ``advanced`` module was split by domain into
``web_attacks``, ``net_proto``, ``cloud``, ``crypto`` and ``recon_advanced``.
Every public name those modules define is re-exported here so existing imports
like ``from gui.engine.advanced import cors_test`` (and constants such as
``WAF_SIGNATURES``) keep working unchanged.
"""
from gui.engine._core import *          # noqa: F401,F403
from gui.engine.web_attacks import *    # noqa: F401,F403
from gui.engine.net_proto import *      # noqa: F401,F403
from gui.engine.cloud import *          # noqa: F401,F403
from gui.engine.crypto import *         # noqa: F401,F403
from gui.engine.recon_advanced import * # noqa: F401,F403
