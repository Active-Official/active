#!/usr/bin/env python3
"""Neovim plugin smoke (TOOLING EDITOR.006).

Checks the Lua layer parses and exposes the documented commands. Uses
`luac -p` when available, then `nvim --headless` when available; with
neither toolchain it SKIPs openly (never silently passes).
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LUA = ROOT / "editors" / "neovim" / "lua" / "active.lua"
COMMANDS = [
    "ActiveCheck",
    "ActiveGraph",
    "ActiveRepair",
    "ActiveCapability",
    "ActiveMode",
]


def main() -> int:
    text = LUA.read_text(encoding="utf-8")
    for command in COMMANDS:
        if command not in text:
            print(f"NEOVIM-SMOKE: missing command {command}")
            return 1
    checked: list[str] = []
    # `luac -p` is a syntax check, not a runtime check: it runs when
    # present but never replaces the nvim execution below.
    if shutil.which("luac"):
        proc = subprocess.run(
            ["luac", "-p", str(LUA)], capture_output=True, text=True, check=False
        )
        if proc.returncode != 0:
            print(f"NEOVIM-SMOKE: luac failed: {proc.stderr[:400]}")
            return 1
        checked.append("luac parse")
    if shutil.which("nvim"):
        # Execute the module and run setup: a syntax-valid file that
        # fails at load time (or fails to register its commands) must
        # fail the smoke even though luac accepted it.
        marker = "NEOVIM-RUNTIME: OK"
        script = (
            f"lua local m = dofile([[{LUA.as_posix()}]]); "
            "assert(type(m) == 'table', 'module table'); "
            "assert(type(m.status) == 'function', 'status entry'); "
            "m.setup(); "
            "assert(vim.fn.exists(':ActiveCheck') == 2, 'ActiveCheck registered'); "
            f"print('{marker}')"
        )
        proc = subprocess.run(
            ["nvim", "--headless", "-u", "NONE", "-c", script, "-c", "qa"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        output = proc.stdout + proc.stderr
        if proc.returncode != 0 or marker not in output:
            print(f"NEOVIM-SMOKE: nvim runtime failed: {output[:400]}")
            return 1
        checked.append("nvim runtime")
    if not checked:
        print("SKIP: neither luac nor nvim installed")
        return 0
    print(f"NEOVIM-SMOKE: OK ({' + '.join(checked)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
