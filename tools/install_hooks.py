#!/usr/bin/env python3
"""Point git at the committed hooks. Run once per clone: python tools/install_hooks.py"""
import pathlib, subprocess
root = pathlib.Path(__file__).resolve().parent.parent
subprocess.run(["git", "config", "core.hooksPath", ".githooks"], cwd=root, check=True)
for hook in (root / ".githooks").iterdir():
    hook.chmod(0o755)
print("hooks installed: .githooks (pre-commit, pre-push run tools/check.py)")
