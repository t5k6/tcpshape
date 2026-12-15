from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from tcpshape import __version__
from tcpshape.cli import main


def test_no_args(capsys):
    assert main([]) == 2


def test_help(capsys):
    assert main(["-h"]) == 0
    assert main(["--help"]) == 0


def test_unknown(capsys):
    assert main(["bogus"]) == 2


def test_version(capsys):
    assert main(["--version"]) == 0
    assert __version__ in capsys.readouterr().out
    assert main(["-V"]) == 0


def test_module_smoke():
    src = Path(__file__).resolve().parent.parent / "src"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(src) + os.pathsep + env.get("PYTHONPATH", "")
    result = subprocess.run(
        [sys.executable, "-m", "tcpshape", "--help"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert result.returncode == 0


def test_dispatch_forwards_to_command(monkeypatch):
    calls = []
    monkeypatch.setitem(
        main.__globals__["COMMANDS"], "profile", lambda rest: calls.append(rest) or 7
    )
    assert main(["profile", "--help"]) == 7
    assert calls == [["--help"]]
