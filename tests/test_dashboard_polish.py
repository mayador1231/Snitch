"""`snitch view` opening the page it wrote. Synthetic reports only."""
import sys
import webbrowser

import pytest

from snitch import cli
from snitch.models import Finding
from tests.rep_helpers import O1, verdict
from tests.test_dashboard import (
    _browser_opens,  # noqa: F401  (autouse here too: no test opens a real browser)
    pair,
)


def ctl(cid, obj=O1, success=True):
    return Finding(cid, obj, verdict(obj, success, "x"), control=True)


# ---- auto-open ----
def run_view(monkeypatch, capsys, tmp_path, tty, *extra):
    a, b = pair(tmp_path)
    out = tmp_path / "with space" / "d.html"
    monkeypatch.setattr(sys.stdout, "isatty", lambda: tty)
    code = cli.main(["view", a, b, "--out", str(out), *extra])
    return code, capsys.readouterr().out, out


def test_on_a_terminal_the_page_opens_as_a_local_file_address(tmp_path, capsys, monkeypatch, browser_opens):
    code, printed, out = run_view(monkeypatch, capsys, tmp_path, True)
    assert code == 0 and printed.startswith(f"Dashboard written: {out.resolve()}\nReport written: ")
    assert browser_opens == [out.resolve().as_uri()] and browser_opens[0].startswith("file:")


@pytest.mark.parametrize("tty,extra", [(False, ()), (True, ("--no-open",)), (False, ("--no-open",))])
def test_no_terminal_or_no_open_opens_nothing(tmp_path, capsys, monkeypatch, browser_opens, tty, extra):
    code, printed, out = run_view(monkeypatch, capsys, tmp_path, tty, *extra)
    assert code == 0 and str(out.resolve()) in printed and browser_opens == []


@pytest.mark.parametrize("failure", [False, webbrowser.Error("no browser"), OSError("headless")])
def test_a_failed_open_keeps_the_path_and_exit_code_0(tmp_path, capsys, monkeypatch, failure):
    def broken(url, *a, **kw):
        if failure is False:
            return False
        raise failure

    monkeypatch.setattr(webbrowser, "open", broken)
    code, printed, out = run_view(monkeypatch, capsys, tmp_path, True)
    first = f"Dashboard written: {out.resolve()}\nReport written: "
    assert code == 0 and printed.startswith(first) and out.is_file()
