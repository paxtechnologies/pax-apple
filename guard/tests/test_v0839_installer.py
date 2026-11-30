# SPDX-License-Identifier: GPL-3.0-only
"""v0.8.39 (T0031): pax-guard-install.sh keeps its promise to leave nothing loaded.

Once it has started copying files, any failure (a die with its PAX-GUARD code, or any other
error under `set -e`) runs undo_partial from the EXIT trap: the daemon is booted out, the
first cycle's hosts block, pf anchor and DNS settings are put back, quarantined apps are
moved out, and the plist, login agents and /Library/PaxGuard are removed. It never touches
accounts or profiles (the app's rollback does those and checks the result)."""
import re
from pathlib import Path

SCRIPT = (Path(__file__).resolve().parents[1] / "scripts" / "pax-guard-install.sh").read_text()


def _func(name: str) -> str:
    m = re.search(rf"^{name}\(\) \{{\n(.*?)^\}}\n", SCRIPT, re.S | re.M)
    assert m, name
    return m.group(1)


def test_trap_is_set_before_anything_is_copied():
    trap = SCRIPT.index("trap on_exit EXIT")
    started = SCRIPT.index("STARTED=1")
    first_copy = SCRIPT.index('install -d -o root -g wheel -m 0755 "$DEST" "$DEST/bin"')
    assert trap < started < first_copy
    # Nothing is copied before STARTED=1.
    assert "install -o root" not in SCRIPT[:started]


def test_undo_runs_only_on_failure_after_start():
    body = _func("on_exit")
    assert "local rc=$?" in body and "trap - EXIT" in body
    assert '$rc -ne 0 && "$STARTED" == 1' in body and "undo_partial" in body
    assert 'exit "$rc"' in body          # the original exit status (and its code line) stays


def test_undo_removes_everything_it_installed():
    body = _func("undo_partial")
    for needle in ('launchctl bootout "system/${LABEL}"', "pax-guard-launch.sh\" uninstall",
                   "# BEGIN PAX (managed by pax-guard", "pfctl -a com.apple/250.org.paxpeace.pax -F all",
                   "-setdnsservers", "Pax quarantine", 'rm -f "$PLIST"', "org.paxpeace.pax-login.plist",
                   "org.paxpeace.pax-installs.plist", 'rm -rf "$DEST"'):
        assert needle in body, needle
    # It checks the result and says so, rather than claiming success.
    assert "couldn't fully undo the partial install" in body and "partial install undone" in body


def test_undo_never_touches_accounts_or_profiles():
    body = _func("undo_partial")
    for forbidden in ("dseditgroup", "sysadminctl", "dscl", "/usr/bin/profiles", "fdesetup"):
        assert forbidden not in body, forbidden


def test_error_codes_are_kept():
    for code in ("PAX-GUARD-001", "PAX-GUARD-002", "PAX-GUARD-003", "PAX-GUARD-004", "PAX-GUARD-005"):
        assert code in SCRIPT, code
