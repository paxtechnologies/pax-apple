# SPDX-License-Identifier: GPL-3.0-only
"""v0.8.40 (T0031, 1 Dec 2026): set-up failed with PAX-GUARD-004 because one third-party app had a
damaged Info.plist. plistlib raises xml.parsers.expat.ExpatError for malformed XML ("not
well-formed (invalid token): line 19, column 0"), which is neither ValueError nor
InvalidFileException, so SystemOps.bundle_id() crashed enforce_apps() and with it cycle(): set-up
failed, and in the running daemon every cycle stopped after the DNS settings (apps, user apps,
VPNs and the profile were never checked again).

Now: every read of a plist Pax doesn't own catches any error; an unreadable app is still checked
by its name and never gets the ChatGPT exception; each cycle step runs on its own (PAX-GUARD-019);
set-up's first check fails only for a core step (lists, forwarder, hosts, pf, dns_settings)."""
import json
import plistlib
import sys
import xml.parsers.expat
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
GUARD = HERE.parent
sys.path.insert(0, str(GUARD))
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(GUARD.parent / "common"))
import app_installs as ai  # noqa: E402
import guard_config as gc  # noqa: E402
import guard_runtime as grt  # noqa: E402
import pax_guard as pg  # noqa: E402
import pax_update as pu  # noqa: E402
from test_guard import FakeSystem, ad_list, remote  # noqa: E402
from test_v08_guard import NetSystem  # noqa: E402

CONFIG_URL = "https://pax.example.org/v1/guard/config"


def malformed_xml() -> bytes:
    """A real-looking Info.plist with a control character starting line 19 (the customer's
    traceback: 'not well-formed (invalid token): line 19, column 0')."""
    lines = ['<?xml version="1.0" encoding="UTF-8"?>',
             '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
             '<plist version="1.0">', '<dict>']
    i = 0
    while len(lines) < 18:
        lines += [f"\t<key>Key{i}</key>", f"\t<string>v{i}</string>"]
        i += 1
    lines = lines[:18]
    lines += ["\x01<key>CFBundleIdentifier</key>", "\t<string>org.torproject.torbrowser</string>",
              "</dict>", "</plist>"]
    return ("\n".join(lines) + "\n").encode()


BROKEN = {
    "malformed_xml": malformed_xml(),
    "binary_garbage": b"bplist00\xff\xfe\x00\x13\x37garbage\x00\x01\x02" * 8,
    "truncated_xml": plistlib.dumps({"CFBundleIdentifier": "com.openai.chat", "CFBundleName": "ChatGPT"})[:120],
    "not_a_dict": plistlib.dumps(["CFBundleIdentifier", "com.openai.chat"]),
    "id_not_a_string": plistlib.dumps({"CFBundleIdentifier": 42}),
}


def write_app(root: Path, fake_path: str, data: bytes) -> Path:
    real = root / fake_path.lstrip("/")
    (real / "Contents").mkdir(parents=True, exist_ok=True)
    (real / "Contents" / "Info.plist").write_bytes(data)
    return real


class DiskApps:
    """Fake Mac whose apps' Info.plist files are real files on disk, read by the REAL
    System.bundle_id / app_plist (the code that crashed)."""

    def _real(self, app_path):
        return str(self.tmp / "fs" / app_path.lstrip("/"))

    def bundle_id(self, app_path):
        return pg.System.bundle_id(self, self._real(app_path))

    def app_plist(self, app_path):
        return pg.System.app_plist(self, self._real(app_path))


class DiskSystem(DiskApps, FakeSystem):
    pass


class DiskNetSystem(DiskApps, NetSystem):
    pass


def server_guard(tmp_path, chatgpt_allowed=False):
    s = DiskSystem(tmp_path)
    c = pg.GuardConfig(server_url="https://pax.example.org/", guard_token="g" * 30,
                       profile_identifier="org.paxpeace.pax.macos-selflock.abc", user="alex")
    g = pg.Guard(c, s, state_dir=tmp_path / "state", quarantine_dir=tmp_path / "q")
    s.urls[CONFIG_URL] = remote(categories={"chatgpt_openai": not chatgpt_allowed})
    s.urls[gc.ADS_LIST_URL] = ad_list()
    s.profiles_out = "attribute: profileIdentifier: org.paxpeace.pax.macos-selflock.abc"
    return g, s


def add_app(s, path, data, bid_in_map=None):
    write_app(s.tmp / "fs", path, data)
    s.apps[path] = bid_in_map       # only list_apps/exists/move use the map; bundle_id reads the disk


# ------------------------------------------------------------------ the cause
def test_plistlib_raises_expat_error_which_is_not_a_value_error():
    with pytest.raises(xml.parsers.expat.ExpatError) as e:
        plistlib.loads(malformed_xml())
    assert not isinstance(e.value, ValueError)
    assert "line 19, column 0" in str(e.value)


@pytest.mark.parametrize("kind", sorted(BROKEN))
def test_read_plist_file_never_raises(tmp_path, kind):
    p = tmp_path / "Info.plist"
    p.write_bytes(BROKEN[kind])
    out = gc.read_plist_file(p)
    if kind == "id_not_a_string":
        assert out == {"CFBundleIdentifier": 42} and gc.plist_bundle_id(out) is None
    else:
        assert out is None
    assert gc.read_plist_file(tmp_path / "missing.plist") is None


def test_read_plist_file_refuses_huge_files(tmp_path):
    p = tmp_path / "Info.plist"
    p.write_bytes(b" " * (gc.MAX_FOREIGN_PLIST_BYTES + 1))
    assert gc.read_plist_file(p) is None


@pytest.mark.parametrize("kind", sorted(BROKEN))
def test_system_bundle_id_and_app_plist_on_damaged_apps(tmp_path, kind):
    app = write_app(tmp_path, "/Users/alex/Downloads/Broken.app", BROKEN[kind])
    assert pg.System().bundle_id(str(app)) is None
    plist = pg.System().app_plist(str(app))
    assert plist == ({"CFBundleIdentifier": 42} if kind == "id_not_a_string" else {})
    assert ai.read_plist(str(app)) == plist
    good = write_app(tmp_path, "/Applications/Good.app", plistlib.dumps({"CFBundleIdentifier": " com.x.good "}))
    assert pg.System().bundle_id(str(good)) == "com.x.good"


# ------------------------------------------------------------------ the cycle
def test_cycle_completes_with_a_damaged_app_in_downloads(tmp_path):
    g, s = server_guard(tmp_path)
    add_app(s, "/Users/alex/Downloads/Some Game.app", malformed_xml())
    add_app(s, "/Applications/Calculator2.app", plistlib.dumps({"CFBundleIdentifier": "com.example.calc"}))
    res = g.cycle()
    assert "errors" not in res
    for k in ("hosts_changed", "pf_changed", "dns_settings", "apps", "user_apps", "vpn_stopped",
              "profile_installed"):
        assert res[k] != "error", k
    assert res["profile_installed"] is True
    assert "0.0.0.0 reddit.com" in s.files[gc.HOSTS_PATH]
    assert ["/usr/sbin/scutil", "--nc", "list"] in s.commands          # VPN check reached
    assert s.moved == []                                                 # nothing wrongly quarantined


@pytest.mark.parametrize("kind", ["malformed_xml", "binary_garbage", "truncated_xml"])
def test_bypass_app_with_damaged_plist_is_still_quarantined_by_name(tmp_path, kind):
    g, s = server_guard(tmp_path)
    add_app(s, "/Users/alex/Downloads/Tor Browser.app", BROKEN[kind])
    s.procs = [(77, "/Users/alex/Downloads/Tor Browser.app/Contents/MacOS/firefox")]
    res = g.cycle()
    assert "errors" not in res
    assert 77 in s.killed
    assert [m[0] for m in s.moved] == ["/Users/alex/Downloads/Tor Browser.app"]


@pytest.mark.parametrize("kind", sorted(BROKEN))
def test_chatgpt_exception_never_applies_to_an_unreadable_app(tmp_path, kind):
    g, s = server_guard(tmp_path, chatgpt_allowed=True)
    g.sync_remote()
    assert g.chatgpt_allowed
    add_app(s, "/Applications/ChatGPT.app", BROKEN[kind])
    add_app(s, "/Users/alex/Desktop/Real/ChatGPT.app", plistlib.dumps({"CFBundleIdentifier": "com.openai.chat"}))
    s.procs = [(88, "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT")]
    g.cycle()
    assert "/Applications/ChatGPT.app" in [m[0] for m in s.moved]
    assert 88 in s.killed


def test_chatgpt_app_excepted_fails_closed_on_unknown_ids():
    chat = next(a for a in gc.REMOTE_AI_APPS if a.name == "ChatGPT")
    for bid in (None, "", "  ", 42, b"com.openai.chat"):
        assert not gc.chatgpt_app_excepted(chat, bid)
    assert gc.chatgpt_app_excepted(chat, "com.openai.chat")


def test_one_step_error_is_logged_and_the_rest_still_run(tmp_path, monkeypatch, capsys):
    g, s = server_guard(tmp_path)

    def boom():
        raise xml.parsers.expat.ExpatError("not well-formed (invalid token): line 19, column 0")
    monkeypatch.setattr(g, "enforce_apps", boom)
    res = g.cycle()
    assert res["errors"] == {"apps": "ExpatError"} and res["apps"] == "error"
    assert res["vpn_stopped"] == [] and res["profile_installed"] is True
    assert ["/usr/sbin/scutil", "--nc", "list"] in s.commands
    assert "PAX-GUARD-019 apps check error: ExpatError" in capsys.readouterr().out


def test_a_core_step_error_does_not_skip_the_others_either(tmp_path, monkeypatch):
    g, s = server_guard(tmp_path)
    add_app(s, "/Applications/Tor Browser.app", plistlib.dumps({"CFBundleIdentifier": "org.torproject.torbrowser"}))
    monkeypatch.setattr(g, "enforce_pf", lambda: (_ for _ in ()).throw(RuntimeError("pfctl gone")))
    res = g.cycle()
    assert res["errors"] == {"pf": "RuntimeError"}
    assert "0.0.0.0 reddit.com" in s.files[gc.HOSTS_PATH]
    assert [m[0] for m in s.moved] == ["/Applications/Tor Browser.app"]


def test_one_odd_app_never_stops_the_user_apps_sweep(tmp_path, monkeypatch):
    s = DiskNetSystem(tmp_path)
    c = pg.GuardConfig(profile_identifier="org.paxpeace.pax.macos-selflock.abc", user="alex", escrow_mode="local")
    g = pg.Guard(c, s, state_dir=tmp_path / "PaxGuard" / "state", quarantine_dir=tmp_path / "q")
    g.escrow.require_root = False
    add_app(s, "/Users/alex/Downloads/Odd.app", malformed_xml())
    add_app(s, "/Applications/Blocked.app", plistlib.dumps({"CFBundleIdentifier": "com.example.blocked"}))
    g.blocklist.add_app({"bundle_id": "com.example.blocked", "name": "Blocked", "team_id": "", "signing_id": "",
                         "executable": "", "added_at": s.now()})
    real = g.app_identity

    def identity(path, fresh=False):
        if path.endswith("Odd.app"):
            raise OSError("codesign hung")
        return real(path, fresh)
    monkeypatch.setattr(g, "app_identity", identity)
    res = g.cycle()
    assert "errors" not in res
    assert "/Applications/Blocked.app" in [m[0] for m in s.moved]


# ------------------------------------------------------------------ set-up's first check ("once")
def test_once_succeeds_with_a_damaged_third_party_app(tmp_path, capsys):
    g, s = server_guard(tmp_path)
    add_app(s, "/Users/alex/Downloads/Some Game.app", malformed_xml())
    add_app(s, "/Users/alex/Downloads/Tor Browser.app", malformed_xml())
    assert pg.run_once(g) == 0
    out = capsys.readouterr()
    assert "PAX-GUARD-004" not in out.err
    assert json.loads(out.out.strip().splitlines()[-1])["hosts_changed"] is True
    assert "/Users/alex/Downloads/Tor Browser.app" in [m[0] for m in s.moved]


@pytest.mark.parametrize("step", ["apps", "user_apps", "vpn", "profile"])
def test_once_carries_on_when_a_sweep_step_fails(tmp_path, monkeypatch, capsys, step):
    g, s = server_guard(tmp_path)
    fn = {"apps": "enforce_apps", "user_apps": "enforce_user_apps", "vpn": "enforce_vpn",
          "profile": "check_profile"}[step]
    monkeypatch.setattr(g, fn, lambda: (_ for _ in ()).throw(RuntimeError("x")))
    assert pg.run_once(g) == 0
    assert "PAX-GUARD-019" in capsys.readouterr().out


@pytest.mark.parametrize("step,fn", [("hosts", "enforce_hosts"), ("pf", "enforce_pf"),
                                     ("dns_settings", "enforce_dns_settings"),
                                     ("forwarder", "update_forwarder_policy")])
def test_once_still_fails_when_a_core_step_fails(tmp_path, monkeypatch, capsys, step, fn):
    g, s = server_guard(tmp_path)
    monkeypatch.setattr(g, fn, lambda: (_ for _ in ()).throw(RuntimeError("x")))
    assert pg.run_once(g) == 1
    assert f"PAX-GUARD-004: first enforcement cycle failed ({step})" in capsys.readouterr().err


def test_once_fails_when_the_forced_list_refresh_fails(tmp_path, monkeypatch, capsys):
    g, s = server_guard(tmp_path)

    def bad(force=False, ads_only=False):
        raise RuntimeError("disk full")
    monkeypatch.setattr(g, "refresh_lists", bad)
    assert pg.run_once(g) == 1
    assert "PAX-GUARD-004: first enforcement cycle failed (lists)" in capsys.readouterr().err


def test_core_steps_are_the_protection_itself():
    assert set(pg.CORE_CYCLE_STEPS) == {"lists", "forwarder", "hosts", "pf", "dns_settings"}


# ------------------------------------------------------------------ the other readers
@pytest.mark.parametrize("kind", sorted(BROKEN))
def test_update_with_damaged_info_plist_is_refused(tmp_path, kind):
    up = pu.Updater(object(), tmp_path / "state", "0.8.39", log=lambda m: None, notify=lambda m: None,
                    app_path=tmp_path / "Applications" / "Pax.app", guard_bin=tmp_path / "bin",
                    updates_dir=tmp_path / "updates")
    new = write_app(tmp_path, "/staging/Pax.app", BROKEN[kind])
    with pytest.raises(pu.UpdateError) as e:
        up.verify_bundle(new, "0.8.40")
    assert e.value.code == "PAX-UPDATE-005"


@pytest.mark.parametrize("kind", ["malformed_xml", "binary_garbage", "truncated_xml", "not_a_dict"])
def test_restore_refuses_a_download_with_damaged_info_plist(tmp_path, kind):
    from test_v0835_pax_app_heal import Sys, publish, updater

    class BrokenDownload(Sys):
        def run(self, args, stdin=None, timeout=30):
            out = super().run(args, stdin, timeout)
            if args[:3] == ["/usr/bin/ditto", "-x", "-k"]:
                (Path(args[-1]) / "Pax.app" / "Contents" / "Info.plist").write_bytes(BROKEN[kind])
            return out
    s = BrokenDownload()
    publish(s)
    up, app = updater(tmp_path, s)
    with pytest.raises(pu.UpdateError) as e:
        up.restore_app(up.fetch_manifest())
    assert e.value.code == "PAX-UPDATE-005" and not app.exists()


@pytest.mark.parametrize("kind", sorted(BROKEN))
def test_launcher_plist_unreadable_means_rewrite(tmp_path, kind):
    rt = grt.Runtime(object(), base=tmp_path / "PaxGuard", app_path=tmp_path / "Pax.app", log=lambda m: None,
                     chown=False)
    p = tmp_path / "org.paxpeace.pax-guard.plist"
    p.write_bytes(BROKEN[kind])
    assert rt.plist_is_current(p) is False


def test_damaged_app_inside_a_package_is_refused(tmp_path):
    app = write_app(tmp_path, "/payload/Applications/Thing.app", malformed_xml())
    appex = write_app(tmp_path, "/payload/Applications/Ok.app/Contents/PlugIns/Net.appex", malformed_xml())
    assert ai.plist_damaged(str(app)) and ai.plist_damaged(str(appex))
    ok = write_app(tmp_path, "/payload/Applications/Fine.app", plistlib.dumps({"CFBundleIdentifier": "com.x.fine"}))
    assert not ai.plist_damaged(str(ok))
    assert not ai.plist_damaged(str(tmp_path / "nowhere.app"))      # missing isn't "damaged"
    inst = object.__new__(ai.AppInstaller)       # the check refuses before touching any state
    with pytest.raises(ai.InstallError) as e:
        inst._check_payload_app(str(app), "/Applications/Thing.app", "TEAMID1234", [], top=True)
    assert e.value.code == ai.PKG_CONTENTS
