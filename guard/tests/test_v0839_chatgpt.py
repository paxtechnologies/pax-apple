# SPDX-License-Identifier: GPL-3.0-only
"""v0.8.39 (Ruben, 30 Nov 2026): the one named exception "ChatGPT and OpenAI" on the Mac.

Blocked by default. Allowing it waits the full turn-off wait with the trusted person told
first (fail closed); blocking again is instant. It frees exactly ChatGPT's and OpenAI's
names (pax_restricted.chatgpt_covers) and the ChatGPT app, never any other remote AI
browser or always-blocked site; the restricted-content rules still win; filter packs can
neither switch it on nor override it while it is on."""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
GUARD = HERE.parent
sys.path.insert(0, str(GUARD))
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(GUARD.parent / "common"))
import app_installs as ai  # noqa: E402
import dns_forwarder as dnsf  # noqa: E402
import filter_lists as fl  # noqa: E402
import guard_config as gc  # noqa: E402
import pax_restricted as pr  # noqa: E402
from domain_matcher import SmallSuffixSet, SuffixMatcher  # noqa: E402
from test_guard import make_guard, remote  # noqa: E402
from test_v0812_pax_max import Partner  # noqa: E402
from test_v081_restricted import MESSAGE, FakeCleanBrowsing, allow  # noqa: E402
from test_v08_guard import local_guard  # noqa: E402

CHATGPT_NAMES = ["chatgpt.com", "www.chatgpt.com", "chat.openai.com", "openai.com", "platform.openai.com",
                 "api.openai.com", "cdn.oaistatic.com", "files.oaiusercontent.com"]


def setting(g, **kw):
    return g.handle_request({"cmd": "settings.set", **kw}, 501)


def pack_filters(restricted_names=("openai.com", "manus.im", "restricted-example.test"), block=()):
    """A filter pack like the live one: pax-block (restricted) carries openai.com
    (lists/pax-always.txt) next to other names."""
    return fl.FilterSet(block=[SuffixMatcher.from_domains(list(block))] if block else [],
                        allow=SmallSuffixSet([]), safesearch={},
                        restricted=[SuffixMatcher.from_domains(list(restricted_names))])


def guard_with_pack(tmp_path, filters=None):
    g, s = local_guard(tmp_path)
    g.forwarder = dnsf.Forwarder([FakeCleanBrowsing()], filters or pack_filters(), g.forwarder_policy(),
                                 log=lambda m: None)
    return g, s


def allow_now(g, s):
    """Ask, then let the full wait pass."""
    r = setting(g, chatgpt_openai=True)
    assert r["ok"], r
    s.t += g._wait_seconds() + 1
    g.cycle()
    return r


def hosts_names(s):
    return {line.split()[1] for line in s.files[gc.HOSTS_PATH].splitlines()
            if line.startswith("0.0.0.0 ")}


def test_blocked_by_default(tmp_path):
    g, s = guard_with_pack(tmp_path)
    v = g.settings_view()["chatgpt_openai"]
    assert v == {"allowed": False, "local": True, "pending": None, "title": "ChatGPT and OpenAI"}
    for n in CHATGPT_NAMES + ["manus.im"]:
        assert g.forwarder.decide(n)[0] == "block", n
    g.cycle()
    assert {"chatgpt.com", "chat.openai.com", "oaistatic.com", "manus.im"} <= hosts_names(s)


def test_allowing_waits_the_full_turn_off_wait_then_frees_only_these_names(tmp_path):
    g, s = guard_with_pack(tmp_path)
    r = setting(g, chatgpt_openai=True)
    assert r["ok"] and r["request"]["action"] == "chatgpt_allow"
    assert r["request"]["seconds_remaining"] == g._wait_seconds()
    assert r["settings"]["chatgpt_openai"]["pending"]["request_id"] == r["request"]["request_id"]
    # Still blocked for the whole wait, however often pax-guard runs.
    s.t += g._wait_seconds() - 5
    g.cycle()
    assert g.chatgpt_allowed is False
    g.forwarder.set_policy(g.forwarder_policy())
    assert g.forwarder.decide("chatgpt.com")[0] == "block"
    s.t += 10
    g.cycle()
    assert g.chatgpt_allowed is True
    g.forwarder.set_policy(g.forwarder_policy())
    for n in CHATGPT_NAMES:
        assert g.forwarder.decide(n)[0] == "forward", n
    # Nothing else moves: the other remote AI browser, pack restricted names, look-alikes.
    for n in ("manus.im", "api.manus.im", "restricted-example.test", "chatgpt.com.example"):
        assert g.forwarder.decide(n)[0] == "block" or n == "chatgpt.com.example", n
    names = hosts_names(s)
    assert "manus.im" in names
    assert not any(pr.chatgpt_covers(n) for n in names)
    log = str(g.tamper_log.entries(50))
    assert "setting:chatgpt_openai_requested" in log and "setting:chatgpt_openai" in log


def test_blocking_again_is_instant_and_cancels_a_wait(tmp_path):
    g, s = guard_with_pack(tmp_path)
    allow_now(g, s)
    assert g.chatgpt_allowed is True
    r = setting(g, chatgpt_openai=False)
    assert r["ok"] and r["settings"]["chatgpt_openai"]["allowed"] is False
    assert g.forwarder.decide("chatgpt.com")[0] == "block"        # no cycle needed
    assert "chatgpt.com" in hosts_names(s)
    # A waiting request is cancelled by blocking again and never applies.
    setting(g, chatgpt_openai=True)
    setting(g, chatgpt_openai=False)
    assert g.settings_view()["chatgpt_openai"]["pending"] is None
    s.t += 10 * g._wait_seconds()
    g.cycle()
    assert g.chatgpt_allowed is False


def test_partner_is_told_first_and_a_failed_email_starts_nothing(tmp_path):
    g, s = guard_with_pack(tmp_path)
    g.blocklist.partner = Partner(ok=False)
    r = setting(g, chatgpt_openai=True)
    assert r["ok"] is False and r["code"] == "PAX-ESCROW-010"
    s.t += 10 * g._wait_seconds()
    g.cycle()
    assert g.chatgpt_allowed is False
    ok = Partner(ok=True)
    g2, s2 = guard_with_pack(tmp_path / "two")
    g2.blocklist.partner = ok
    assert setting(g2, chatgpt_openai=True)["ok"]
    assert ok.sent and ok.sent[0][0] == "blocklist_chatgpt_allow_requested"
    assert "ChatGPT and OpenAI" in ok.sent[0][2]


def test_exception_requests_for_its_names_become_the_named_exception(tmp_path):
    g, s = guard_with_pack(tmp_path)
    r = allow(g, "chatgpt.com")
    assert r["ok"] and r["request"]["action"] == "chatgpt_allow"
    assert allow(g, "platform.openai.com")["request"]["request_id"] == r["request"]["request_id"]
    # Every other always-blocked site is still refused, with no wait.
    for d in ("manus.im", "api.manus.im", "ssstik.io"):
        assert allow(g, d) == {"ok": False, "code": "PAX-DNS-010", "error": MESSAGE}, d
    assert g.blocklist.view()["pending"] == []          # never a plain allow-list entry
    s.t += g._wait_seconds() + 1
    g.cycle()
    assert g.chatgpt_allowed is True and g.blocklist.allowed() == []
    # Removing one of its names blocks them all again at once.
    assert g.handle_request({"cmd": "blocklist.remove_allow", "domain": "openai.com"}, 501)["ok"]
    assert g.chatgpt_allowed is False


def test_restricted_content_rules_still_win_inside_openai_names(tmp_path):
    g, s = guard_with_pack(tmp_path)
    allow_now(g, s)
    g.forwarder.set_policy(g.forwarder_policy())
    kw = pr.keywords()[0]
    assert g.forwarder.decide(f"{kw}.openai.com")[0] == "block"     # name rule
    assert g.forwarder.decide("openai.com")[0] == "forward"
    tld = sorted(pr.restricted_tlds())[0]
    assert not pr.chatgpt_covers(f"chatgpt.{tld}")                     # not covered at all


def test_a_pack_hit_outside_the_exception_keeps_it_blocked(tmp_path):
    """If any list entry that matches is not one of the exception's own names, it stays blocked."""
    f = pack_filters(restricted_names=("openai.com",), block=("oaistatic.com",))
    fwd = dnsf.Forwarder([FakeCleanBrowsing()], f, dnsf.Policy(chatgpt_allowed=True,
                                                                never_except=pr.RestrictedCheck()),
                         log=lambda m: None)
    assert fwd.decide("cdn.oaistatic.com")[0] == "forward"
    assert fwd.decide("openai.com")[0] == "forward"
    fwd.set_policy(dnsf.Policy(chatgpt_allowed=False))
    assert fwd.decide("openai.com")[0] == "block"
    # A pack can't switch it on: only the Policy flag pax-guard sets after the wait.
    assert dnsf.Policy().chatgpt_allowed is False and dnsf.Policy(chatgpt_allowed="yes").chatgpt_allowed is False


def test_pack_update_neither_drops_nor_overrides_the_exception(tmp_path):
    g, s = guard_with_pack(tmp_path)
    allow_now(g, s)
    # A new pack that lists chatgpt.com as restricted too: the exception (kept in pax-guard's
    # own state, not in any list) still holds for ChatGPT's names, and only for them.
    newer = pack_filters(restricted_names=("openai.com", "chatgpt.com", "manus.im"))
    g.forwarder.filters = newer
    g.forwarder.set_policy(g.forwarder_policy())
    assert g.forwarder.decide("chatgpt.com")[0] == "forward"
    assert g.forwarder.decide("manus.im")[0] == "block"
    assert g.chatgpt_allowed is True


def test_server_escrow_reads_only_an_explicit_false(tmp_path):
    for cats, want in (({"chatgpt_openai": False}, True), ({"chatgpt_openai": True}, False),
                       ({}, False), ({"chatgpt_openai": "false"}, False), ({"chatgpt_openai": 0}, False)):
        g, s = make_guard(tmp_path / json.dumps(cats).replace('"', "").replace(":", "_").replace(" ", ""))
        g.remote = json.loads(remote(categories=cats))
        assert g.chatgpt_allowed is want, cats
    g, s = make_guard(tmp_path / "srv")
    assert setting(g, chatgpt_openai=True)["code"] == "PAX-ESCROW-009"


def test_server_escrow_cycle_frees_hosts_only_when_the_account_allows(tmp_path):
    g, s = make_guard(tmp_path)
    s.urls["https://pax.example.org/v1/guard/config"] = remote(categories={"chatgpt_openai": True})
    g.cycle()
    assert "chatgpt.com" in hosts_names(s)
    s.urls["https://pax.example.org/v1/guard/config"] = remote(categories={"chatgpt_openai": False})
    g.cycle()
    names = hosts_names(s)
    assert "chatgpt.com" not in names and "manus.im" in names


def test_chatgpt_app_only_stays_while_allowed(tmp_path):
    g, s = make_guard(tmp_path)
    s.urls["https://pax.example.org/v1/guard/config"] = remote(categories={"chatgpt_openai": False})
    s.apps = {"/Applications/ChatGPT.app": "com.openai.chat",
              "/Applications/ChatGPT Atlas.app": "com.openai.atlas",
              "/Users/alex/Downloads/ChatGPT.app": "com.example.lookalike"}
    g.cycle()
    moved = [m[0] for m in s.moved]
    assert "/Applications/ChatGPT.app" not in moved
    assert "/Applications/ChatGPT Atlas.app" in moved
    assert "/Users/alex/Downloads/ChatGPT.app" in moved
    # Blocked again: the next sweep quarantines it like before.
    s.urls["https://pax.example.org/v1/guard/config"] = remote(categories={"chatgpt_openai": True})
    g.cycle()
    assert "/Applications/ChatGPT.app" in [m[0] for m in s.moved]


def test_chatgpt_app_excepted_is_exact():
    chat = next(a for a in gc.REMOTE_AI_APPS if a.name == "ChatGPT")
    atlas = next(a for a in gc.REMOTE_AI_APPS if a.name == "ChatGPT Atlas")
    assert gc.chatgpt_app_excepted(chat, "com.openai.chat")
    assert not gc.chatgpt_app_excepted(chat, None) and not gc.chatgpt_app_excepted(chat, "com.other")
    assert not gc.chatgpt_app_excepted(atlas, "com.openai.atlas")


def _staged(bid, name):
    return ai.StagedApp(path=f"/tmp/{name}.app", folder=f"{name}.app", bundle_id=bid, name=name, version="1",
                        build="1", executable=name, team_id="TEAMID1234", signing_id=bid, schemes=set())


def test_installs_follow_the_exception_for_the_chatgpt_app_only():
    for allowed in (False, True):
        inst = ai.AppInstaller(lambda *a, **k: (0, ""), lambda: [], chatgpt_allowed=lambda: allowed)
        chat = inst.blocked_reason(_staged("com.openai.chat", "ChatGPT"))
        atlas = inst.blocked_reason(_staged("com.openai.atlas", "ChatGPT Atlas"))
        assert (chat is None) is allowed, (allowed, chat)
        assert atlas is not None
    broken = ai.AppInstaller(lambda *a, **k: (0, ""), lambda: [], chatgpt_allowed=lambda: 1 / 0)
    assert broken.blocked_reason(_staged("com.openai.chat", "ChatGPT")) is not None
