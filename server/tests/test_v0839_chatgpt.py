# SPDX-License-Identifier: GPL-3.0-only
"""v0.8.39 (Ruben, 30 Nov 2026): the one named exception "ChatGPT and OpenAI".

Blocked by default. Allowing it waits the user's full wait with the partner told first
(fail closed), cancellable; blocking again is immediate. Macs only: it reaches pax-guard
through /v1/guard/config and never the iPhone/iPad DoH feed or the allow-list. Every other
always-blocked site still gets PAX-DNS-010."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pax_server import restricted  # noqa: E402
from pax_server.config import HOUR  # noqa: E402

from test_escrow_api import make_account  # noqa: E402
from test_mac_v04 import _env  # noqa: E402
from test_v05_categories import _cat, _guard  # noqa: E402

KEY = "k" * 32


def _partner(e, h, email="partner@example.com"):
    e.client.put("/v1/accounts/me/partner", headers=h, json={"email": email})


def _cfg(e, gh):
    return e.client.get("/v1/guard/config", headers=gh).json()


def test_blocked_by_default_everywhere(tmp_path):
    e = _env(tmp_path, internal_api_key=KEY)
    h = make_account(e)
    gh = _guard(e, h)
    c = _cat(e, h, "chatgpt_openai")
    assert c["enabled"] is True and c["can_turn_off"] is True and c["title"] == "ChatGPT and OpenAI"
    assert _cfg(e, gh)["categories"]["chatgpt_openai"] is True
    assert e.client.get("/v1/accounts/me", headers=h).status_code == 200


def test_allowing_waits_the_full_wait_and_tells_the_partner_first(tmp_path):
    e = _env(tmp_path, blocklist_delay_seconds=72 * HOUR)
    h = make_account(e)
    _partner(e, h)
    gh = _guard(e, h)
    r = e.client.put("/v1/categories/chatgpt_openai", headers=h, json={"enabled": False})
    assert r.status_code == 202, r.text
    req = r.json()["request"]
    assert req["action"] == "chatgpt_openai_off" and req["seconds_remaining"] == 72 * HOUR
    assert "blocklist_chatgpt_openai_off_requested" in e.mail.kinds_to("partner@example.com")
    # Still blocked for the whole wait.
    e.clock.advance(72 * HOUR - 1)
    assert _cfg(e, gh)["categories"]["chatgpt_openai"] is True
    e.clock.advance(1)
    assert _cfg(e, gh)["categories"]["chatgpt_openai"] is False
    assert _cat(e, h, "chatgpt_openai")["enabled"] is False


def test_partner_email_failure_starts_nothing(tmp_path):
    e = _env(tmp_path, blocklist_delay_seconds=72 * HOUR)
    h = make_account(e)
    _partner(e, h)

    def boom(_email):
        raise OSError("smtp down")
    e.mail.send = boom
    r = e.client.put("/v1/categories/chatgpt_openai", headers=h, json={"enabled": False})
    assert r.status_code == 503, r.text
    assert _cat(e, h, "chatgpt_openai")["pending"] is None
    e.clock.advance(1000 * HOUR)
    assert _cat(e, h, "chatgpt_openai")["enabled"] is True


def test_blocking_again_is_instant_and_cancels_a_wait(tmp_path):
    e = _env(tmp_path, blocklist_delay_seconds=72 * HOUR)
    h = make_account(e)
    gh = _guard(e, h)
    e.client.put("/v1/categories/chatgpt_openai", headers=h, json={"enabled": False})
    e.clock.advance(72 * HOUR)
    assert _cfg(e, gh)["categories"]["chatgpt_openai"] is False
    r = e.client.put("/v1/categories/chatgpt_openai", headers=h, json={"enabled": True})
    assert r.status_code == 200
    assert _cfg(e, gh)["categories"]["chatgpt_openai"] is True
    # A waiting request is cancelled by blocking again, and never applies later.
    e.client.put("/v1/categories/chatgpt_openai", headers=h, json={"enabled": False})
    e.client.put("/v1/categories/chatgpt_openai", headers=h, json={"enabled": True})
    assert _cat(e, h, "chatgpt_openai")["pending"] is None
    e.clock.advance(1000 * HOUR)
    assert _cfg(e, gh)["categories"]["chatgpt_openai"] is True


def test_removing_an_openai_name_from_allowed_blocks_again(tmp_path):
    e = _env(tmp_path, blocklist_delay_seconds=72 * HOUR)
    h = make_account(e)
    gh = _guard(e, h)
    r = e.client.post("/v1/allowlist", headers=h, json={"domain": "chatgpt.com"})
    assert r.status_code == 202 and r.json()["request"]["action"] == "chatgpt_openai_off"
    e.clock.advance(72 * HOUR)
    assert _cfg(e, gh)["categories"]["chatgpt_openai"] is False
    assert _cfg(e, gh)["allowed"] == []
    assert e.client.post("/v1/allowlist/remove", headers=h, json={"domain": "openai.com"}).status_code == 200
    assert _cfg(e, gh)["categories"]["chatgpt_openai"] is True


def test_never_reaches_the_doh_feed_or_any_other_site(tmp_path):
    e = _env(tmp_path, internal_api_key=KEY, blocklist_delay_seconds=72 * HOUR)
    h = make_account(e)
    e.client.get("/v1/dns", headers=h)
    e.client.put("/v1/categories/chatgpt_openai", headers=h, json={"enabled": False})
    e.clock.advance(72 * HOUR)
    feed = e.client.get("/internal/v1/dns/changes?since=0", headers={"X-Pax-Internal-Key": KEY}).json()
    acct = feed["accounts"][0]
    assert "chatgpt_openai" not in acct["categories"]
    assert acct["allow"] == []
    # Other remote AI browsers and always-blocked names: still refused outright.
    for d in ("manus.im", "api.manus.im"):
        r = e.client.post("/v1/allowlist", headers=h, json={"domain": d})
        assert r.status_code == 422 and r.json()["pax_code"] == "PAX-DNS-010", d
    # Look-alikes are not covered.
    for d in ("openai.com.example", "notchatgpt.com", "chatgpt.com.evil.example"):
        assert not restricted.pr.chatgpt_covers(d), d
    for d in ("chatgpt.com", "www.chatgpt.com", "openai.com", "platform.openai.com",
              "cdn.oaistatic.com", "files.oaiusercontent.com"):
        assert restricted.pr.chatgpt_covers(d), d
