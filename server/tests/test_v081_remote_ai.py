# SPDX-License-Identifier: GPL-3.0-only
"""v0.8.1 (project decision, 2026-10-15): no iPhone/iPad exception for a remote AI browser
(ChatGPT, Manus): 422 restricted_site, PAX-DNS-010, no wait.

v0.8.39: ChatGPT's and OpenAI's names are the one named exception ("ChatGPT and OpenAI",
Macs only, after the full wait): an allow-list request for one of them starts that
request instead of PAX-DNS-010 and never lands in the allow-list. Manus is still refused."""
from pax_server import restricted
from test_blocklist_api import HOUR, effective, env  # noqa: F401  (fixture)
from test_v081_restricted import _ask, _refused


def test_remote_ai_is_restricted_without_network():
    for d in ("chatgpt.com", "www.chatgpt.com", "chat.openai.com", "ios.chat.openai.com",
              "files.oaiusercontent.com", "oaistatic.com", "manus.im"):
        assert restricted.is_restricted(d), d
    assert not restricted.is_restricted("openai.com")
    assert not restricted.is_restricted("platform.openai.com")


def test_exception_requests_refused(env):
    for d in ("manus.im", "api.manus.im"):
        assert _refused(_ask(env, d)), d
    view = env.client.get("/v1/blocklist", headers=env.h).json()
    assert view["pending"] == [] and view["allowed"] == []


def test_chatgpt_names_start_the_named_exception_not_an_allow_entry(env):
    """v0.8.39: chatgpt.com (or platform.openai.com) waits as the named exception."""
    r = _ask(env, "chatgpt.com")
    assert r.status_code == 202, r.text
    assert r.json()["request"]["action"] == "chatgpt_openai_off"
    assert r.json()["category"] == "chatgpt_openai"
    # A second name of the same exception doesn't start a second wait.
    assert _ask(env, "platform.openai.com").status_code == 409
    env.clock.advance(72 * HOUR)
    # Never a plain allow-list entry (so the iPhone/iPad DoH feed never carries it).
    assert effective(env)[1] == []
