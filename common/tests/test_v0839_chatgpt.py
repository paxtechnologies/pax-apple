# SPDX-License-Identifier: GPL-3.0-only
"""v0.8.39: the one named exception "ChatGPT and OpenAI" covers exactly ChatGPT's and
OpenAI's names, the same in every part of Pax, and nothing else on Pax's lists."""
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "common"))
import pax_restricted as pr  # noqa: E402


def _names(path: Path) -> list[str]:
    out = []
    for raw in path.read_text().splitlines():
        line = raw.split("#", 1)[0].strip().lower()
        if line:
            out.append(line)
    return out


def test_domains_and_app_are_fixed():
    assert pr.CHATGPT_EXCEPTION_ID == "chatgpt_openai"
    assert pr.CHATGPT_EXCEPTION_TITLE == "ChatGPT and OpenAI"
    assert pr.CHATGPT_EXCEPTION_DOMAINS == ("chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com")
    assert pr.CHATGPT_EXCEPTION_APP_BUNDLE_IDS == ("com.openai.chat",)


def test_the_mac_app_uses_the_same_domains():
    swift = (REPO / "mac-app" / "Sources" / "PaxCore" / "ChatGPTException.swift").read_text()
    m = re.search(r"static let domains = \[([^\]]*)\]", swift)
    assert m, "ChatGPTException.domains not found"
    assert tuple(re.findall(r'"([^"]+)"', m.group(1))) == pr.CHATGPT_EXCEPTION_DOMAINS
    assert f'static let id = "{pr.CHATGPT_EXCEPTION_ID}"' in swift


def test_covers_only_chatgpt_and_openai_on_the_remote_ai_list():
    names = _names(REPO / "pax-dns" / "lists" / "remote-ai-browsers.txt")
    covered = [n for n in names if pr.chatgpt_covers(n)]
    assert set(covered) >= {"chatgpt.com", "chat.openai.com", "oaistatic.com", "oaiusercontent.com"}
    assert {n for n in names if not pr.chatgpt_covers(n)} == {"manus.im", "api.manus.im"}


def test_covers_only_openai_on_the_always_block_list():
    names = _names(REPO / "lists" / "pax-always.txt")
    assert [n for n in names if pr.chatgpt_covers(n)] == ["openai.com"]


def test_look_alikes_are_not_covered():
    for n in ("notchatgpt.com", "chatgpt.com.example", "openai.co", "open-ai.com", "oaistatic.net",
              "chatgptpro.host", "", ".", "com"):
        assert not pr.chatgpt_covers(n), n
    for n in ("chatgpt.com", "WWW.ChatGPT.com.", "platform.openai.com", "files.oaiusercontent.com"):
        assert pr.chatgpt_covers(n), n
