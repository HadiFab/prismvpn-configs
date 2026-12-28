#!/usr/bin/env python3
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import fetch_configs as fc


SAMPLE_HTML = """
<!DOCTYPE html>
<html>
<body>
<div class="tgme_widget_message_text js-message_text" dir="auto">
hello<br/><pre>vless://11111111-1111-1111-1111-111111111111@example.com:443?security=reality&amp;sni=example.com#one</pre>
</div>
<div class="tgme_widget_message_text js-message_text" dir="auto">
vmess://eyJhZGQiOiIxLjIuMy40IiwicG9ydCI6IjQ0MyIsImlkIjoiYWFhYWFhYWEtYmJiYi1jY2NjLWRkZGQtZWVlZWVlZWVlZWVlIn0=
ss://YWVzLTI1Ni1nY206cGFzcw==@8.8.8.8:8388#remark
</div>
</body>
</html>
"""


class FetchConfigTests(unittest.TestCase):
    def test_load_channels_accepts_handles_and_urls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "channels.txt"
            path.write_text(
                "# comment\nDeamNet_proxy\n@SoonTeam\nhttps://t.me/s/configraygan\n\n",
                encoding="utf-8",
            )
            self.assertEqual(
                fc.load_channels(path),
                ["DeamNet_proxy", "SoonTeam", "configraygan"],
            )

    def test_extracts_and_unescapes_uris(self) -> None:
        configs = fc.extract_configs_from_preview(SAMPLE_HTML)
        self.assertTrue(any(item.startswith("vless://") and "&sni=example.com" in item for item in configs))
        self.assertTrue(any(item.startswith("vmess://") for item in configs))
        self.assertTrue(any(item.startswith("ss://") for item in configs))

    def test_deduplicates_same_endpoint_with_different_remarks(self) -> None:
        first = "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=reality#one"
        second = "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#two"
        unique = fc.deduplicate_configs([first, second])
        self.assertEqual(unique, [first])

    def test_classifies_missing_channel(self) -> None:
        html = "<html><title>Telegram: Contact @nope</title>If you have Telegram, you can contact @nope right away.</html>"
        status = fc.classify_preview_page("https://t.me/nope", html, "nope")
        self.assertEqual(status, "missing")

    def test_keeps_previous_feed_when_nothing_found(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "configs.txt"
            previous = "vless://11111111-1111-1111-1111-111111111111@example.com:443\n"
            path.write_text(previous, encoding="utf-8")
            status = fc.write_feed_if_fresh(path, "# empty\n", 0)
            self.assertEqual(status, "kept-previous")
            self.assertEqual(path.read_text(encoding="utf-8"), previous)

    def test_reconstructs_autolinked_shadowsocks_host(self) -> None:
        html = """
        <div class="tgme_widget_message_text js-message_text">
        ss://YWVzLTI1Ni1nY206cGFzcw==@<a href="http://1.2.3.4:8388#remark">1.2.3.4:8388#remark</a>
        </div>
        """
        configs = fc.extract_configs_from_preview(html)
        self.assertEqual(configs, ["ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:8388#remark"])

    def test_extracts_wireguard_and_openvpn_blocks(self) -> None:
        text = """
[Interface]
PrivateKey = abc
Address = 10.0.0.2/32

[Peer]
PublicKey = def
Endpoint = 9.9.9.9:51820

client
dev tun
proto udp
remote 1.2.3.4 1194
"""
        self.assertEqual(len(fc.extract_wireguard_conf_blocks(text)), 1)
        self.assertEqual(len(fc.extract_openvpn_blocks(text)), 1)


if __name__ == "__main__":
    unittest.main()
