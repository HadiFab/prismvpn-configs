#!/usr/bin/env python3
"""Collect PrismVPN-compatible configs from public Telegram channel previews."""

from __future__ import annotations

import argparse
import base64
import html
import json
import re
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from urllib.parse import unquote, urlparse

ROOT = Path(__file__).resolve().parent
DEFAULT_CHANNELS_FILE = ROOT / "channels.txt"
DEFAULT_FEED_FILE = ROOT / "configs.txt"

TELEGRAM_UA = (
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36"
)
REQUEST_TIMEOUT_SEC = 25
MAX_PAGES = 3
RETRY_COUNT = 2
RETRY_SLEEP_SEC = 1.5
CHANNEL_PAUSE_SEC = 0.4

PROXY_URI_REGEX = re.compile(
    r"""(?i)(?:vless|vmess|trojan|ss|hy2|hysteria2|tuic|warp|wireguard|wg)://[^\s<>"'`]+"""
)
DNS_TUNNEL_URI_REGEX = re.compile(
    r"""(?i)(?:stormdns|masterdns|masterdnsvpn|cottendns|soar|soardns|dnstt|vaydns|noizdns)://[^\s<>"'`]+"""
)
TG_MESSAGE_OPEN_REGEX = re.compile(
    r"""(?is)<div[^>]*class="[^"]*tgme_widget_message_text[^"]*"[^>]*>"""
)
TG_CODE_BLOCK_REGEX = re.compile(r"""(?is)<(?:code|pre)[^>]*>(.*?)</(?:code|pre)>""")
HTML_BREAK_REGEX = re.compile(r"""(?i)<br\s*/?>|</(?:p|div|li|tr|code|pre)>""")
HTML_TAG_REGEX = re.compile(r"""(?s)<[^>]+>""")
HTML_NUMERIC_ENTITY_REGEX = re.compile(r"""&#(x?[0-9a-fA-F]+);""")
PREV_PAGE_REGEX = re.compile(
    r"""(?i)<link[^>]+rel="prev"[^>]+href="(/s/[^"]+\?before=\d+)"|href="(/s/[^"]+\?before=\d+)"[^>]*class="[^"]*js-messages_more"""
)
JSON_OBJECT_REGEX = re.compile(r"""\{[^{}]{20,1200}\}""")
WG_DIRECTIVE_REGEX = re.compile(r"""^[A-Za-z][A-Za-z0-9_]*\s*=\s*.+$""")
OVPN_REMOTE_REGEX = re.compile(r"""(?im)^\s*remote\s+\S+""")
OVPN_MARKER_REGEX = re.compile(
    r"""(?im)^\s*(?:client|dev\s+tun|dev\s+tap|proto\s+(?:tcp|udp)|<ca>|<tls-auth>|<tls-crypt>)"""
)
OVPN_START_REGEX = re.compile(
    r"""(?i)^(?:client|dev\s+(?:tun|tap)\S*|proto\s+(?:tcp|udp)\S*|remote\s+\S+|resolv-retry\b|nobind\b|tls-client\b|auth-user-pass\b|remote-cert-tls\b|cipher\s+\S+|data-ciphers\s+\S+|auth\s+\S+|tun-mtu\s+\d+)"""
)
OVPN_BOUNDARY_REGEX = re.compile(
    r"""(?i)^(?:\[Interface]|\[Peer]|(?:vless|vmess|trojan|ss|ssr|hy2|hysteria2|tuic|warp|wireguard|wg|dnstt|masterdns)://)"""
)
OVPN_OPEN_TAG_REGEX = re.compile(
    r"""^<(ca|cert|key|tls-auth|tls-crypt|tls-crypt-v2)>$""", re.IGNORECASE
)
TELEGRAM_HANDLE_REGEX = re.compile(r"""^@([A-Za-z][A-Za-z0-9_]{2,63})$""")
TELEGRAM_URL_REGEX = re.compile(
    r"""^(?:https?://)?(?:www\.)?(?:t\.me|telegram\.me)/(?:s/)?([A-Za-z][A-Za-z0-9_]{2,63})(?:[/?#].*)?$""",
    re.IGNORECASE,
)
TRAILING_URI_JUNK = set(",.;)]}*_~`|'\"")


@dataclass
class ChannelResult:
    username: str
    status: str
    configs: list[str] = field(default_factory=list)
    pages_fetched: int = 0
    detail: str = ""

    @property
    def count(self) -> int:
        return len(self.configs)


def extract_telegram_username(raw: str) -> str | None:
    trimmed = raw.strip()
    if not trimmed or trimmed.startswith("#"):
        return None
    handle = TELEGRAM_HANDLE_REGEX.match(trimmed)
    if handle:
        return handle.group(1)
    url = TELEGRAM_URL_REGEX.match(trimmed)
    if url:
        candidate = url.group(1)
        if candidate.lower() not in {"s", "joinchat"}:
            return candidate
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{2,63}", trimmed):
        return trimmed
    return None


def load_channels(path: Path) -> list[str]:
    if not path.exists():
        raise FileNotFoundError(f"Channel list not found: {path}")
    seen: set[str] = set()
    channels: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        username = extract_telegram_username(stripped)
        if not username:
            print(f"Skipping invalid channel entry: {stripped}", file=sys.stderr)
            continue
        key = username.lower()
        if key in seen:
            continue
        seen.add(key)
        channels.append(username)
    return channels


def unescape_html_entities(text: str) -> str:
    text = (
        text.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", '"')
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&apos;", "'")
        .replace("&nbsp;", " ")
    )

    def replace_numeric(match: re.Match[str]) -> str:
        raw = match.group(1)
        try:
            code_point = int(raw[1:], 16) if raw[:1].lower() == "x" else int(raw, 10)
        except ValueError:
            return match.group(0)
        if 1 <= code_point <= 0x10FFFF:
            return chr(code_point)
        return match.group(0)

    return HTML_NUMERIC_ENTITY_REGEX.sub(replace_numeric, text)


ANCHOR_TAG_REGEX = re.compile(r"""(?is)</?a\b[^>]*>""")


def strip_html_and_unescape(fragment: str) -> str:
    with_newlines = HTML_BREAK_REGEX.sub("\n", fragment)
    # Telegram often auto-links the host:port tail of ss:// URIs. Dropping the
    # <a> tags without inserting spaces keeps those URIs intact.
    without_anchors = ANCHOR_TAG_REGEX.sub("", with_newlines)
    without_tags = HTML_TAG_REGEX.sub(" ", without_anchors)
    return unescape_html_entities(without_tags)


def _extract_div_inner(html_text: str, open_match: re.Match[str]) -> str:
    start = open_match.end()
    depth = 1
    i = start
    lower = html_text.lower()
    while i < len(html_text) and depth:
        next_open = lower.find("<div", i)
        next_close = lower.find("</div>", i)
        if next_close < 0:
            return html_text[start:]
        if next_open >= 0 and next_open < next_close:
            depth += 1
            i = next_open + 4
        else:
            depth -= 1
            if depth == 0:
                return html_text[start:next_close]
            i = next_close + 6
    return html_text[start:]


def extract_telegram_web_preview_text(page_html: str) -> str:
    if not page_html.strip():
        return ""
    chunks: list[str] = []
    for match in TG_CODE_BLOCK_REGEX.finditer(page_html):
        chunks.append(strip_html_and_unescape(match.group(1)))
    for match in TG_MESSAGE_OPEN_REGEX.finditer(page_html):
        chunks.append(strip_html_and_unescape(_extract_div_inner(page_html, match)))
    if not chunks:
        chunks.append(strip_html_and_unescape(page_html))
    return "\n\n".join(chunk for chunk in chunks if chunk.strip())


def clean_extracted_uri(raw: str) -> str:
    value = raw.strip()
    while value and (
        value[-1] in TRAILING_URI_JUNK or _is_other_symbol(value[-1])
    ):
        value = value[:-1]
    return value.strip()


def _is_other_symbol(char: str) -> bool:
    # Mirror Kotlin Character.OTHER_SYMBOL stripping for emoji tails.
    import unicodedata

    return unicodedata.category(char) == "So"


def decode_base64_subscription(raw: str) -> str | None:
    compact = raw.replace("\r", "").replace("\n", "").replace(" ", "").strip()
    if len(compact) < 16:
        return None
    if not all(ch.isalnum() or ch in "+/=-_" for ch in compact):
        return None
    normalized = compact.replace("-", "+").replace("_", "/")
    padded = normalized + ("=" * ((4 - len(normalized) % 4) % 4))
    try:
        decoded = base64.b64decode(padded, validate=False).decode("utf-8")
    except Exception:
        return None
    return decoded if "://" in decoded else None


def collect_matches_from_text(text: str, out: list[str], seen: set[str]) -> None:
    for regex in (PROXY_URI_REGEX, DNS_TUNNEL_URI_REGEX):
        for match in regex.finditer(text):
            cleaned = clean_extracted_uri(match.group(0))
            if (
                len(cleaned) > 10
                and "://" in cleaned
                and cleaned not in seen
                and is_plausible_config_uri(cleaned)
            ):
                seen.add(cleaned)
                out.append(cleaned)


def extract_proxy_uris_from_text(raw_text: str) -> list[str]:
    trimmed = raw_text.strip()
    if not trimmed:
        return []
    looks_like_html = (
        "tgme_widget_message" in trimmed.lower()
        or "<!doctype html" in trimmed.lower()
        or "<html" in trimmed.lower()
    )
    normalized = (
        extract_telegram_web_preview_text(trimmed)
        if looks_like_html
        else unescape_html_entities(trimmed)
    )
    candidates: list[str] = []
    seen: set[str] = set()
    collect_matches_from_text(normalized, candidates, seen)

    if not candidates or "://" not in normalized:
        decoded = decode_base64_subscription(normalized)
        if decoded:
            collect_matches_from_text(decoded, candidates, seen)
    else:
        for line in normalized.splitlines():
            item = line.strip()
            if len(item) >= 24 and "://" not in item and " " not in item:
                decoded = decode_base64_subscription(item)
                if decoded:
                    collect_matches_from_text(decoded, candidates, seen)
    return candidates


def extract_dns_tunnel_blocks_from_text(raw_text: str) -> list[str]:
    clean = (
        extract_telegram_web_preview_text(raw_text)
        if "<div" in raw_text.lower()
        else unescape_html_entities(raw_text)
    )
    out: list[str] = []
    seen: set[str] = set()
    for match in DNS_TUNNEL_URI_REGEX.finditer(clean):
        cleaned = clean_extracted_uri(match.group(0))
        if len(cleaned) > 10 and cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned)
    for match in JSON_OBJECT_REGEX.finditer(clean):
        snippet = match.group(0).strip()
        lowered = snippet.lower()
        looks_like_tunnel = (
            "tunneldomain" in lowered
            or "nsdomain" in lowered
            or ("resolver" in lowered and "pubkey" in lowered)
        )
        if looks_like_tunnel and snippet not in seen:
            seen.add(snippet)
            out.append(snippet)
    return out


def normalize_raw_feed_body(raw_text: str) -> str:
    trimmed = raw_text.strip()
    if not trimmed:
        return ""
    if "tgme_widget_message_text" in trimmed.lower() or "<html" in trimmed.lower():
        return extract_telegram_web_preview_text(trimmed)
    return unescape_html_entities(trimmed)


def extract_wireguard_conf_blocks(raw_text: str) -> list[str]:
    clean = normalize_raw_feed_body(raw_text)
    if "[interface]" not in clean.lower() or "[peer]" not in clean.lower():
        return []
    blocks: list[str] = []
    current: list[str] | None = None
    saw_peer = False

    def flush() -> None:
        nonlocal current, saw_peer
        if current and saw_peer:
            text = "\n".join(current).strip()
            if "privatekey" in text.lower() and "endpoint" in text.lower():
                blocks.append(text)
        current = None
        saw_peer = False

    for raw_line in clean.splitlines():
        line = raw_line.strip()
        if line.lower() == "[interface]":
            flush()
            current = ["[Interface]"]
            saw_peer = False
            continue
        if current is None:
            continue
        if line.lower() == "[peer]":
            saw_peer = True
            current.append("[Peer]")
        elif not line or line.startswith("#") or line.startswith(";"):
            current.append(line)
        elif WG_DIRECTIVE_REGEX.match(line):
            current.append(line)
        elif saw_peer:
            flush()
    flush()
    return list(dict.fromkeys(blocks))


def extract_openvpn_blocks(raw_text: str) -> list[str]:
    clean = normalize_raw_feed_body(raw_text)
    if not OVPN_REMOTE_REGEX.search(clean) or not OVPN_MARKER_REGEX.search(clean):
        return []

    blocks: list[str] = []
    current: list[str] = []
    in_block = False
    in_xml_tag: str | None = None
    has_remote = False

    def flush() -> None:
        nonlocal in_block, has_remote
        if has_remote and current:
            text = "\n".join(current).strip()
            if len(text) >= 20:
                blocks.append(text)
        current.clear()
        in_block = False
        has_remote = False

    for raw_line in clean.splitlines():
        trimmed = raw_line.strip()
        if in_xml_tag is not None:
            current.append(raw_line)
            if trimmed.lower() == f"</{in_xml_tag}>":
                in_xml_tag = None
            continue
        open_tag = OVPN_OPEN_TAG_REGEX.match(trimmed)
        if open_tag:
            in_block = True
            in_xml_tag = open_tag.group(1).lower()
            current.append(trimmed)
            continue
        if OVPN_BOUNDARY_REGEX.match(trimmed):
            if in_block:
                flush()
            continue
        if (trimmed.lower() == "client" or trimmed.startswith("---")) and has_remote:
            flush()
            if trimmed.lower() == "client":
                in_block = True
                current.append(trimmed)
            continue
        if not in_block:
            if OVPN_START_REGEX.match(trimmed):
                in_block = True
                if re.match(r"(?i)^remote\s+\S+", trimmed):
                    has_remote = True
                current.append(raw_line)
            continue
        if re.match(r"(?i)^remote\s+\S+", trimmed):
            has_remote = True
        current.append(raw_line)
    flush()
    return list(dict.fromkeys(blocks))


def extract_configs_from_preview(page_html: str) -> list[str]:
    text = extract_telegram_web_preview_text(page_html)
    uris = extract_proxy_uris_from_text(text)
    dns_blocks = extract_dns_tunnel_blocks_from_text(text)
    wg_blocks = extract_wireguard_conf_blocks(text)
    ovpn_blocks = extract_openvpn_blocks(text)
    combined: list[str] = []
    seen: set[str] = set()
    for item in uris + dns_blocks + wg_blocks + ovpn_blocks:
        if item not in seen:
            seen.add(item)
            combined.append(item)
    return combined


def _b64decode_padded(payload: str) -> str | None:
    normalized = payload.replace("-", "+").replace("_", "/")
    padded = normalized + ("=" * ((4 - len(normalized) % 4) % 4))
    try:
        return base64.b64decode(padded, validate=False).decode("utf-8")
    except Exception:
        return None


def is_plausible_config_uri(uri: str) -> bool:
    if "://" not in uri or uri.endswith("@") or uri.endswith("://"):
        return False
    scheme, rest = uri.split("://", 1)
    if scheme.lower() == "vmess":
        return len(rest.split("#", 1)[0].strip()) >= 8
    if scheme.lower() == "ss" and "@" not in rest.split("#", 1)[0]:
        decoded = _b64decode_padded(rest.split("#", 1)[0])
        return bool(decoded and "@" in decoded)
    if "@" in rest:
        hostport = rest.split("@", 1)[1].split("#", 1)[0].split("?", 1)[0]
        return bool(hostport.strip())
    return True


def canonical_config_key(config: str) -> str:
    text = config.strip()
    if "://" not in text.split("\n", 1)[0]:
        lowered = text.lower()
        if "[interface]" in lowered and "[peer]" in lowered:
            private = _directive_value(text, "PrivateKey")
            endpoint = _directive_value(text, "Endpoint")
            return f"wg|{endpoint.lower()}|{private}"
        remote = OVPN_REMOTE_REGEX.search(text)
        if remote:
            return f"ovpn|{remote.group(0).strip().lower()}|{hash(text) & 0xFFFFFFFF:x}"
        return f"block|{text}"

    scheme, rest = text.split("://", 1)
    scheme = scheme.lower()
    if scheme == "vmess":
        payload = rest.split("#", 1)[0].strip()
        decoded = _b64decode_padded(payload)
        if decoded:
            try:
                data = json.loads(decoded)
                host = str(data.get("add", "")).strip().lower()
                port = str(data.get("port", "")).strip()
                cred = str(data.get("id", "")).strip().lower()
                if host and port and cred:
                    return f"vmess|{host}|{port}|{cred}"
            except json.JSONDecodeError:
                pass
        return f"vmess|{payload}"

    without_frag = rest.split("#", 1)[0]
    parsed = urlparse(f"{scheme}://{without_frag}")
    host = (parsed.hostname or "").lower()
    port = parsed.port
    userinfo = unquote(parsed.username or "")
    if parsed.password:
        userinfo = f"{userinfo}:{unquote(parsed.password)}"
    if scheme == "ss" and not host:
        decoded = _b64decode_padded(without_frag)
        if decoded and "@" in decoded:
            userinfo, _, hostport = decoded.partition("@")
            host, _, port_s = hostport.rpartition(":")
            host = host.lower()
            port = int(port_s) if port_s.isdigit() else None
    if host:
        return f"{scheme}|{host}|{port or ''}|{userinfo.lower()}"
    return f"{scheme}|{without_frag}"


def _directive_value(block: str, name: str) -> str:
    match = re.search(rf"(?im)^\s*{re.escape(name)}\s*=\s*(.+)$", block)
    return match.group(1).strip() if match else ""


def deduplicate_configs(configs: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for config in configs:
        key = canonical_config_key(config)
        if key in seen:
            continue
        seen.add(key)
        out.append(config.strip())
    return out


def classify_preview_page(final_url: str, page_html: str, username: str) -> str | None:
    """Return a failure status, or None if the page looks like a public preview."""
    parsed = urlparse(final_url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    lowered = page_html.lower()
    title_match = re.search(r"<title>(.*?)</title>", page_html, re.IGNORECASE | re.DOTALL)
    title = html.unescape(title_match.group(1)).strip() if title_match else ""

    if host.endswith("telegram.org") and "t.me" not in host:
        return "missing"
    if f"/s/{username.lower()}" not in path.lower() and "tgme_channel_history" not in lowered:
        if "you can contact" in lowered or title.lower().startswith("telegram: contact"):
            return "missing"
        if "you can view and join" in lowered or "preview channel" in lowered:
            return "private"
        if "tgme_page" in lowered and "tgme_channel_history" not in lowered:
            return "private"
        return "missing"
    if "tgme_channel_history" not in lowered and "tgme_widget_message" not in lowered:
        if "you can view and join" in lowered or "preview channel" in lowered:
            return "private"
        return "unavailable"
    return None


def fetch_url(url: str) -> tuple[str, str]:
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": TELEGRAM_UA,
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
        },
        method="GET",
    )
    last_error: Exception | None = None
    for attempt in range(RETRY_COUNT + 1):
        try:
            with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_SEC) as response:
                body = response.read().decode("utf-8", errors="replace")
                return response.geturl(), body
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            last_error = exc
            if attempt < RETRY_COUNT:
                time.sleep(RETRY_SLEEP_SEC * (attempt + 1))
    raise RuntimeError(str(last_error) if last_error else "request failed")


def next_preview_page(page_html: str, username: str) -> str | None:
    for match in PREV_PAGE_REGEX.finditer(page_html):
        href = match.group(1) or match.group(2)
        if href and f"/s/{username.lower()}" in href.lower() and "before=" in href:
            return "https://t.me" + href
    more = re.search(
        rf'class="[^"]*js-messages_more[^"]*"[^>]*href="(/s/{re.escape(username)}\?before=\d+)"',
        page_html,
        re.IGNORECASE,
    )
    if more:
        return "https://t.me" + more.group(1)
    return None


def fetch_channel(username: str, max_pages: int = MAX_PAGES) -> ChannelResult:
    url = f"https://t.me/s/{username}"
    collected: list[str] = []
    pages = 0
    seen_urls: set[str] = set()

    try:
        while url and pages < max_pages and url not in seen_urls:
            seen_urls.add(url)
            final_url, page_html = fetch_url(url)
            pages += 1
            if pages == 1:
                failure = classify_preview_page(final_url, page_html, username)
                if failure:
                    detail = {
                        "missing": "channel is missing or has no public preview",
                        "private": "channel is private or has no public message history",
                        "unavailable": "public preview page had no readable messages",
                    }.get(failure, failure)
                    return ChannelResult(username, failure, pages_fetched=pages, detail=detail)
            collected.extend(extract_configs_from_preview(page_html))
            url = next_preview_page(page_html, username) or ""
            if url:
                time.sleep(CHANNEL_PAUSE_SEC)
    except Exception as exc:
        if collected:
            unique = deduplicate_configs(collected)
            return ChannelResult(
                username,
                "partial",
                unique,
                pages,
                f"later page failed after collecting configs: {exc}",
            )
        return ChannelResult(username, "error", pages_fetched=pages, detail=str(exc))

    unique = deduplicate_configs(collected)
    if not unique:
        return ChannelResult(
            username,
            "empty",
            pages_fetched=pages,
            detail="public preview loaded but no PrismVPN-compatible configs were found",
        )
    return ChannelResult(username, "ok", unique, pages, "ok")


def render_feed(configs: list[str], channels: list[str], generated_at: datetime) -> str:
    stamp = generated_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        "# PrismVPN public config feed",
        f"# Updated: {stamp}",
        f"# Channels: {', '.join(channels)}",
        f"# Count: {len(configs)}",
        "",
    ]
    for config in configs:
        lines.append(config.rstrip())
        if "\n" in config:
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def existing_feed_has_configs(path: Path) -> bool:
    if not path.exists():
        return False
    body = path.read_text(encoding="utf-8")
    return bool(extract_proxy_uris_from_text(body) or extract_wireguard_conf_blocks(body) or extract_openvpn_blocks(body) or extract_dns_tunnel_blocks_from_text(body))


def write_feed_if_fresh(path: Path, contents: str, new_count: int) -> str:
    if new_count <= 0:
        if existing_feed_has_configs(path):
            return "kept-previous"
        path.write_text(contents, encoding="utf-8")
        return "wrote-empty"
    path.write_text(contents, encoding="utf-8")
    return "updated"


def print_report(results: list[ChannelResult], unique_total: int, write_status: str) -> None:
    print("Per-channel results:")
    for result in results:
        flag = ""
        if result.status != "ok":
            flag = f"  FLAG: {result.status}"
        print(
            f"  @{result.username}: {result.count} configs"
            f" [{result.status}; pages={result.pages_fetched}]"
            f"{flag}"
        )
        if result.detail and result.status != "ok":
            print(f"    {result.detail}")
    print(f"Deduplicated total: {unique_total}")
    print(f"Feed write: {write_status}")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--channels", type=Path, default=DEFAULT_CHANNELS_FILE)
    parser.add_argument("--output", type=Path, default=DEFAULT_FEED_FILE)
    parser.add_argument("--pages", type=int, default=MAX_PAGES)
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    channels = load_channels(args.channels)
    if not channels:
        print("No channels configured in channels.txt", file=sys.stderr)
        return 1

    results: list[ChannelResult] = []
    merged: list[str] = []
    for index, username in enumerate(channels):
        print(f"Fetching @{username} ...", flush=True)
        result = fetch_channel(username, max_pages=max(1, args.pages))
        results.append(result)
        merged.extend(result.configs)
        if index < len(channels) - 1:
            time.sleep(CHANNEL_PAUSE_SEC)

    unique = deduplicate_configs(merged)
    generated_at = datetime.now(timezone.utc)
    feed = render_feed(unique, channels, generated_at)
    if args.dry_run:
        write_status = "dry-run"
    else:
        write_status = write_feed_if_fresh(args.output, feed, len(unique))
    print_report(results, len(unique), write_status)

    if unique:
        return 0
    if write_status == "kept-previous":
        print("All channels failed or yielded nothing; kept the previous feed.")
        return 0
    print("No configs collected and no previous feed to keep.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
