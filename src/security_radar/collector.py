"""Daily security feed collector for P0 (global urgent) & P1 (core-stack high) alerts."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
from pathlib import Path
from typing import Any

import feedparser
import httpx

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_PATH = REPO_ROOT / "config" / "stacks.json"
DEFAULT_WATCHLIST_PATH = REPO_ROOT / "data" / "watchlist.json"
DEFAULT_MARKDOWN_PATH = REPO_ROOT / "data" / "WATCHLIST.md"

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
CRITICAL_NEWS_KEYWORDS = (
    "zero-day",
    "0-day",
    "actively exploited",
    "rce",
    "remote code execution",
    "critical",
    "emergency patch",
    "authentication bypass",
    "supply chain",
    "malicious package",
)


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def save_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def get_core_keywords(config: dict[str, Any]) -> list[str]:
    stacks = config.get("core_stacks", {})
    words: set[str] = set()
    for group in stacks.values():
        for name in group:
            words.add(name.lower())
    return sorted(words)


def matches_core_stack(text: str, core_keywords: list[str]) -> list[str]:
    lower = text.lower()
    matched: list[str] = []
    for kw in core_keywords:
        if len(kw) <= 3:
            if re.search(rf"\b{re.escape(kw)}\b", lower):
                matched.append(kw)
        elif kw in lower:
            matched.append(kw)
    return matched


def fetch_cisa_kev(client: httpx.Client, url: str, since_days: int) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=since_days)).date()
    try:
        resp = client.get(url, timeout=20.0)
        resp.raise_for_status()
        data = resp.json()
    except Exception:
        return items

    for v in data.get("vulnerabilities", []):
        added = v.get("dateAdded", "")
        try:
            added_date = dt.date.fromisoformat(added)
        except ValueError:
            continue
        if added_date < cutoff:
            continue
        cve_id = v.get("cveID", "").upper()
        vendor = v.get("vendorProject", "")
        product = v.get("product", "")
        vuln_name = v.get("vulnerabilityName", "")
        due_date = v.get("dueDate", "")
        action_ko = (
            f"벤더 공식 보안 패치를 즉시 적용하세요. (미국 CISA 긴급 마감일: {due_date})"
            if due_date
            else "벤더 공식 보안 패치를 즉시 적용하세요."
        )
        items.append(
            {
                "id": cve_id,
                "recorded_at": added,
                "severity": "P0",
                "ecosystem": "infra",
                "packages": [product.lower().replace(" ", "-")] if product else [],
                "affected_spec": "*",
                "fixed_version": f"벤더 패치 (~{due_date})" if due_date else "벤더 공식 패치 확인",
                "title": f"{vendor} {product} — {vuln_name}".strip(),
                "plain_impact_ko": (
                    f"지금 해커들이 실제로 공격에 악용 중인 치명적 보안 구멍입니다({vuln_name}). "
                    "방치하면 서버 장악·정보 유출 피해로 직결될 수 있습니다."
                ),
                "action_ko": action_ko,
                "source_name": "CISA KEV",
                "source_url": f"https://www.cve.org/CVERecord?id={cve_id}",
            }
        )
    return items


def fetch_bleepingcomputer(
    client: httpx.Client, url: str, core_keywords: list[str], since_days: int
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=since_days)
    try:
        resp = client.get(url, timeout=20.0, headers={"User-Agent": "security-radar-mcp/0.1"})
        resp.raise_for_status()
        feed = feedparser.parse(resp.text)
    except Exception:
        return items

    for entry in feed.entries[:40]:
        published_parsed = entry.get("published_parsed")
        if published_parsed:
            pub_dt = dt.datetime(*published_parsed[:6], tzinfo=dt.timezone.utc)
            if pub_dt < cutoff:
                continue
            pub_date = pub_dt.date().isoformat()
        else:
            pub_date = dt.date.today().isoformat()

        title = entry.get("title", "")
        summary = entry.get("summary", "")
        link = entry.get("link", "")
        combined = f"{title} {summary}"
        lower = combined.lower()

        matched_stack = matches_core_stack(combined, core_keywords)
        is_critical_news = any(k in lower for k in CRITICAL_NEWS_KEYWORDS)
        cves = sorted(set(m.upper() for m in CVE_RE.findall(combined)))

        if not (is_critical_news or matched_stack):
            continue
        if not is_critical_news and not cves:
            continue

        severity = "P0" if ("zero-day" in lower or "0-day" in lower or "actively exploited" in lower) else "P1"
        if severity == "P1" and not matched_stack:
            continue

        item_id = cves[0] if cves else f"NEWS-{pub_date}-{abs(hash(title)) % 100000}"
        items.append(
            {
                "id": item_id,
                "recorded_at": pub_date,
                "severity": severity,
                "ecosystem": "news",
                "packages": matched_stack,
                "affected_spec": "*",
                "fixed_version": "기사 및 벤더 공식 공지 확인",
                "title": title,
                "plain_impact_ko": (
                    "보안 속보로 올라온 고위험 취약점입니다. "
                    + (f"주요 스택({', '.join(matched_stack)}) 관련 이슈로, " if matched_stack else "")
                    + "방치 시 서버 침투나 중요 정보 유출 위험이 있습니다."
                ),
                "action_ko": "링크의 최신 패치 버전 또는 임시 차단 조치를 확인해 적용하세요.",
                "source_name": "BleepingComputer",
                "source_url": link,
            }
        )
    return items


def fetch_project_zero(client: httpx.Client, url: str, since_days: int) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=since_days)
    try:
        resp = client.get(url, timeout=20.0)
        resp.raise_for_status()
        feed = feedparser.parse(resp.text)
    except Exception:
        return items

    for entry in feed.entries[:15]:
        updated_parsed = entry.get("updated_parsed") or entry.get("published_parsed")
        if updated_parsed:
            pub_dt = dt.datetime(*updated_parsed[:6], tzinfo=dt.timezone.utc)
            if pub_dt < cutoff:
                continue
            pub_date = pub_dt.date().isoformat()
        else:
            pub_date = dt.date.today().isoformat()

        title = entry.get("title", "")
        link = entry.get("link", "")
        cves = sorted(set(m.upper() for m in CVE_RE.findall(f"{title} {entry.get('summary', '')}")))
        item_id = cves[0] if cves else f"P0-GPZ-{pub_date}-{abs(hash(title)) % 10000}"
        items.append(
            {
                "id": item_id,
                "recorded_at": pub_date,
                "severity": "P0",
                "ecosystem": "frontier-ai-lab",
                "packages": [],
                "affected_spec": "*",
                "fixed_version": "Project Zero 게시물 확인",
                "title": f"[Google Project Zero] {title}",
                "plain_impact_ko": "구글 Project Zero(AI 보안 연구 포함)에서 공개한 주요 보안 연구/제로데이 공지입니다.",
                "action_ko": "사용 중인 OS·브라우저·프레임워크 해당 여부를 확인하세요.",
                "source_name": "Google Project Zero",
                "source_url": link,
            }
        )
    return items


def render_markdown(watchlist: dict[str, Any]) -> str:
    lines = [
        "# 보안 패치 누적 기록 (Security Watchlist)",
        "",
        f"*마지막 업데이트: `{watchlist.get('updated_at', '')}` | 총 `{len(watchlist.get('items', []))}`건*",
        "",
        "| 기록일 | 등급 | 대상 / 패키지 | 취약점 ID | 안전 버전 | 방치하면 터지는 일 | 출처 |",
        "| :--- | :---: | :--- | :--- | :--- | :--- | :--- |",
    ]
    for item in watchlist.get("items", []):
        badge = "🔴 P0" if item.get("severity") == "P0" else "🟠 P1"
        pkgs = ", ".join(item.get("packages", [])) or "-"
        title = item.get("title", "").replace("|", "/")
        impact = item.get("plain_impact_ko", "").replace("|", "/")
        fixed = item.get("fixed_version", "-").replace("|", "/")
        src_name = item.get("source_name", "Link")
        src_url = item.get("source_url", "")
        src_cell = f"[{src_name}]({src_url})" if src_url else src_name
        lines.append(
            f"| {item.get('recorded_at', '')} | {badge} | **{title}**<br>`{pkgs}` | `{item.get('id', '')}` | {fixed} | {impact} | {src_cell} |"
        )
    return "\n".join(lines) + "\n"


def format_daily_briefing(new_items: list[dict[str, Any]]) -> str:
    today = dt.date.today().isoformat()
    if not new_items:
        return f"오늘({today}) 새로 확인된 🔴 당장 패치 / 🟠 주요 스택 위험 이슈는 없습니다."

    lines = [f"🛡️ **[{today}] 일일 보안 레이더 브리핑 ({len(new_items)}건)**", ""]
    for item in new_items:
        badge = "🔴 [당장 패치]" if item.get("severity") == "P0" else "🟠 [주요 스택 위험]"
        lines.append(f"{badge} **{item['title']}** (`{item['id']}`)")
        lines.append(f"- **방치하면?**: {item['plain_impact_ko']}")
        lines.append(f"- **할 일**: {item['action_ko']} ({item['source_name']}: {item['source_url']})")
        lines.append("")
    return "\n".join(lines).strip()


def _chunk_text(text: str, limit: int = 1900) -> list[str]:
    if len(text) <= limit:
        return [text]
    chunks: list[str] = []
    buf: list[str] = []
    cur = 0
    for line in text.splitlines(keepends=True):
        if cur + len(line) > limit and buf:
            chunks.append("".join(buf).strip())
            buf = [line]
            cur = len(line)
        else:
            buf.append(line)
            cur += len(line)
    if buf:
        chunks.append("".join(buf).strip())
    return chunks


def send_notifications(text: str) -> None:
    discord_bot_token = os.environ.get("DISCORD_BOT_TOKEN", "").strip()
    discord_channel_id = os.environ.get("DISCORD_CHANNEL_ID", "").strip()
    discord_webhook = os.environ.get("DISCORD_WEBHOOK_URL", "").strip()
    slack_webhook = os.environ.get("SLACK_WEBHOOK_URL", "").strip()

    with httpx.Client(timeout=15.0) as client:
        if discord_bot_token and discord_channel_id:
            headers = {
                "Authorization": f"Bot {discord_bot_token}",
                "User-Agent": "security-radar-mcp/0.1",
            }
            for chunk in _chunk_text(text, limit=1900):
                r = client.post(
                    f"https://discord.com/api/v10/channels/{discord_channel_id}/messages",
                    headers=headers,
                    json={"content": chunk},
                )
                r.raise_for_status()
        elif discord_webhook:
            for chunk in _chunk_text(text, limit=1900):
                r = client.post(discord_webhook, json={"content": chunk})
                r.raise_for_status()

        if slack_webhook:
            client.post(slack_webhook, json={"text": text[:3900]}).raise_for_status()


def collect(
    config_path: Path = DEFAULT_CONFIG_PATH,
    watchlist_path: Path = DEFAULT_WATCHLIST_PATH,
    markdown_path: Path = DEFAULT_MARKDOWN_PATH,
    since_days: int = 2,
    notify: bool = False,
) -> list[dict[str, Any]]:
    config = load_json(config_path)
    watchlist = load_json(watchlist_path) if watchlist_path.exists() else {"updated_at": "", "items": []}
    existing_ids = {item.get("id", "").upper() for item in watchlist.get("items", [])}
    core_keywords = get_core_keywords(config)
    feeds = config.get("feeds", {})

    discovered: list[dict[str, Any]] = []
    with httpx.Client(follow_redirects=True) as client:
        if feeds.get("cisa_kev"):
            discovered.extend(fetch_cisa_kev(client, feeds["cisa_kev"], since_days))
        if feeds.get("bleepingcomputer_rss"):
            discovered.extend(
                fetch_bleepingcomputer(client, feeds["bleepingcomputer_rss"], core_keywords, since_days)
            )
        if feeds.get("project_zero_rss"):
            discovered.extend(fetch_project_zero(client, feeds["project_zero_rss"], since_days))

    new_items: list[dict[str, Any]] = []
    for item in discovered:
        uid = item.get("id", "").upper()
        if uid and uid not in existing_ids:
            existing_ids.add(uid)
            new_items.append(item)

    if new_items:
        watchlist["items"] = new_items + watchlist.get("items", [])
    watchlist["updated_at"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    save_json(watchlist_path, watchlist)
    markdown_path.parent.mkdir(parents=True, exist_ok=True)
    markdown_path.write_text(render_markdown(watchlist), encoding="utf-8")

    briefing = format_daily_briefing(new_items)
    if notify:
        send_notifications(briefing)
    return new_items


def main() -> None:
    parser = argparse.ArgumentParser(description="Collect daily P0/P1 security alerts.")
    parser.add_argument("--since-days", type=int, default=2, help="Lookback window in days (default: 2)")
    parser.add_argument("--notify", action="store_true", help="Send briefing to Discord/Slack webhook if configured")
    args = parser.parse_args()

    new_items = collect(since_days=args.since_days, notify=args.notify)
    print(format_daily_briefing(new_items))


if __name__ == "__main__":
    main()
