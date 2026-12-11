"""3-Layer security auditor: OSV.dev batch API + persistent Watchlist + latest patch check."""

from __future__ import annotations

import argparse
import json
import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_WATCHLIST_PATH = REPO_ROOT / "data" / "watchlist.json"
DEFAULT_CONFIG_PATH = REPO_ROOT / "config" / "stacks.json"

SEMVER_CLEAN_RE = re.compile(r"^[~^>=<!=\s]*v?")
REQ_LINE_RE = re.compile(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(==|>=|~=)?\s*([0-9][A-Za-z0-9_.\-+*]*)?")


@dataclass
class Dependency:
    ecosystem: str  # "npm" | "PyPI"
    name: str
    version: str | None


def normalize_version(raw: str | None) -> str | None:
    if not raw:
        return None
    raw = raw.strip()
    if raw in {"*", "latest", "next", "canary", "workspace:*"} or raw.startswith(("http://", "https://", "git+", "file:")):
        return None
    # Strip npm range prefixes like ^15.5.27 or ~19.2.8 -> 15.5.27 / 19.2.8
    first_part = raw.split("||")[0].strip().split(",")[0].strip()
    cleaned = SEMVER_CLEAN_RE.sub("", first_part).strip()
    cleaned = cleaned.split()[0] if cleaned else ""
    if not cleaned or not cleaned[0].isdigit():
        return None
    return cleaned


def parse_package_json(content: str) -> list[Dependency]:
    data = json.loads(content)
    deps: list[Dependency] = []
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        for name, raw_ver in (data.get(section) or {}).items():
            deps.append(Dependency(ecosystem="npm", name=name, version=normalize_version(str(raw_ver))))
    return deps


def parse_requirements_txt(content: str) -> list[Dependency]:
    deps: list[Dependency] = []
    for line in content.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "--")):
            continue
        m = REQ_LINE_RE.match(line)
        if m:
            name, _op, ver = m.group(1), m.group(2), m.group(3)
            deps.append(Dependency(ecosystem="PyPI", name=name, version=normalize_version(ver)))
    return deps


def parse_pyproject_toml(content: str) -> list[Dependency]:
    data = tomllib.loads(content)
    deps: list[Dependency] = []
    raw_list: list[str] = list(data.get("project", {}).get("dependencies", []) or [])
    for opt_deps in (data.get("project", {}).get("optional-dependencies") or {}).values():
        raw_list.extend(opt_deps or [])
    for entry in raw_list:
        m = REQ_LINE_RE.match(entry.strip())
        if m:
            deps.append(Dependency(ecosystem="PyPI", name=m.group(1), version=normalize_version(m.group(3))))
    return deps


def parse_manifest(filename: str, content: str) -> list[Dependency]:
    lower = Path(filename).name.lower()
    if lower == "package.json":
        return parse_package_json(content)
    if lower.endswith(".txt") and "req" in lower:
        return parse_requirements_txt(content)
    if lower == "pyproject.toml":
        return parse_pyproject_toml(content)
    # Fallback: try JSON then requirements.txt
    try:
        return parse_package_json(content)
    except Exception:
        return parse_requirements_txt(content)


def load_watchlist() -> dict[str, Any]:
    remote_url = os.environ.get("WATCHLIST_URL", "").strip()
    if remote_url:
        try:
            with httpx.Client(timeout=10.0, follow_redirects=True) as client:
                resp = client.get(remote_url)
                resp.raise_for_status()
                return resp.json()
        except Exception:
            pass
    if DEFAULT_WATCHLIST_PATH.exists():
        return json.loads(DEFAULT_WATCHLIST_PATH.read_text(encoding="utf-8"))
    return {"updated_at": "", "items": []}


def load_core_stack_names() -> set[str]:
    if not DEFAULT_CONFIG_PATH.exists():
        return set()
    cfg = json.loads(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
    names: set[str] = set()
    for group in cfg.get("core_stacks", {}).values():
        for pkg in group:
            names.add(pkg.lower().replace("_", "-"))
    return names


def version_matches_spec(version_str: str | None, affected_spec: str) -> bool:
    if not affected_spec or affected_spec.strip() == "*":
        return True
    if not version_str:
        return True
    try:
        v = Version(version_str)
    except InvalidVersion:
        return True

    for clause in affected_spec.split("||"):
        clause = clause.strip()
        if not clause:
            continue
        try:
            if v in SpecifierSet(clause):
                return True
        except Exception:
            continue
    return False


def query_osv_batch(deps: list[Dependency]) -> dict[int, list[dict[str, Any]]]:
    queries: list[dict[str, Any]] = []
    idx_map: list[int] = []
    for idx, dep in enumerate(deps):
        if not dep.version:
            continue
        queries.append(
            {
                "version": dep.version,
                "package": {"name": dep.name, "ecosystem": dep.ecosystem},
            }
        )
        idx_map.append(idx)

    if not queries:
        return {}

    results_by_idx: dict[int, list[dict[str, Any]]] = {}
    try:
        with httpx.Client(timeout=20.0) as client:
            resp = client.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
            resp.raise_for_status()
            batch_results = resp.json().get("results", [])
            for q_idx, res in enumerate(batch_results):
                vulns = res.get("vulns") or []
                if vulns:
                    results_by_idx[idx_map[q_idx]] = vulns
    except Exception:
        return {}
    return results_by_idx


def fetch_latest_version(client: httpx.Client, ecosystem: str, name: str) -> str | None:
    try:
        if ecosystem == "npm":
            r = client.get(f"https://registry.npmjs.org/{name}/latest", timeout=8.0)
            if r.status_code == 200:
                return r.json().get("version")
        elif ecosystem == "PyPI":
            r = client.get(f"https://pypi.org/pypi/{name}/json", timeout=8.0)
            if r.status_code == 200:
                return r.json().get("info", {}).get("version")
    except Exception:
        return None
    return None


def audit_dependencies(deps: list[Dependency], check_latest_for_core: bool = True) -> dict[str, Any]:
    watchlist = load_watchlist()
    watchlist_items = watchlist.get("items", [])
    core_names = load_core_stack_names()

    osv_hits = query_osv_batch(deps)
    findings: list[dict[str, Any]] = []
    outdated_core: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()

    # Layer 1: Watchlist cross-check (catches OSV/GHSA blind spots!)
    for dep in deps:
        norm_name = dep.name.lower().replace("_", "-")
        for w in watchlist_items:
            w_pkgs = {p.lower().replace("_", "-") for p in w.get("packages", [])}
            if norm_name in w_pkgs and version_matches_spec(dep.version, w.get("affected_spec", "*")):
                key = (norm_name, w.get("id", ""))
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                findings.append(
                    {
                        "layer": "Watchlist",
                        "severity": w.get("severity", "P0"),
                        "package": dep.name,
                        "ecosystem": dep.ecosystem,
                        "installed_version": dep.version or "미지정",
                        "id": w.get("id", ""),
                        "title": w.get("title", ""),
                        "fixed_version": w.get("fixed_version", ""),
                        "plain_impact_ko": w.get("plain_impact_ko", ""),
                        "action_ko": w.get("action_ko", ""),
                        "source_url": w.get("source_url", ""),
                    }
                )

    # Layer 2: OSV.dev batch hits
    for idx, vulns in osv_hits.items():
        dep = deps[idx]
        norm_name = dep.name.lower().replace("_", "-")
        for v in vulns:
            vid = v.get("id", "")
            key = (norm_name, vid)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            findings.append(
                {
                    "layer": "OSV.dev",
                    "severity": "P1",
                    "package": dep.name,
                    "ecosystem": dep.ecosystem,
                    "installed_version": dep.version or "미지정",
                    "id": vid,
                    "title": f"{dep.name} 알려진 취약점 ({vid})",
                    "fixed_version": "최신 패치 버전으로 업데이트",
                    "plain_impact_ko": "오픈소스 취약점 DB(OSV)에 등록된 보안 구멍이 있는 구버전입니다. 방치 시 공격에 노출될 수 있습니다.",
                    "action_ko": f"{dep.name} 패키지를 최신 패치 버전으로 올리세요.",
                    "source_url": f"https://osv.dev/vulnerability/{vid}",
                }
            )

    # Layer 3: Core stack latest-version freshness check (AI cutoff / legacy drift)
    if check_latest_for_core:
        with httpx.Client(follow_redirects=True) as client:
            for dep in deps:
                norm_name = dep.name.lower().replace("_", "-")
                if norm_name not in core_names or not dep.version:
                    continue
                latest = fetch_latest_version(client, dep.ecosystem, dep.name)
                if not latest:
                    continue
                try:
                    if Version(dep.version) < Version(latest):
                        outdated_core.append(
                            {
                                "package": dep.name,
                                "ecosystem": dep.ecosystem,
                                "installed_version": dep.version,
                                "latest_version": latest,
                            }
                        )
                except InvalidVersion:
                    continue

    # Sort P0 before P1
    findings.sort(key=lambda x: (0 if x["severity"] == "P0" else 1, x["package"]))
    return {
        "total_dependencies": len(deps),
        "watchlist_updated_at": watchlist.get("updated_at", ""),
        "findings": findings,
        "outdated_core_packages": outdated_core,
    }


def format_audit_report_ko(result: dict[str, Any], label: str = "프로젝트") -> str:
    findings = result["findings"]
    outdated = result["outdated_core_packages"]
    lines = [
        f"🛡️ **[{label}] 보안 패치 점검 결과** (총 `{result['total_dependencies']}`개 패키지 검사)",
        f"*기준 Watchlist 업데이트: `{result['watchlist_updated_at'] or '로컬 기본값'}`*",
        "",
    ]

    if not findings:
        lines.append("✅ **Watchlist + OSV.dev 기준 탐지된 치명적 취약점이 없습니다.**")
    else:
        p0 = [f for f in findings if f["severity"] == "P0"]
        p1 = [f for f in findings if f["severity"] != "P0"]
        lines.append(f"⚠️ **취약점 {len(findings)}건 발견** (🔴 당장 패치 {len(p0)}건 / 🟠 주의 {len(p1)}건)")
        lines.append("")
        for f in findings:
            badge = "🔴 [당장 패치]" if f["severity"] == "P0" else "🟠 [주의]"
            lines.append(
                f"{badge} **`{f['package']}`** (`{f['installed_version']}` → `{f['fixed_version']}`) — `{f['id']}` *(출처: {f['layer']})*"
            )
            lines.append(f"- **방치하면?**: {f['plain_impact_ko']}")
            lines.append(f"- **할 일**: {f['action_ko']} ({f['source_url']})")
            lines.append("")

    if outdated:
        lines.append("🟡 **핵심 스택 구버전 알림** *(OSV에 아직 안 올라온 최신 보안 패치가 있을 수 있으니 확인 권장)*")
        for o in outdated:
            lines.append(f"- `{o['package']}` ({o['ecosystem']}): 현재 `{o['installed_version']}` → 최신 `{o['latest_version']}`")

    return "\n".join(lines).strip()


def audit_directory_path(directory: Path) -> str:
    target_names = ("package.json", "requirements.txt", "pyproject.toml")
    found_files: list[Path] = []
    for name in target_names:
        p = directory / name
        if p.exists() and p.is_file():
            found_files.append(p)

    if not found_files:
        return f"폴더 `{directory}`에서 `package.json`, `requirements.txt`, `pyproject.toml`을 찾지 못했습니다."

    all_deps: list[Dependency] = []
    for f in found_files:
        all_deps.extend(parse_manifest(f.name, f.read_text(encoding="utf-8")))

    res = audit_dependencies(all_deps)
    return format_audit_report_ko(res, label=directory.name)


def cli_main() -> None:
    parser = argparse.ArgumentParser(description="Audit a project directory or manifest file.")
    parser.add_argument("target", help="Directory path or manifest file (package.json, requirements.txt, pyproject.toml)")
    args = parser.parse_args()
    p = Path(args.target)
    if p.is_dir():
        print(audit_directory_path(p))
    elif p.is_file():
        deps = parse_manifest(p.name, p.read_text(encoding="utf-8"))
        res = audit_dependencies(deps)
        print(format_audit_report_ko(res, label=p.name))
    else:
        raise SystemExit(f"경로를 찾을 수 없습니다: {p}")


if __name__ == "__main__":
    cli_main()
