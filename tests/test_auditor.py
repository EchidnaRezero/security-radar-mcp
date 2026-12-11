"""Unit and integration tests for security_radar.auditor and MCP tools."""

from security_radar.auditor import (
    Dependency,
    audit_dependencies,
    parse_manifest,
    version_matches_spec,
)
from security_radar.server import audit_manifest, get_recent_alerts


def test_version_matches_spec_ranges():
    # React RSC RCE
    spec = ">=19.0.0,<19.0.9 || >=19.1.0,<19.1.10 || >=19.2.0,<19.2.9 || ==19.3.0"
    assert version_matches_spec("19.2.8", spec) is True
    assert version_matches_spec("19.2.9", spec) is False
    assert version_matches_spec("19.3.0", spec) is True
    assert version_matches_spec("19.3.1", spec) is False

    # Django4Shell
    dj_spec = ">=5.2.0,<5.2.20 || >=6.0.0,<6.0.11 || >=6.1.0,<6.1.4"
    assert version_matches_spec("6.1.3", dj_spec) is True
    assert version_matches_spec("6.1.4", dj_spec) is False
    assert version_matches_spec("5.2.19", dj_spec) is True
    assert version_matches_spec("5.2.20", dj_spec) is False


def test_parse_manifests():
    pkg_json = '{"dependencies": {"next": "^15.5.27", "react-server-dom-webpack": "19.2.8"}}'
    deps = parse_manifest("package.json", pkg_json)
    assert [(d.ecosystem, d.name, d.version) for d in deps] == [
        ("npm", "next", "15.5.27"),
        ("npm", "react-server-dom-webpack", "19.2.8"),
    ]

    req_txt = "django==6.1.3\ndbgpt-app==0.8.2\n# comment\ntorch>=2.5.0\n"
    py_deps = parse_manifest("requirements.txt", req_txt)
    assert [(d.ecosystem, d.name, d.version) for d in py_deps] == [
        ("PyPI", "django", "6.1.3"),
        ("PyPI", "dbgpt-app", "0.8.2"),
        ("PyPI", "torch", "2.5.0"),
    ]


def test_watchlist_catches_osv_blindspots():
    # Django 6.1.3 and dbgpt-app 0.8.2 are OSV blindspots as of Dec 2026;
    # our Watchlist layer must catch both!
    deps = [
        Dependency(ecosystem="PyPI", name="django", version="6.1.3"),
        Dependency(ecosystem="PyPI", name="dbgpt-app", version="0.8.2"),
    ]
    res = audit_dependencies(deps, check_latest_for_core=False)
    found_ids = {f["id"] for f in res["findings"]}
    assert "CVE-2026-124827" in found_ids
    assert "CVE-2026-77932" in found_ids


def test_mcp_tool_audit_manifest_and_alerts():
    report = audit_manifest(
        "package.json",
        '{"dependencies": {"next": "15.5.27", "react-server-dom-webpack": "19.2.8"}}',
    )
    assert "GHSA-2464-fhr4-w9xw" in report
    assert "CVE-2026-126187" in report
    assert "방치하면?" in report

    alerts = get_recent_alerts(days=30, severity="P0")
    assert "당장 패치" in alerts
