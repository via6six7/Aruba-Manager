import json
from pathlib import Path

import pytest

from tools.check_kev import find_kev_matches, load_kev_ids


def write_json(path: Path, value: dict) -> Path:
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def test_kev_gate_matches_cve_across_trivy_reports(tmp_path: Path):
    catalog = write_json(
        tmp_path / "kev.json",
        {
            "catalogVersion": "test",
            "count": 1,
            "vulnerabilities": [{"cveID": "CVE-2026-12345"}],
        },
    )
    report = write_json(
        tmp_path / "report.json",
        {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "container-layer",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "GHSA-example-alias",
                            "VendorIDs": ["CVE-2026-12345"],
                            "PkgName": "example-lib",
                            "InstalledVersion": "1.0.0",
                        },
                        {"VulnerabilityID": "GHSA-not-a-cve", "PkgName": "ignored"},
                    ],
                }
            ],
        },
    )

    matches = find_kev_matches(catalog, [report])
    assert [(item.cve_id, item.package) for item in matches] == [
        ("CVE-2026-12345", "example-lib")
    ]


def test_kev_catalog_count_mismatch_fails_closed(tmp_path: Path):
    catalog = write_json(
        tmp_path / "kev.json",
        {
            "count": 2,
            "vulnerabilities": [{"cveID": "CVE-2026-12345"}],
        },
    )
    with pytest.raises(ValueError, match="count mismatch"):
        load_kev_ids(catalog)
