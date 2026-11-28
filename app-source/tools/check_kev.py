#!/usr/bin/env python3
"""Fail a release when a Trivy finding appears in the CISA KEV catalog."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


@dataclass(frozen=True)
class Finding:
    report: str
    target: str
    cve_id: str
    package: str
    installed_version: str


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read valid JSON from {path}: {exc}") from exc


def load_kev_ids(path: Path) -> set[str]:
    data = _load_json(path)
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise ValueError("CISA KEV catalog is missing the vulnerabilities array")
    ids: set[str] = set()
    for entry in data["vulnerabilities"]:
        if not isinstance(entry, dict):
            continue
        value = str(entry.get("cveID", "")).strip().upper()
        if CVE_RE.fullmatch(value):
            ids.add(value)
    declared_count = data.get("count")
    if isinstance(declared_count, int) and declared_count != len(ids):
        raise ValueError(
            f"CISA KEV catalog count mismatch: declared {declared_count}, parsed {len(ids)}"
        )
    if not ids:
        raise ValueError("CISA KEV catalog contained no valid CVE identifiers")
    return ids


def iter_trivy_findings(path: Path) -> Iterable[Finding]:
    data = _load_json(path)
    if not isinstance(data, dict):
        raise ValueError(f"Trivy report {path} must be a JSON object")
    results = data.get("Results") or []
    if not isinstance(results, list):
        raise ValueError(f"Trivy report {path} has an invalid Results field")
    for result in results:
        if not isinstance(result, dict):
            continue
        target = str(result.get("Target", "unknown"))
        vulnerabilities = result.get("Vulnerabilities") or []
        if not isinstance(vulnerabilities, list):
            continue
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                continue
            # Trivy normally uses a CVE as VulnerabilityID for OS packages, but
            # language advisories may use a GHSA/vendor ID and carry the CVE in
            # VendorIDs or References. Inspect only identifier/reference fields
            # rather than free-form descriptions to avoid unrelated matches.
            candidates: list[str] = [str(vulnerability.get("VulnerabilityID", ""))]
            for field in ("VendorIDs", "References"):
                values = vulnerability.get(field) or []
                if isinstance(values, list):
                    candidates.extend(str(value) for value in values)
            candidates.append(str(vulnerability.get("PrimaryURL", "")))
            cve_ids = {
                match.group(0).upper()
                for candidate in candidates
                for match in CVE_RE.finditer(candidate)
            }
            for cve_id in sorted(cve_ids):
                yield Finding(
                    report=str(path),
                    target=target,
                    cve_id=cve_id,
                    package=str(vulnerability.get("PkgName", "unknown")),
                    installed_version=str(vulnerability.get("InstalledVersion", "unknown")),
                )


def find_kev_matches(catalog: Path, reports: Iterable[Path]) -> list[Finding]:
    kev_ids = load_kev_ids(catalog)
    return sorted(
        (
            finding
            for report in reports
            for finding in iter_trivy_findings(report)
            if finding.cve_id in kev_ids
        ),
        key=lambda item: (item.cve_id, item.package, item.target, item.report),
    )


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("catalog", type=Path, help="CISA KEV JSON catalog")
    parser.add_argument("reports", type=Path, nargs="+", help="Trivy JSON reports")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    try:
        matches = find_kev_matches(args.catalog, args.reports)
    except ValueError as exc:
        print(f"KEV gate error: {exc}", file=sys.stderr)
        return 2

    if not matches:
        print(f"CISA KEV gate passed across {len(args.reports)} Trivy report(s).")
        return 0

    print("CISA KEV gate failed: actively exploited vulnerabilities were found:", file=sys.stderr)
    for item in matches:
        print(
            f"- {item.cve_id}: {item.package} {item.installed_version} "
            f"in {item.target} ({item.report})",
            file=sys.stderr,
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
