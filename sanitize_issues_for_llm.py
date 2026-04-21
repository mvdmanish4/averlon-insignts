#!/usr/bin/env python3
"""
Prepare issues CSV for LLM sharing.

- Replaces Account ID, Account Name, Asset ID, Asset Name, and the resource-name column
  (header may be Resouces Name / Resources Name / Resource Name) with stable arbitrary
  labels. Each distinct original value in a column maps to exactly one fake value, so
  the same asset ID (or account name, resource name, etc.) on every row gets the same
  replacement.
- Leaves all other columns unchanged, including Package Path.

Optional --identity-only: only those five identifier columns (all five are pseudonymized).

Optional --drop-package-path: remove the Package Path column.

Uses index-based CSV parsing so duplicate headers (e.g. two "Severity" columns) are preserved.
"""

from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path


RESOURCE_HEADER_ALIASES = (
    "Resouces Name",
    "Resources Name",
    "Resource Name",
)

IDENTITY_COLUMNS = (
    "Account ID",
    "Account Name",
    "Asset ID",
    "Asset Name",
) + RESOURCE_HEADER_ALIASES

PSEUDONYM_PREFIX = {
    "Account ID": "acct-id",
    "Account Name": "acct-name",
    "Asset ID": "asset-id",
    "Asset Name": "asset-name",
    "resource": "resource-name",
}


def _norm(h: str) -> str:
    return (h or "").strip()


def _find_resource_index(headers: list[str]) -> int | None:
    for i, h in enumerate(headers):
        if _norm(h) in RESOURCE_HEADER_ALIASES:
            return i
    return None


def _indices_identity_only(headers: list[str]) -> list[int] | None:
    by_name: dict[str, list[int]] = {}
    for i, h in enumerate(headers):
        key = _norm(h)
        by_name.setdefault(key, []).append(i)

    idxs: list[int] = []
    for name in ("Account ID", "Account Name", "Asset ID", "Asset Name"):
        hits = by_name.get(name)
        if not hits:
            return None
        idxs.append(hits[0])

    ri = _find_resource_index(headers)
    if ri is None:
        return None
    idxs.append(ri)
    return idxs


def drop_columns(rows: list[list[str]], drop_indices: set[int]) -> tuple[list[str], list[list[str]]]:
    if not rows:
        return [], []
    headers = [_norm(h) for h in rows[0]]
    keep = [i for i in range(len(headers)) if i not in drop_indices]
    new_headers = [headers[i] for i in keep]
    new_body: list[list[str]] = []
    for row in rows[1:]:
        padded = row + [""] * max(0, len(headers) - len(row))
        new_body.append([padded[i] for i in keep])
    return new_headers, new_body


def blank_column(rows: list[list[str]], col_index: int) -> tuple[list[str], list[list[str]]]:
    headers = [_norm(h) for h in rows[0]]
    body: list[list[str]] = []
    for row in rows[1:]:
        padded = list(row + [""] * max(0, len(headers) - len(row)))
        if 0 <= col_index < len(padded):
            padded[col_index] = ""
        body.append(padded)
    return headers, body


def identity_slice(rows: list[list[str]]) -> tuple[list[str], list[list[str]]]:
    if not rows:
        return [], []
    headers = [_norm(h) for h in rows[0]]
    idxs = _indices_identity_only(headers)
    if idxs is None:
        raise SystemExit(
            "identity-only mode: could not find required columns. "
            f"Expected headers including {IDENTITY_COLUMNS}. "
            f"Got: {headers}"
        )
    new_headers = [headers[i] for i in idxs]
    body = []
    for row in rows[1:]:
        padded = row + [""] * max(0, len(headers) - len(row))
        body.append([padded[i] for i in idxs])
    return new_headers, body


def _col_index(headers: list[str], name: str) -> int:
    for i, h in enumerate(headers):
        if _norm(h) == name:
            return i
    raise KeyError(name)


def _pseudonym_column_specs(headers: list[str]) -> list[tuple[str, int]]:
    """(internal map key, column index). Account/asset columns required; resource if present."""
    specs: list[tuple[str, int]] = []
    for name in ("Account ID", "Account Name", "Asset ID", "Asset Name"):
        specs.append((name, _col_index(headers, name)))
    ri = _find_resource_index(headers)
    if ri is not None:
        specs.append(("resource", ri))
    return specs


def _pseudonym_maps(headers: list[str], data_rows: list[list[str]]) -> dict[str, dict[str, str]]:
    """Per column, map stripped non-empty cell -> synthetic label (stable across all rows)."""
    specs = _pseudonym_column_specs(headers)
    uniques: dict[str, set[str]] = {key: set() for key, _ in specs}

    for row in data_rows:
        padded = row + [""] * max(0, len(headers) - len(row))
        for key, idx in specs:
            cell = padded[idx] if idx < len(padded) else ""
            s = (cell or "").strip()
            if s:
                uniques[key].add(s)

    out: dict[str, dict[str, str]] = {}
    for key, _idx in specs:
        prefix = PSEUDONYM_PREFIX[key]
        mapping: dict[str, str] = {}
        for i, val in enumerate(sorted(uniques[key]), start=1):
            mapping[val] = f"{prefix}-{i:04d}"
        out[key] = mapping
    return out


def apply_pseudonyms(
    headers: list[str],
    body: list[list[str]],
    maps: dict[str, dict[str, str]],
) -> list[list[str]]:
    specs = _pseudonym_column_specs(headers)
    new_body: list[list[str]] = []
    for row in body:
        padded = list(row + [""] * max(0, len(headers) - len(row)))
        for key, i in specs:
            raw = padded[i] if i < len(padded) else ""
            s = (raw or "").strip()
            if s and i < len(padded):
                padded[i] = maps[key].get(s, raw)
        new_body.append(padded)
    return new_body


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "input",
        nargs="?",
        type=Path,
        default=Path("Analysis Data - Issues - Issues.csv"),
        help="Input CSV path",
    )
    p.add_argument(
        "-o",
        "--output",
        type=Path,
        required=True,
        help="Output CSV path",
    )
    p.add_argument(
        "--identity-only",
        action="store_true",
        help="Only Account ID/Name, Asset ID/Name, and resource name (all five pseudonymized)",
    )
    p.add_argument(
        "--drop-package-path",
        action="store_true",
        help="Remove the Package Path column from the output",
    )
    p.add_argument(
        "--blank-package-path",
        action="store_true",
        help="Clear every Package Path cell but keep the column",
    )
    p.add_argument(
        "--no-pseudonymize",
        action="store_true",
        help="Do not replace account/asset fields (only slice or package-path options apply)",
    )
    args = p.parse_args()

    if args.blank_package_path and args.drop_package_path:
        raise SystemExit("choose at most one of --blank-package-path and --drop-package-path")

    text = args.input.read_text(encoding="utf-8-sig", errors="replace")
    rows = list(csv.reader(text.splitlines()))
    if not rows:
        raise SystemExit("empty CSV")

    headers_raw = [_norm(h) for h in rows[0]]
    data_rows = rows[1:]

    if args.identity_only:
        headers, body = identity_slice(rows)
    else:
        headers = list(headers_raw)
        body = []
        for row in data_rows:
            padded = row + [""] * max(0, len(headers_raw) - len(row))
            body.append(padded)

    if not args.no_pseudonymize:
        try:
            maps = _pseudonym_maps(headers, body)
        except KeyError as e:
            raise SystemExit(f"missing required column: {e.args[0]}") from e
        body = apply_pseudonyms(headers, body, maps)

    if args.drop_package_path:
        drop = {i for i, h in enumerate(headers) if h == "Package Path"}
        if not drop:
            print("warning: no 'Package Path' column to drop.", file=sys.stderr)
        tmp = [headers] + body
        headers, body = drop_columns(tmp, drop)
    elif args.blank_package_path:
        ppi = next((i for i, h in enumerate(headers) if h == "Package Path"), None)
        if ppi is None:
            print("warning: no 'Package Path' column.", file=sys.stderr)
        else:
            tmp = [headers] + body
            headers, body = blank_column(tmp, ppi)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(headers)
        w.writerows(body)

    print(f"wrote {len(body)} data rows -> {args.output}")


if __name__ == "__main__":
    main()
