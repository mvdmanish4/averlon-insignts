#!/usr/bin/env python3
"""
Ask Claude Opus 4.7 questions about an issues CSV with the dataset inlined in the prompt.

Default input is `out/issues_first_3000.csv` (header + first 3000 data rows sliced from
`out/final_issues_for_analysis.csv`; override with `--csv`).
Supports the legacy `Issues_export.csv` shape (Title / Averlon Severity Score / Risks) and the
analysis export shape (CVE Title / Severity label+numeric / boolean risk flags).

Outputs Markdown (text + Mermaid diagrams). Optional: pre-render PNG charts from the CSV
so the deliverable includes real images alongside the model narrative.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import statistics
from collections import Counter
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

DEFAULT_CSV = Path("out") / "issues_first_3000.csv"

DEFAULT_USER_QUESTION = (
    "You are reviewing the scanner CSV attached below.\n\n"
    "Write a vulnerability-management report for improving organizational risk posture. "
    "Cover: (1) what this export represents and limits on judging detection accuracy; "
    "(2) patterns in the findings that suggest reliable vs noisy or duplicated detections; "
    "(3) where risk is most prominent in this data (assets, platforms, packages, CVE/title "
    "clusters, severity, and risk flags); (4) prioritized remediation and validation steps.\n\n"
    "Use several Mermaid diagrams. Embed the provided PNG charts with Markdown image syntax "
    "using the relative paths from the system message."
)


def _dedupe_csv_header(raw: list[str]) -> list[str]:
    """Make headers unique so csv rows become well-formed dicts (handles duplicate `Severity`)."""
    seen: dict[str, int] = {}
    out: list[str] = []
    for name in raw:
        base = name.strip()
        n = seen.get(base, 0) + 1
        seen[base] = n
        if n == 1:
            out.append(base)
        else:
            out.append(f"{base} ({n})")
    return out


def _parse_csv_rows(reader: csv.reader) -> tuple[list[str], list[dict[str, str]]]:
    try:
        raw_header = next(reader)
    except StopIteration:
        return [], []
    header = _dedupe_csv_header(raw_header)
    rows: list[dict[str, str]] = []
    for cells in reader:
        if not cells or all(not c.strip() for c in cells):
            continue
        if len(cells) < len(header):
            cells = cells + [""] * (len(header) - len(cells))
        rows.append(dict(zip(header, cells[: len(header)])))
    return raw_header, rows


def parse_csv_text_to_rows(csv_text: str) -> tuple[list[str], list[dict[str, str]]]:
    return _parse_csv_rows(csv.reader(csv_text.splitlines()))


def parse_csv_path_to_rows(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    with path.open(newline="", encoding="utf-8", errors="replace") as f:
        return _parse_csv_rows(csv.reader(f))


def _truthy_flag(value: str) -> bool:
    return value.strip().lower() in {"t", "true", "1", "yes", "y"}


def _row_issue_title(row: dict[str, str]) -> str:
    return (row.get("CVE Title") or row.get("Title") or "").strip()


def _row_package(row: dict[str, str]) -> str:
    return (row.get("Package Name") or "").strip()


def _row_severity_float(row: dict[str, str]) -> float | None:
    for key in ("Averlon Severity Score", "Severity (2)", "Severity"):
        raw = (row.get(key) or "").strip()
        if not raw:
            continue
        try:
            return float(raw)
        except ValueError:
            continue
    return None


def _row_risk_tokens(row: dict[str, str]) -> list[str]:
    legacy = (row.get("Risks") or "").strip()
    if legacy:
        return [p.strip() for p in re.split(r"[,;]", legacy) if p.strip()]
    tags: list[str] = []
    if _truthy_flag(row.get("External Exposure", "")):
        tags.append("External Exposure")
    if _truthy_flag(row.get("On Attack Chains", "")):
        tags.append("On Attack Chains")
    if _truthy_flag(row.get("Known Exploits", "")):
        tags.append("Known Exploits")
    return tags


def _estimate_tokens(text: str) -> int:
    # Rough heuristic for English-ish text; good enough for budgeting.
    return max(1, len(text) // 4)


def load_csv_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def compute_issue_summary(csv_text: str) -> str:
    """Compact, lossy summary used when the full CSV must be trimmed."""
    _, dict_rows = parse_csv_text_to_rows(csv_text)
    scores: list[float] = []
    packages: Counter[str] = Counter()
    risk_tokens: Counter[str] = Counter()
    titles: Counter[str] = Counter()
    rows = 0

    for row in dict_rows:
        rows += 1
        title = _row_issue_title(row)
        if title:
            titles[title] += 1
        pkg = _row_package(row)
        if pkg:
            packages[pkg] += 1
        sf = _row_severity_float(row)
        if sf is not None:
            scores.append(sf)
        for t in _row_risk_tokens(row):
            risk_tokens[t] += 1

    lines = [
        f"rows={rows}",
        f"unique_titles={len(titles)} unique_packages={len(packages)}",
    ]
    if scores:
        lines.append(
            "severity_score: "
            f"min={min(scores):.2f} max={max(scores):.2f} "
            f"mean={statistics.mean(scores):.2f} median={statistics.median(scores):.2f}"
        )
    lines.append("top_packages: " + ", ".join(f"{k}({v})" for k, v in packages.most_common(25)))
    lines.append("top_risk_tags: " + ", ".join(f"{k}({v})" for k, v in risk_tokens.most_common(25)))
    lines.append("top_titles: " + ", ".join(f"{k} ({v}x)" for k, v in titles.most_common(15)))
    return "\n".join(lines)


def trim_csv_payload(csv_text: str, max_chars: int) -> str:
    if len(csv_text) <= max_chars:
        return csv_text

    summary = compute_issue_summary(csv_text)
    # Keep header + middle slice strategy: header is first line.
    lines = csv_text.splitlines()
    header = lines[0] if lines else ""
    body = "\n".join(lines[1:])
    budget = max(0, max_chars - len(summary) - 800)
    half = budget // 2
    head = body[:half]
    tail = body[-half:] if half else ""
    return (
        "NOTE: The CSV was too large to include verbatim in full. "
        "You were given an automatic summary plus partial head/tail of the raw CSV.\n\n"
        "## Automatic summary (computed locally)\n"
        f"{summary}\n\n"
        "## CSV header + partial head\n"
        f"{header}\n{head}\n\n"
        "## CSV partial tail\n"
        f"{tail}\n"
    )


def render_png_charts(csv_path: Path, out_dir: Path) -> list[Path]:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    out_dir.mkdir(parents=True, exist_ok=True)
    scores: list[float] = []
    packages: Counter[str] = Counter()

    _, dict_rows = parse_csv_path_to_rows(csv_path)
    for row in dict_rows:
        sf = _row_severity_float(row)
        if sf is not None:
            scores.append(sf)
        pkg = _row_package(row)
        if pkg:
            packages[pkg] += 1

    written: list[Path] = []

    if scores:
        fig, ax = plt.subplots(figsize=(8, 4))
        ax.hist(scores, bins=20, color="#2563eb", edgecolor="white")
        ax.set_title("Severity (numeric) distribution")
        ax.set_xlabel("Score")
        ax.set_ylabel("Count")
        fig.tight_layout()
        p = out_dir / "severity_hist.png"
        fig.savefig(p, dpi=160)
        plt.close(fig)
        written.append(p)

    top = packages.most_common(15)
    if top:
        labels = [k for k, _ in top]
        vals = [v for _, v in top]
        fig, ax = plt.subplots(figsize=(10, 4))
        ax.barh(labels[::-1], vals[::-1], color="#16a34a")
        ax.set_title("Top 15 package names by issue rows")
        ax.set_xlabel("Rows")
        fig.tight_layout()
        p = out_dir / "top_packages.png"
        fig.savefig(p, dpi=160)
        plt.close(fig)
        written.append(p)

    return written


def build_system_prompt(chart_markdown_paths: list[str]) -> str:
    base = """You are a senior vulnerability management engineer responsible for improving the
organization's security and risk posture. The user message includes a CSV export of findings
your vulnerability scanner produced.

Your goals (ground everything in this dataset only):
- Analyze the *quality and usefulness* of these detections: patterns that suggest true positives,
  likely false positives, scanner noise, or duplicate/fan-out rows (same issue repeated across
  paths, packages, or assets). Call out what you cannot verify from the CSV alone.
- Find risk patterns: where exposure is concentrated (accounts, cloud platforms, asset types,
  specific assets, CVE families, packages, severity scores, and any exposure / attack-chain /
  known-exploit style fields present in the file).
- Recommend *prioritized, actionable remediation*: patching and upgrades, configuration or baseline
  changes, isolation/containment, deduplicating remediation work, and validation steps before
  expensive fixes—tied to evidence in the rows.

Rules:
- Use ONLY the CSV in the user message for factual claims about findings. If a column or proof
  is missing, say so explicitly.
- Do not invent CVE counts, asset inventories, or timelines not supported by the data.

Output format:
- GitHub-flavored Markdown with clear headings (executive summary, detection accuracy, risk
  hotspots, remediation roadmap, caveats).
- Include several Mermaid diagrams (fenced ```mermaid blocks) where they clarify patterns;
  keep syntax valid and axis labels short.
- When you give approximate counts from scanning the text, label them as approximations; prefer
  counts implied by the provided PNG charts for distributions.
"""
    if chart_markdown_paths:
        paths = ", ".join(f"`{p}`" for p in chart_markdown_paths)
        base += (
            "\nThe user also generated local PNG charts from the same CSV on disk. "
            f"Reference them when helpful using these Markdown-relative paths: {paths}. "
            "Prefer image embeds like `![caption](relative/path.png)`.\n"
        )
    return base


def write_html_report(markdown: str, dest: Path) -> None:
    md_json = json.dumps(markdown)
    html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Issues analysis</title>
  <style>
    body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 24px; line-height: 1.45; }}
    pre {{ background: #0b1020; color: #e5e7eb; padding: 12px; border-radius: 8px; overflow: auto; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }}
    img {{ max-width: 100%; height: auto; }}
  </style>
</head>
<body>
  <div id="out"></div>
  <script src="https://cdn.jsdelivr.net/npm/marked/marked.min.js"></script>
  <script src="https://cdn.jsdelivr.net/npm/mermaid@10/dist/mermaid.min.js"></script>
  <script>
    const md = {md_json};
    mermaid.initialize({{ startOnLoad: false, securityLevel: "loose" }});

    function renderMermaidBlocks(root) {{
      const codes = Array.from(root.querySelectorAll("pre code[class*='mermaid']"));
      codes.forEach((code) => {{
        const pre = code.parentElement;
        const graph = code.textContent;
        const id = "m" + Math.random().toString(16).slice(2);
        const holder = document.createElement("div");
        holder.className = "mermaid";
        holder.id = id;
        holder.textContent = graph;
        pre.replaceWith(holder);
      }});
      return mermaid.run({{ querySelector: ".mermaid" }});
    }}

    const html = marked.parse(md, {{ mangle: false, headerIds: false }});
    document.getElementById("out").innerHTML = html;
    renderMermaidBlocks(document.getElementById("out")).catch((e) => {{
      console.error(e);
      document.getElementById("out").insertAdjacentHTML("beforebegin", "<pre>Mermaid render error: " + String(e) + "</pre>");
    }});
  </script>
</body>
</html>
"""
    dest.write_text(html, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze an issues CSV with Claude Opus 4.7.")
    parser.add_argument(
        "question",
        nargs="?",
        default=DEFAULT_USER_QUESTION,
        help="Question / instructions for the model (default: vuln-mgmt detection-accuracy report).",
    )
    parser.add_argument(
        "--csv",
        type=Path,
        default=DEFAULT_CSV,
        help=f"Path to issues CSV (default: {DEFAULT_CSV})",
    )
    parser.add_argument(
        "--max-chars",
        type=int,
        default=int(os.environ.get("ISSUES_MAX_CSV_CHARS", "52000")),
        help="Max CSV characters to inline (Tier 1 Opus ~30k ITPM: keep this modest).",
    )
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=int(os.environ.get("ISSUES_MAX_OUTPUT_TOKENS", "8000")),
        help="max_tokens for the assistant response (Tier 1 Opus OTPM is 8k).",
    )
    parser.add_argument("--out-md", type=Path, default=None, help="Write Markdown to this path.")
    parser.add_argument("--out-html", type=Path, default=None, help="Write an HTML viewer for Markdown+Mermaid.")
    parser.add_argument(
        "--charts-dir",
        type=Path,
        default=None,
        help="If set, writes PNG charts here and tells the model to reference them.",
    )
    args = parser.parse_args()

    load_dotenv()
    if not os.environ.get("ANTHROPIC_API_KEY"):
        raise SystemExit("Missing ANTHROPIC_API_KEY (expected in environment or .env).")

    csv_path: Path = args.csv
    if not csv_path.is_file():
        raise SystemExit(f"CSV not found: {csv_path.resolve()}")

    csv_text = load_csv_text(csv_path)
    est = _estimate_tokens(csv_text)
    print(f"CSV bytes={len(csv_text)} est_input_tokens≈{est} (rough)", flush=True)
    if est > 200_000:
        print(
            "NOTE: This CSV is large in estimated tokens. If the API returns a context-length error, "
            "rerun with a smaller `--max-chars` (the script will auto-summarize + include partial CSV).",
            flush=True,
        )

    chart_paths: list[Path] = []
    if args.charts_dir:
        chart_paths = render_png_charts(csv_path, args.charts_dir)
        for p in chart_paths:
            print(f"Wrote chart: {p}", flush=True)

    payload = trim_csv_payload(csv_text, args.max_chars)
    if payload is not csv_text:
        print(
            f"WARNING: CSV trimmed to ~{len(payload)} chars (budget {args.max_chars}). "
            "A local summary + partial head/tail was included.",
            flush=True,
        )

    user_content: list[dict[str, Any]] = [
        {
            "type": "text",
            "text": (
                "Dataset (CSV):\n\n"
                "```csv\n"
                f"{payload}\n"
                "```\n\n"
                f"Question:\n{args.question}\n"
            ),
        }
    ]

    import anthropic

    client = anthropic.Anthropic()
    model = os.environ.get("ISSUES_MODEL", "claude-opus-4-7")

    report_dir: Path | None = None
    if args.out_md:
        report_dir = args.out_md.parent
    elif args.out_html:
        report_dir = args.out_html.parent
    else:
        report_dir = Path.cwd()

    chart_md_paths: list[str] = []
    for p in chart_paths:
        chart_md_paths.append(os.path.relpath(p, report_dir))

    msg = client.messages.create(
        model=model,
        max_tokens=args.max_tokens,
        system=build_system_prompt(chart_md_paths),
        messages=[{"role": "user", "content": user_content}],
    )

    parts: list[str] = []
    for block in msg.content:
        if block.type == "text":
            parts.append(block.text)

    answer = "\n".join(parts).strip()
    if not answer:
        raise SystemExit("Empty model response.")

    print("\n---\n", flush=True)
    print(answer, flush=True)

    usage = getattr(msg, "usage", None)
    if usage is not None:
        print(
            "\n---\n"
            f"usage: input_tokens={getattr(usage, 'input_tokens', None)} "
            f"output_tokens={getattr(usage, 'output_tokens', None)}",
            flush=True,
        )

    if args.out_md:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(answer + "\n", encoding="utf-8")
        print(f"Wrote Markdown: {args.out_md}", flush=True)

    if args.out_html:
        args.out_html.parent.mkdir(parents=True, exist_ok=True)
        write_html_report(answer, args.out_html)
        print(f"Wrote HTML: {args.out_html}", flush=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
