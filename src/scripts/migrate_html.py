#!/usr/bin/env python3
"""Extract the embedded dictionary data and create the public frontend."""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SOURCE_HTML = ROOT / "Port Maritime Dictionary V1.5.html"
PUBLIC_HTML = ROOT / "public" / "index.html"
CSV_PATH = ROOT / "data" / "entries.csv"

RAW_ENTRIES_RE = re.compile(
    r"(?P<prefix>\n\s*)const RAW_ENTRIES = (?P<data>\[.*?\]);\n(?P<suffix>\s*const TOPIC_ORDER = )",
    re.S,
)


def main() -> None:
    html = SOURCE_HTML.read_text(encoding="utf-8")
    match = RAW_ENTRIES_RE.search(html)
    if not match:
        raise SystemExit("Could not locate RAW_ENTRIES in source HTML.")

    entries = json.loads(match.group("data"))
    CSV_PATH.parent.mkdir(parents=True, exist_ok=True)
    with CSV_PATH.open("w", encoding="utf-8", newline="") as csv_file:
        writer = csv.DictWriter(
            csv_file,
            fieldnames=["id", "en", "vi", "enDefinition", "viDefinition", "topic"],
        )
        writer.writeheader()
        for entry in entries:
            writer.writerow({field: entry.get(field, "") for field in writer.fieldnames})

    public_html = html[: match.start()]
    public_html += (
        f"{match.group('prefix')}/* Dictionary entries are loaded from the backend API. */"
        f"\n{match.group('suffix')}"
    )
    public_html += html[match.end() :]
    PUBLIC_HTML.parent.mkdir(parents=True, exist_ok=True)
    PUBLIC_HTML.write_text(public_html, encoding="utf-8")

    print(f"Extracted {len(entries)} entries to {CSV_PATH.relative_to(ROOT)}")
    print(f"Created {PUBLIC_HTML.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
