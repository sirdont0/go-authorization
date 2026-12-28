#!/usr/bin/env python3
"""Check repository-local Markdown link targets and heading fragments."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[1]
SKIP_PARTS = {".git", ".local", ".tools", "dist", "evidence", "vendor", "__pycache__"}
LINK_RE = re.compile(
    r"!?\[[^\]]*\]\(\s*(?:<([^>]+)>|([^\s)]+))(?:\s+['\"][^)]*['\"])?\s*\)"
)
FENCED_BLOCK_RE = re.compile(r"(?ms)^[ \t]{0,3}(`{3,}|~{3,}).*?^[ \t]{0,3}\1[ \t]*$")
HEADING_RE = re.compile(r"^ {0,3}(#{1,6})[ \t]+(.+?)[ \t]*#*[ \t]*$")
LINE_ANCHOR_RE = re.compile(r"^L\d+(?:-L\d+)?$")


def markdown_files() -> list[Path]:
    return sorted(
        path
        for path in ROOT.rglob("*.md")
        if not any(part in SKIP_PARTS for part in path.relative_to(ROOT).parts)
    )


def heading_slug(value: str) -> str:
    value = re.sub(r"!?\[[^\]]*\]\([^)]+\)", "", value)
    value = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", value)
    value = re.sub(r"`([^`]*)`", r"\1", value)
    value = re.sub(r"<[^>]+>", "", value).lower()
    value = re.sub(r"[^\w\- ]", "", value, flags=re.UNICODE)
    return re.sub(r"\s+", "-", value).strip("-")


def anchors_for(path: Path) -> set[str]:
    text = FENCED_BLOCK_RE.sub("", path.read_text(encoding="utf-8"))
    anchors = set(re.findall(r"\bid=['\"]([^'\"]+)['\"]", text))
    counts: dict[str, int] = {}
    for line in text.splitlines():
        match = HEADING_RE.match(line)
        if not match:
            continue
        slug = heading_slug(match.group(2))
        if not slug:
            continue
        count = counts.get(slug, 0)
        anchors.add(slug if count == 0 else f"{slug}-{count}")
        counts[slug] = count + 1
    return anchors


def main() -> int:
    files = markdown_files()
    errors: list[str] = []
    checked_links = 0
    anchor_cache: dict[Path, set[str]] = {}
    root = ROOT.resolve()

    for source in files:
        content = FENCED_BLOCK_RE.sub("", source.read_text(encoding="utf-8"))
        for match in LINK_RE.finditer(content):
            raw_target = (match.group(1) or match.group(2) or "").strip()
            if not raw_target:
                continue
            try:
                parsed = urlsplit(raw_target)
            except ValueError:
                line = content.count("\n", 0, match.start()) + 1
                errors.append(f"{source.relative_to(ROOT)}:{line}: invalid link target {raw_target!r}")
                continue
            if parsed.scheme or parsed.netloc:
                continue

            relative_path = unquote(parsed.path)
            fragment = unquote(parsed.fragment)
            target = source if not relative_path else (source.parent / relative_path).resolve()
            line = content.count("\n", 0, match.start()) + 1
            checked_links += 1

            try:
                target.relative_to(root)
            except ValueError:
                errors.append(f"{source.relative_to(ROOT)}:{line}: link escapes repository: {raw_target!r}")
                continue

            if not target.exists():
                errors.append(f"{source.relative_to(ROOT)}:{line}: missing local target {raw_target!r}")
                continue

            if not fragment or LINE_ANCHOR_RE.match(fragment):
                continue
            anchor_file = target
            if target.is_dir():
                candidates = [target / "README.md", target / "index.md"]
                anchor_file = next((candidate for candidate in candidates if candidate.is_file()), target)
            if anchor_file.suffix.lower() != ".md" or not anchor_file.is_file():
                continue
            if anchor_file not in anchor_cache:
                anchor_cache[anchor_file] = anchors_for(anchor_file)
            if fragment not in anchor_cache[anchor_file]:
                errors.append(
                    f"{source.relative_to(ROOT)}:{line}: missing heading #{fragment} in "
                    f"{anchor_file.relative_to(ROOT)}"
                )

    if errors:
        print("Markdown link check failed:", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1

    print(f"PASS: checked {len(files)} Markdown files and {checked_links} local links; no broken targets.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
