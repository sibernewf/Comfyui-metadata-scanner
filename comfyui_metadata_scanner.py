#!/usr/bin/env python3
"""
Recursive ComfyUI metadata scanner.

Scans from the current working directory downward for supported image/video files
and writes a CSV report listing directory and file name for anything that appears
to contain ComfyUI-style metadata.

Supported extensions:
  Images: .jpeg, .jpg, .png, .webp
  Videos: .mp4, .webm, .webp  (webp overlaps image/video list from user)

No third-party modules are required. The script uses targeted file parsing where
practical plus a fallback binary/text scan for common metadata markers.
"""

from __future__ import annotations

import csv
import json
import os
import struct
import sys
import traceback
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

IMAGE_EXTENSIONS = {".jpeg", ".jpg", ".png", ".webp"}
VIDEO_EXTENSIONS = {".mp4", ".webm"}
SUPPORTED_EXTENSIONS = IMAGE_EXTENSIONS | VIDEO_EXTENSIONS

# Keys/markers commonly seen in ComfyUI-ish metadata.
COMMON_MARKERS = [
    b'"workflow"',
    b'"prompt"',
    b'"nodes"',
    b'"links"',
    b'"last_node_id"',
    b'"last_link_id"',
    b'"models"',
    b'ComfyUI',
    b'workflow',
    b'prompt',
    b'parameters',
    b'Prompt:',
    b'Negative prompt:',
]

# A smaller set of stronger markers used to reduce false positives in video files.
STRONG_MARKERS = [
    b'ComfyUI',
    b'"workflow"',
    b'"prompt"',
    b'"last_node_id"',
    b'"last_link_id"',
]

MAX_FALLBACK_BYTES = 8 * 1024 * 1024  # 8 MB per file for generic binary scan.
MAX_TEXT_LENGTH = 2000
OUTPUT_FILENAME = "comfyui_metadata_scan.csv"


def safe_decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def clip_text(text: str, limit: int = MAX_TEXT_LENGTH) -> str:
    text = " ".join(text.replace("\x00", " ").split())
    return text[:limit]


def iter_files(root: Path) -> Iterable[Path]:
    for current_root, _, files in os.walk(root):
        for name in files:
            path = Path(current_root) / name
            if path.suffix.lower() in SUPPORTED_EXTENSIONS:
                yield path


def sniff_png_text_chunks(path: Path) -> Tuple[bool, str, str]:
    with path.open("rb") as f:
        sig = f.read(8)
        if sig != b"\x89PNG\r\n\x1a\n":
            return False, "png", "Invalid PNG signature"

        found_parts: List[str] = []

        while True:
            length_bytes = f.read(4)
            if len(length_bytes) < 4:
                break
            length = struct.unpack(">I", length_bytes)[0]
            chunk_type = f.read(4)
            chunk_data = f.read(length)
            f.read(4)  # CRC

            if chunk_type in (b"tEXt", b"zTXt", b"iTXt"):
                chunk_text = safe_decode(chunk_data)
                lowered = chunk_text.lower()
                if any(marker.decode("utf-8", errors="ignore").lower() in lowered for marker in COMMON_MARKERS):
                    found_parts.append(f"{chunk_type.decode()}: {clip_text(chunk_text, 300)}")

            if chunk_type == b"IEND":
                break

        if found_parts:
            return True, "png_text_chunks", " | ".join(found_parts)
        return False, "png_text_chunks", ""


def sniff_jpeg_segments(path: Path) -> Tuple[bool, str, str]:
    # Lightweight scan of APPn/COM segments where textual metadata often lives.
    with path.open("rb") as f:
        data = f.read(min(path.stat().st_size, MAX_FALLBACK_BYTES))

    if not data.startswith(b"\xff\xd8"):
        return False, "jpeg_segments", "Invalid JPEG signature"

    matches = [m.decode("utf-8", errors="ignore") for m in COMMON_MARKERS if m in data]
    if matches:
        snippet = extract_snippet(data)
        return True, "jpeg_segments", f"Markers={';'.join(sorted(set(matches)))} | {snippet}"
    return False, "jpeg_segments", ""


def parse_webp_chunks(path: Path) -> Tuple[bool, str, str]:
    with path.open("rb") as f:
        header = f.read(12)
        if len(header) < 12 or header[:4] != b"RIFF" or header[8:12] != b"WEBP":
            return False, "webp_chunks", "Invalid WEBP signature"
        rest = f.read(min(path.stat().st_size, MAX_FALLBACK_BYTES) - 12)

    matches = [m.decode("utf-8", errors="ignore") for m in COMMON_MARKERS if m in rest]
    if matches:
        snippet = extract_snippet(rest)
        return True, "webp_chunks", f"Markers={';'.join(sorted(set(matches)))} | {snippet}"
    return False, "webp_chunks", ""


def extract_snippet(data: bytes) -> str:
    # Pull a human-readable snippet around the first strong/common marker.
    index = -1
    for marker in STRONG_MARKERS + COMMON_MARKERS:
        pos = data.find(marker)
        if pos != -1:
            index = pos
            break
    if index == -1:
        return ""
    start = max(0, index - 120)
    end = min(len(data), index + 400)
    return clip_text(safe_decode(data[start:end]), 500)


def fallback_binary_scan(path: Path, is_video: bool = False) -> Tuple[bool, str, str]:
    with path.open("rb") as f:
        data = f.read(min(path.stat().st_size, MAX_FALLBACK_BYTES))

    marker_set = STRONG_MARKERS if is_video else COMMON_MARKERS
    matches = [m.decode("utf-8", errors="ignore") for m in marker_set if m in data]
    if matches:
        snippet = extract_snippet(data)
        return True, "binary_scan", f"Markers={';'.join(sorted(set(matches)))} | {snippet}"
    return False, "binary_scan", ""


def scan_file(path: Path) -> Tuple[bool, str, str]:
    ext = path.suffix.lower()

    try:
        if ext == ".png":
            found, method, details = sniff_png_text_chunks(path)
            if found:
                return found, method, details
            return fallback_binary_scan(path, is_video=False)

        if ext in {".jpg", ".jpeg"}:
            found, method, details = sniff_jpeg_segments(path)
            if found:
                return found, method, details
            return fallback_binary_scan(path, is_video=False)

        if ext == ".webp":
            found, method, details = parse_webp_chunks(path)
            if found:
                return found, method, details
            # Could be either image or animation; same fallback is fine.
            return fallback_binary_scan(path, is_video=False)

        if ext in VIDEO_EXTENSIONS:
            return fallback_binary_scan(path, is_video=True)

        return False, "unsupported", ""

    except Exception as exc:
        return False, "error", f"{type(exc).__name__}: {exc}"


def main() -> int:
    start_dir = Path.cwd()
    output_path = start_dir / OUTPUT_FILENAME

    print(f"Scanning from: {start_dir}")
    print(f"Output CSV:    {output_path}")
    print()

    total_scanned = 0
    hits = 0
    errors = 0
    rows: List[List[str]] = []

    for path in iter_files(start_dir):
        total_scanned += 1
        rel_path = path.relative_to(start_dir)
        print(f"[{total_scanned}] Checking: {rel_path}")

        found, method, details = scan_file(path)
        if method == "error":
            errors += 1

        if found:
            hits += 1
            rows.append([
                str(rel_path.parent).replace(".", "") or ".",
                rel_path.name,
                path.suffix.lower(),
                method,
                "yes",
                details,
            ])

    with output_path.open("w", newline="", encoding="utf-8-sig") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(["directory", "file", "extension", "detection_method", "contains_comfyui_metadata", "details"])
        writer.writerows(rows)

    print()
    print("Done.")
    print(f"Files scanned:   {total_scanned}")
    print(f"Metadata hits:   {hits}")
    print(f"Read errors:     {errors}")
    print(f"CSV written to:  {output_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
