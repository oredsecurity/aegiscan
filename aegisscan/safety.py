"""Safety primitives: read-only bounded I/O, symlink/junction guards, entropy, and IOC defanging."""

from __future__ import annotations

import hashlib
import math
import os
import re
import stat
from collections import Counter
from pathlib import Path
from typing import Tuple

# Windows FILE_ATTRIBUTE_REPARSE_POINT flag (NTFS junctions, symlinks, mount points)
FILE_ATTRIBUTE_REPARSE_POINT = 0x0400

# Unicode BiDi control characters abused in filename spoofing (RLO attacks)
BIDI_CONTROL_CHARS: dict[str, str] = {
    "\u202e": "RIGHT-TO-LEFT OVERRIDE (RLO)",
    "\u202d": "LEFT-TO-RIGHT OVERRIDE (LRO)",
    "\u202b": "RIGHT-TO-LEFT EMBEDDING (RLE)",
    "\u202a": "LEFT-TO-RIGHT EMBEDDING (LRE)",
    "\u2066": "LEFT-TO-RIGHT ISOLATE (LRI)",
    "\u2067": "RIGHT-TO-LEFT ISOLATE (RLI)",
    "\u2068": "FIRST STRONG ISOLATE (FSI)",
    "\u200f": "RIGHT-TO-LEFT MARK (RLM)",
}


def is_reparse_or_symlink(path: Path) -> bool:
    """Return True if path is a symlink, Windows NTFS junction, or reparse point."""
    try:
        st = os.lstat(path)
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
        return True
    return False


def is_regular_safe_file(path: Path) -> bool:
    """Return True iff path is an ordinary file (not symlink, FIFO, device, or reparse point)."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return False
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
        return False
    return stat.S_ISREG(st.st_mode)


def compute_hashes(path: Path, max_bytes: int = 0, chunk_size: int = 65536) -> Tuple[str, str]:
    """Stream-compute SHA-256 and MD5 without loading whole files into memory.

    If max_bytes > 0, hashes only the first max_bytes (used for fast-path identifiers);
    if max_bytes == 0, hashes the entire file.
    """
    sha = hashlib.sha256()
    md5 = hashlib.md5()
    remaining = max_bytes
    with open(path, "rb") as fh:
        while True:
            to_read = chunk_size if max_bytes <= 0 else min(chunk_size, remaining)
            if max_bytes > 0 and to_read <= 0:
                break
            chunk = fh.read(to_read)
            if not chunk:
                break
            sha.update(chunk)
            md5.update(chunk)
            if max_bytes > 0:
                remaining -= len(chunk)
    return sha.hexdigest(), md5.hexdigest()


def read_header_and_tail(path: Path, header_bytes: int = 16384, tail_bytes: int = 65536) -> Tuple[bytes, bytes, int]:
    """Read bounded header and tail bytes safely in read-only mode."""
    with open(path, "rb") as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        fh.seek(0)
        header = fh.read(min(header_bytes, size))
        if size > header_bytes and tail_bytes > 0:
            tail_start = max(header_bytes, size - tail_bytes)
            fh.seek(tail_start)
            tail = fh.read(size - tail_start)
        else:
            tail = b""
    return header, tail, size


def read_bounded(path: Path, max_bytes: int) -> bytes:
    """Read at most max_bytes from a file in read-only mode."""
    with open(path, "rb") as fh:
        return fh.read(max_bytes)


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy (0.0 to 8.0 bits per byte)."""
    length = len(data)
    if length == 0:
        return 0.0
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def detect_bidi_spoofing(filename: str) -> list[str]:
    """Detect Unicode bidirectional override characters commonly used to disguise extensions."""
    hits: list[str] = []
    for ch, name in BIDI_CONTROL_CHARS.items():
        if ch in filename:
            hits.append(name)
    return hits


def has_path_traversal(member_name: str) -> bool:
    """Detect path traversal or absolute paths inside untrusted archive member names."""
    if not member_name or "\x00" in member_name:
        return True
    normalized = member_name.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[a-zA-Z]:", normalized):
        return True
    parts = normalized.split("/")
    return ".." in parts


def sanitize_display_name(name: str, max_len: int = 240) -> str:
    """Sanitize untrusted archive member names or filenames for safe logging/UI rendering."""
    cleaned = "".join(ch if (32 <= ord(ch) < 127 or ch.isalnum() or ch in " ._-/\\()") else f"\\u{ord(ch):04x}" for ch in name)
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def defang_url(url: str) -> str:
    """Defang HTTP/HTTPS/FTP URLs so analysts cannot accidentally click malicious links."""
    out = re.sub(r"^https://", "hxxps://", url, flags=re.IGNORECASE)
    out = re.sub(r"^http://", "hxxp://", out, flags=re.IGNORECASE)
    out = re.sub(r"^ftp://", "fxp://", out, flags=re.IGNORECASE)
    # Defang dots in host portion only
    m = re.match(r"^([a-zA-Z0-9+.-]+://)([^/?#]+)(.*)$", out)
    if m:
        scheme, host, rest = m.groups()
        return f"{scheme}{host.replace('.', '[.]')}{rest}"
    return out.replace(".", "[.]")


def defang_ip(ip: str) -> str:
    """Defang an IPv4 address (e.g., 198.51.100.1 -> 198[.]51[.]100[.]1)."""
    return ip.replace(".", "[.]")


def defang_domain(domain: str) -> str:
    """Defang a domain name (e.g., evil.example -> evil[.]example)."""
    return domain.replace(".", "[.]")
