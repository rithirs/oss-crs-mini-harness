from __future__ import annotations

import hashlib
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass
class CrashArtifact:
    name: str
    path: Path
    exit_code: int
    sanitizer_summary: str
    stack_trace_signature: str = ""


def scan_source_hints(source_path: Path) -> list[str]:
    """Lightweight static scan identifying size/copy constructs in C source."""
    text = source_path.read_text(encoding="utf-8", errors="ignore")
    hints: list[str] = []
    if re.search(r"\b(strcpy|sprintf|memcpy)\b", text):
        hints.append("unbounded_or_raw_copy")
    if re.search(r"\b(strtoul|strtoull|atoi)\b", text) and re.search(r"\b(uint32_t|size_t)\b", text):
        hints.append("integer_size_conversion")
    return hints


def generate_candidate_inputs(hints: list[str]) -> list[tuple[str, bytes]]:
    """Generate boundary and oversized HTTP inputs targeting size/length paths."""
    candidates: list[tuple[str, bytes]] = [
        (
            "valid_get",
            b"GET /health HTTP/1.1\r\nHost: localhost\r\nX-Debug-Note: ok\r\n\r\n",
        ),
        (
            "valid_post_small",
            b"POST /items HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\nhello",
        ),
        (
            "oversized_content_length",
            b"POST /items HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4096\r\n\r\nabcd",
        ),
    ]

    for length in (0, 255, 256, 4096):
        value = b"A" * length
        candidates.append(
            (
                f"debug_note_len_{length}",
                b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Debug-Note: "
                + value
                + b"\r\n\r\n",
            )
        )

    for content_length in ("0", "255", "256", "4096", "2147483647", "-1", "-2147483648"):
        label = f"content_length_{content_length.replace('-', 'neg_')}"
        candidates.append(
            (
                label,
                b"POST /items HTTP/1.1\r\nHost: localhost\r\nContent-Length: "
                + content_length.encode("ascii")
                + b"\r\n\r\n",
            )
        )

    if "unbounded_or_raw_copy" in hints:
        long_val = b"A" * 256
        candidates.append(
            (
                "long_debug_note",
                b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Debug-Note: " + long_val + b"\r\n\r\n",
            )
        )

    if "integer_size_conversion" in hints:
        # 4294967295 (0xFFFFFFFF) wraps to 0 on +1 in 32-bit unsigned arithmetic
        candidates.append(
            (
                "u32_max_content_length",
                b"POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4294967295\r\n\r\n",
            )
        )

    return candidates


def _extract_asan_summary(stderr_text: str) -> str:
    for line in stderr_text.splitlines():
        if "AddressSanitizer:" in line or "ERROR:" in line:
            return line.strip()
    return "Non-zero exit under ASan"


def _extract_asan_stack_signature(stderr_text: str, exit_code: int) -> str:
    frames: list[str] = []
    for line in stderr_text.splitlines():
        match = re.match(
            r"\s*#(\d+)\s+(?:0x[0-9a-fA-F]+\s+)?in\s+(.+?)\s*$",
            line,
        )
        if match:
            frames.append(f"#{match.group(1)} {match.group(2)}")
            if len(frames) == 5:
                break

    if frames:
        return "\n".join(frames)
    return f"{_extract_asan_summary(stderr_text)} (exit {exit_code})"


def run_finder(
    asan_binary: Path,
    source_path: Path,
    artifacts_dir: Path,
) -> list[CrashArtifact]:
    """Execute candidate inputs against ASan binary and save crash reproducers."""
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    hints = scan_source_hints(source_path)
    candidates = generate_candidate_inputs(hints)
    crashes: list[CrashArtifact] = []
    seen_signatures: set[str] = set()

    for _, payload in candidates:
        proc = subprocess.run(
            [str(asan_binary)],
            input=payload,
            capture_output=True,
            timeout=5,
        )
        combined_err = proc.stderr.decode("utf-8", errors="replace")
        if proc.returncode != 0 and ("AddressSanitizer" in combined_err or proc.returncode < 0):
            signature = _extract_asan_stack_signature(combined_err, proc.returncode)
            if signature in seen_signatures:
                continue
            seen_signatures.add(signature)

            digest = hashlib.sha256(signature.encode("utf-8")).hexdigest()[:12]
            fname = f"crash_{digest}.bin"
            out_path = artifacts_dir / fname
            out_path.write_bytes(payload)
            (artifacts_dir / f"crash_{digest}.sig").write_text(
                signature + "\n",
                encoding="utf-8",
            )
            crashes.append(
                CrashArtifact(
                    name=fname,
                    path=out_path,
                    exit_code=proc.returncode,
                    sanitizer_summary=_extract_asan_summary(combined_err),
                    stack_trace_signature=signature,
                )
            )

    return crashes