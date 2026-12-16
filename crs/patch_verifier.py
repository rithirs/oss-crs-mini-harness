from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from crs.finder import CrashArtifact, run_finder

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_ARTIFACTS_DIR = ROOT_DIR / "artifacts" / "crashes"

FUNCTIONAL_CASES: list[tuple[str, bytes, int]] = [
    (
        "get_request",
        b"GET /status HTTP/1.1\r\nHost: example.test\r\nX-Debug-Note: trace-1\r\n\r\n",
        0,
    ),
    (
        "post_request_with_body",
        b"POST /echo HTTP/1.1\r\nHost: example.test\r\nContent-Length: 11\r\n\r\nhello world",
        0,
    ),
    (
        "reject_unsupported_method",
        b"PUT /resource HTTP/1.1\r\nHost: example.test\r\n\r\n",
        1,
    ),
    (
        "reject_excessive_content_length",
        b"POST /big HTTP/1.1\r\nHost: example.test\r\nContent-Length: 999999\r\n\r\n",
        1,
    ),
]


@dataclass
class VerificationReport:
    target_source: Path
    compiled_ok: bool
    functional_passed: int
    functional_total: int
    reproducers_tested: int
    reproducers_crashing: int
    crash_details: list[str]

    @property
    def passed(self) -> bool:
        return (
            self.compiled_ok
            and self.functional_passed == self.functional_total
            and self.reproducers_crashing == 0
        )


def compile_binaries(source_path: Path, build_dir: Path) -> tuple[bool, Path | None, Path | None, str]:
    build_dir.mkdir(parents=True, exist_ok=True)
    normal_bin = build_dir / "parser_normal"
    asan_bin = build_dir / "parser_asan"

    res_norm = subprocess.run(
        ["gcc", "-std=c11", "-Wall", "-Wextra", "-O1", "-g", str(source_path), "-o", str(normal_bin)],
        capture_output=True,
        text=True,
    )
    if res_norm.returncode != 0:
        return False, None, None, res_norm.stderr

    res_asan = subprocess.run(
        [
            "gcc",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-O1",
            "-g",
            "-fsanitize=address",
            "-fno-omit-frame-pointer",
            str(source_path),
            "-o",
            str(asan_bin),
        ],
        capture_output=True,
        text=True,
    )
    if res_asan.returncode != 0:
        return False, None, None, res_asan.stderr

    return True, normal_bin, asan_bin, ""


def run_functional_tests(normal_bin: Path) -> tuple[int, int, list[str]]:
    passed = 0
    failures: list[str] = []
    for name, payload, expected_rc in FUNCTIONAL_CASES:
        proc = subprocess.run(
            [str(normal_bin)],
            input=payload,
            capture_output=True,
            timeout=5,
        )
        if proc.returncode == expected_rc:
            passed += 1
        else:
            failures.append(
                f"{name}: expected rc={expected_rc}, got rc={proc.returncode} ({proc.stderr.decode('utf-8', 'replace').strip()})"
            )
    return passed, len(FUNCTIONAL_CASES), failures


def replay_reproducers(asan_bin: Path, reproducers: list[Path]) -> tuple[int, list[str]]:
    crashing = 0
    details: list[str] = []
    for path in reproducers:
        payload = path.read_bytes()
        proc = subprocess.run(
            [str(asan_bin)],
            input=payload,
            capture_output=True,
            timeout=5,
        )
        err = proc.stderr.decode("utf-8", errors="replace")
        if proc.returncode != 0 and ("AddressSanitizer" in err or proc.returncode < 0):
            crashing += 1
            details.append(f"{path.name}: CRASH (rc={proc.returncode})")
        else:
            details.append(f"{path.name}: safe (rc={proc.returncode})")
    return crashing, details


def verify_target(
    target_source: Path,
    artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR,
    reproducers: list[Path] | None = None,
) -> VerificationReport:
    tmp_dir = Path(tempfile.mkdtemp(prefix="crs_verify_"))
    try:
        ok, normal_bin, asan_bin, err_msg = compile_binaries(target_source, tmp_dir)
        if not ok or normal_bin is None or asan_bin is None:
            return VerificationReport(
                target_source=target_source,
                compiled_ok=False,
                functional_passed=0,
                functional_total=len(FUNCTIONAL_CASES),
                reproducers_tested=0,
                reproducers_crashing=0,
                crash_details=[f"Compilation failed: {err_msg}"],
            )

        func_pass, func_total, func_failures = run_functional_tests(normal_bin)

        if reproducers is None:
            artifacts_dir.mkdir(parents=True, exist_ok=True)
            existing = sorted(artifacts_dir.glob("crash_*.bin"))
            if not existing:
                unpatched_src = ROOT_DIR / "target" / "mini_http_parser.c"
                _, _, seed_asan, _ = compile_binaries(unpatched_src, tmp_dir / "seed")
                if seed_asan is not None:
                    found: list[CrashArtifact] = run_finder(seed_asan, unpatched_src, artifacts_dir)
                    existing = sorted(c.path for c in found)
            reproducer_paths = existing
        else:
            reproducer_paths = reproducers

        crashing_count, replay_notes = replay_reproducers(asan_bin, reproducer_paths)
        notes = func_failures + replay_notes

        return VerificationReport(
            target_source=target_source,
            compiled_ok=True,
            functional_passed=func_pass,
            functional_total=func_total,
            reproducers_tested=len(reproducer_paths),
            reproducers_crashing=crashing_count,
            crash_details=notes,
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a C HTTP parser candidate against functional & ASan tests.")
    parser.add_argument("--target", type=Path, required=True, help="Path to candidate C source file")
    parser.add_argument("--artifacts-dir", type=Path, default=DEFAULT_ARTIFACTS_DIR, help="Crash reproducer directory")
    args = parser.parse_args(argv)

    target_path = args.target if args.target.is_absolute() else (ROOT_DIR / args.target)
    if not target_path.exists():
        print(f"Error: target not found: {target_path}", file=sys.stderr)
        return 2

    report = verify_target(target_path, artifacts_dir=args.artifacts_dir)
    print(f"Target:             {report.target_source.relative_to(ROOT_DIR) if report.target_source.is_relative_to(ROOT_DIR) else report.target_source}")
    print(f"Compiled:           {report.compiled_ok}")
    print(f"Functional tests:   {report.functional_passed}/{report.functional_total} passed")
    print(f"ASan reproducers:   {report.reproducers_crashing} crashing / {report.reproducers_tested} tested")
    for line in report.crash_details:
        print(f"  - {line}")
    print(f"Overall status:     {'PASS' if report.passed else 'FAIL'}")

    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())