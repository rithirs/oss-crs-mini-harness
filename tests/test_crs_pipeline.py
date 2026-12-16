import json
import subprocess
from pathlib import Path

import pytest

from crs.finder import generate_candidate_inputs, run_finder
from crs.patch_verifier import (
    VerificationReport,
    compile_binaries,
    main,
    verify_target,
)

ROOT_DIR = Path(__file__).resolve().parent.parent
UNPATCHED_SRC = ROOT_DIR / "target" / "mini_http_parser.c"
PATCHED_SRC = ROOT_DIR / "patches" / "fixed_http_parser.c"


def test_end_to_end_discovery_and_patch_verification(tmp_path: Path):
    build_dir = tmp_path / "build"
    crashes_dir = tmp_path / "crashes"

    ok, _, asan_bin, err = compile_binaries(UNPATCHED_SRC, build_dir)
    assert ok, f"Failed to compile unpatched target: {err}"
    assert asan_bin is not None

    crashes = run_finder(asan_binary=asan_bin, source_path=UNPATCHED_SRC, artifacts_dir=crashes_dir)
    assert len(crashes) >= 1, "Expected finder to capture ASan reproducers on vulnerable parser"
    for c in crashes:
        assert c.path.exists()
        assert c.path.stat().st_size > 0

    reproducer_paths = [c.path for c in crashes]

    unpatched_report = verify_target(
        target_source=UNPATCHED_SRC,
        artifacts_dir=crashes_dir,
        reproducers=reproducer_paths,
    )
    assert unpatched_report.reproducers_crashing >= 1
    assert not unpatched_report.passed

    patched_report = verify_target(
        target_source=PATCHED_SRC,
        artifacts_dir=crashes_dir,
        reproducers=reproducer_paths,
    )
    assert patched_report.compiled_ok
    assert patched_report.functional_passed == patched_report.functional_total
    assert patched_report.reproducers_crashing == 0
    assert patched_report.passed


def test_finder_generates_header_and_content_length_boundaries():
    candidates = dict(generate_candidate_inputs([]))

    for length in (0, 255, 256, 4096):
        request = candidates[f"debug_note_len_{length}"]
        header_value = request.split(b"X-Debug-Note: ", 1)[1].split(b"\r\n", 1)[0]
        assert len(header_value) == length

    for length in ("0", "255", "256", "4096", "2147483647", "-1", "-2147483648"):
        label = f"content_length_{length.replace('-', 'neg_')}"
        assert f"Content-Length: {length}\r\n".encode() in candidates[label]


def test_finder_deduplicates_crashes_by_stack_signature(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    source_path = tmp_path / "source.c"
    source_path.write_text("", encoding="utf-8")
    candidates = [
        ("first", b"first"),
        ("duplicate", b"duplicate"),
        ("different", b"different"),
    ]
    monkeypatch.setattr("crs.finder.generate_candidate_inputs", lambda _: candidates)

    traces = [
        b"ERROR: AddressSanitizer: heap-buffer-overflow\n"
        b"    #0 0x1234 in parse_request /src/parser.c:10\n"
        b"    #1 0x5678 in main /src/parser.c:20\n",
        b"ERROR: AddressSanitizer: heap-buffer-overflow\n"
        b"    #0 0xabcd in parse_request /src/parser.c:10\n"
        b"    #1 0xef01 in main /src/parser.c:20\n",
        b"ERROR: AddressSanitizer: stack-buffer-overflow\n"
        b"    #0 0x1234 in parse_header /src/parser.c:30\n"
        b"    #1 0x5678 in main /src/parser.c:20\n",
    ]
    monkeypatch.setattr(
        "crs.finder.subprocess.run",
        lambda *_args, **_kwargs: subprocess.CompletedProcess(
            args=[],
            returncode=1,
            stdout=b"",
            stderr=traces.pop(0),
        ),
    )

    crashes = run_finder(tmp_path / "parser_asan", source_path, tmp_path / "crashes")

    assert len(crashes) == 2
    assert len({crash.stack_trace_signature for crash in crashes}) == 2
    for crash in crashes:
        assert crash.path.exists()
        signature_path = crash.path.with_suffix(".sig")
        assert signature_path.read_text(encoding="utf-8").strip() == crash.stack_trace_signature


def test_scorecard_cli_emits_json_comparison(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
):
    result = main(
        [
            "--target",
            str(PATCHED_SRC),
            "--artifacts-dir",
            str(tmp_path / "artifacts"),
        ]
    )

    assert result == 0
    scorecard = json.loads(capsys.readouterr().out)
    assert scorecard["targets"]["baseline"] == str(UNPATCHED_SRC)
    assert scorecard["targets"]["patched"] == str(PATCHED_SRC)
    assert scorecard["functional_pass_rate"]["baseline"]["rate"] == (
        scorecard["functional_pass_rate"]["baseline"]["passed"]
        / scorecard["functional_pass_rate"]["baseline"]["total"]
    )
    assert scorecard["functional_pass_rate"]["patched"]["rate"] == 1.0
    assert scorecard["crash_mitigation_rate"]["baseline_crashes"] > 0
    assert scorecard["crash_mitigation_rate"]["patched_crashes"] == 0
    assert scorecard["crash_mitigation_rate"]["rate"] == 1.0
    for build in ("baseline", "patched"):
        assert scorecard["build_warnings"][build]["count"] == len(
            scorecard["build_warnings"][build]["messages"]
        )


def test_verification_report_captures_unique_build_warnings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    warning = "parser.c:1: warning: unused variable [-Wunused-variable]"
    monkeypatch.setattr(
        "crs.patch_verifier.compile_binaries",
        lambda *_args: (
            True,
            tmp_path / "normal",
            tmp_path / "asan",
            f"{warning}\n{warning}",
        ),
    )
    monkeypatch.setattr("crs.patch_verifier.run_functional_tests", lambda _: (4, 4, []))
    monkeypatch.setattr("crs.patch_verifier.replay_reproducers", lambda *_args: (0, []))

    report = verify_target(tmp_path / "candidate.c", reproducers=[])

    assert report.build_warnings == [warning]