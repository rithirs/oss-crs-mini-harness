from pathlib import Path
import pytest

from crs.finder import run_finder
from crs.patch_verifier import compile_binaries, verify_target

ROOT_DIR = Path(__file__).resolve().parent.parent
UNPATCHED_SRC = ROOT_DIR / "target" / "mini_http_parser.c"
PATCHED_SRC = ROOT_DIR / "patches" / "fixed_http_parser.c"


def test_end_to_end_discovery_and_patch_verification(tmp_path: Path):
    build_dir = tmp_path / "build"
    crashes_dir = tmp_path / "crashes"

    ok, _, asan_bin, err = compile_binaries(UNPATCHED_SRC, build_dir)
    assert ok, f"Failed to compile unpatched target: {err}"
    assert asan_bin is not None

    crashes = run_finder(asan_bin=asan_bin, source_path=UNPATCHED_SRC, artifacts_dir=crashes_dir)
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