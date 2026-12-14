# December 2026 OOB 26300.10253 is the latest. .10248 and .10251 are superseded.
from __future__ import annotations

import ctypes
import os
import sys
import tempfile
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

os.environ["LOCALAPPDATA"] = tempfile.mkdtemp(prefix="w11m-v158-")
os.environ.pop("MAGIC_WIN11_PREVIEW", None)

if not hasattr(ctypes, "windll"):
    class _Dll:
        def __getattr__(self, _name):
            return self

        def __call__(self, *_a, **_k):
            return self

    ctypes.windll = _Dll()  # type: ignore[attr-defined]

if "winreg" not in sys.modules:
    _winreg = types.ModuleType("winreg")
    _winreg.HKEY_LOCAL_MACHINE = 1
    _winreg.HKEY_CURRENT_USER = 2
    _winreg.KEY_READ = 1

    def _open_key(*_a, **_k):
        raise OSError("winreg stub")

    _winreg.OpenKey = _open_key
    _winreg.QueryValueEx = lambda *_a, **_k: (0, 1)
    _winreg.CloseKey = lambda *_a, **_k: None
    sys.modules["winreg"] = _winreg

from engine.version_planner import evaluate_host, note_for_eos_build  # noqa: E402
from engine.win11_inplace_policy import decide_noargs_startup, decide_oneclick  # noqa: E402
from engine.win11_release import (  # noqa: E402
    FALLBACK_WIN11_UBR,
    classify_update,
    floor_target,
    parse_end_of_updates,
    parse_excluded_versions,
    parse_servicing_rows,
    recognized_builds,
    refresh_latest_win11,
    select_latest,
    strip_html,
)

PAGE = (ROOT / "build" / "fixtures" / "win11_release_health_2026-12-14.html").read_text(
    encoding="utf-8"
)
FLOOR = dict(target_version="26H2", target_build=26300, target_ubr=10253)
_FORBIDDEN = ("outdated", "unknown build", "no-go", "nogo")
_SUPERSEDED = (10248, 10251, 10185)


def _fetch_page(url: str) -> str:
    if "release-health" in url or "windows11-release-information" in url:
        return PAGE
    return ""


def _assert_clean(text: str) -> None:
    low = (text or "").lower()
    for word in _FORBIDDEN:
        assert word not in low, word


def test_catalog_floor_is_the_december_11_oob():
    floor = floor_target()
    assert floor.version == "26H2"
    assert floor.major == 26300
    assert floor.ubr == 10253
    assert floor.ubr == FALLBACK_WIN11_UBR
    assert floor.source == "builtin-floor"
    by_role: dict[tuple[str, int, int], str] = {}
    by_kb: dict[tuple[str, int, int], str] = {}
    for row in recognized_builds():
        by_role[(row.version, row.major, row.ubr)] = row.role
        by_kb[(row.version, row.major, row.ubr)] = row.kb
    assert by_role[("26H2", 26300, 10253)] == "default-target"
    assert by_role[("25H2", 26200, 10253)] == "default-target"
    assert by_role[("24H2", 26100, 10253)] == "default-target"
    assert by_role[("26H1", 28000, 3784)] == "default-target"
    assert by_role[("23H2", 22631, 7714)] == "default-target"
    assert by_kb[("26H2", 26300, 10253)] == "KB5143899"
    assert by_kb[("25H2", 26200, 10253)] == "KB5143899"
    assert by_kb[("24H2", 26100, 10253)] == "KB5143899"
    assert by_kb[("26H1", 28000, 3784)] == "KB5143901"
    assert by_kb[("23H2", 22631, 7714)] == "KB5136483"
    # November D stays recognized and is not the floor.
    assert by_role[("26H2", 26300, 10075)] == "recognized-only"
    assert by_role[("25H2", 26200, 10075)] == "recognized-only"
    assert by_role[("26H1", 28000, 3620)] == "recognized-only"
    for ubr in _SUPERSEDED:
        assert ("26H2", 26300, ubr) not in by_role


def test_december_page_keeps_10253_as_latest():
    assert classify_update("General Availability Channel", "2026-12 OOB") == "oob"
    assert classify_update("General Availability Channel", "2026-12 B") == "security"
    assert classify_update("", "2026.12 B") == "security"
    rows = parse_servicing_rows(PAGE)
    by_key = {(row.version, row.update_class): (row.major, row.ubr) for row in rows}
    assert by_key[("26H2", "oob")] == (26300, 10253)
    assert by_key[("26H2", "security")] == (26300, 10248)
    assert by_key[("26H2", "preview")] == (26300, 10075)
    assert by_key[("25H2", "oob")] == (26200, 10253)
    assert by_key[("25H2", "security")] == (26200, 10248)
    assert by_key[("26H1", "oob")] == (28000, 3784)
    assert by_key[("26H1", "security")] == (28000, 3779)
    assert by_key[("26H1", "preview")] == (28000, 3620)
    # 24H2 history rows are labeled LTSC, so the consumer head is the summary
    # OOB. The hotpatch calendar is the only security-class row, and it loses.
    assert by_key[("24H2", "oob")] == (26100, 10253)
    assert by_key[("24H2", "ltsc")] == (26100, 10253)
    assert by_key[("24H2", "security")] == (26100, 10185)
    assert by_key[("23H2", "oob")] == (22631, 7714)
    assert by_key[("23H2", "security")] == (22631, 7711)
    assert (10251,) not in {(row.ubr,) for row in rows if row.update_class == "oob" and row.major == 26300}
    assert parse_end_of_updates(PAGE) == set()
    excluded = parse_excluded_versions(strip_html(PAGE))
    assert "26H1" in excluded
    chosen = select_latest(rows, excluded)
    assert chosen is not None and chosen.version == "26H2" and chosen.ubr == 10253
    assert chosen.ubr not in _SUPERSEDED
    opted = select_latest(rows, excluded, allow_preview=True)
    assert opted is not None and opted.ubr == 10253
    host = select_latest(rows, excluded, host_build=28000)
    assert host is not None and host.version == "26H1" and host.ubr == 3784
    host_d = select_latest(rows, excluded, host_build=28000, allow_preview=True)
    assert host_d is not None and host_d.ubr == 3784

    target = refresh_latest_win11(fetch_text=_fetch_page, save=False, state={})
    assert target.version == "26H2"
    assert target.major == 26300
    assert target.ubr == 10253
    assert target.source == "release-health"
    preview = refresh_latest_win11(
        fetch_text=_fetch_page, save=False, state={}, allow_preview=True
    )
    assert preview.ubr == 10253
    assert preview.source == "release-health"
    branch = refresh_latest_win11(
        host_build=28000, fetch_text=_fetch_page, save=False, state={}
    )
    assert branch.version == "26H1" and branch.ubr == 3784 and branch.source == "host-branch"
    offline = refresh_latest_win11(
        fetch_text=lambda _url: (_ for _ in ()).throw(OSError("offline")),
        save=False,
        state={},
    )
    assert offline.ubr == 10253 and offline.source == "builtin-floor"
    offline_d = refresh_latest_win11(
        fetch_text=lambda _url: (_ for _ in ()).throw(OSError("offline")),
        save=False,
        state={},
        allow_preview=True,
    )
    assert offline_d.ubr == 10253
    assert offline_d.source == "builtin-floor"


def test_superseded_december_builds_are_not_latest():
    for ubr in (10248, 10251, 10185, 10075):
        plan = decide_oneclick(build=26300, ubr=ubr, display_version="26H2", **FLOOR)
        assert plan.path == "cumulative_update", (ubr, plan.path)
        _assert_clean(plan.reason)
        assert "latest" not in plan.reason.lower()
    current = decide_oneclick(build=26300, ubr=10253, display_version="26H2", **FLOOR)
    assert current.path == "health_check_only"
    _assert_clean(current.reason)
    startup = decide_noargs_startup(
        is_win11=True, guard_go=True, issues=[], update_path=current.path
    )
    assert startup.action == "health"

    device = decide_oneclick(
        build=28000,
        ubr=3782,
        display_version="26H1",
        target_version="26H1",
        target_build=28000,
        target_ubr=3784,
    )
    assert device.path == "cumulative_update"
    device_now = decide_oneclick(
        build=28000,
        ubr=3784,
        display_version="26H1",
        target_version="26H1",
        target_build=28000,
        target_ubr=3784,
    )
    assert device_now.path == "health_check_only"
    _assert_clean(device_now.reason)

    november = evaluate_host(
        types.SimpleNamespace(
            build=26300,
            ubr=10075,
            architecture="x64",
            sse42=True,
            is_win10=False,
            is_win11=True,
            os_family="win11",
            is_legacy=False,
            is_arm64=False,
        ),
        latest_win11=26300,
    )
    assert november.needs_win11_upgrade is False
    assert november.needs_cumulative is True
    blob = " ".join(november.notes)
    _assert_clean(blob)
    assert "KB5132057" in blob
    assert "26300.10253" in blob
    assert "does not select it" in blob

    assert "22631.7714" in note_for_eos_build(22631)
    eos = decide_oneclick(build=22631, ubr=7714, display_version="23H2", **FLOOR)
    assert eos.path == "inplace_least"
    eos_go = decide_noargs_startup(is_win11=True, guard_go=True, issues=[], update_path=eos.path)
    assert eos_go.action == "official_update"


if __name__ == "__main__":
    test_catalog_floor_is_the_december_11_oob()
    test_december_page_keeps_10253_as_latest()
    test_superseded_december_builds_are_not_latest()
    print("OK test_v158_december_oob")
