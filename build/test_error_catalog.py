"""The error catalog is sourced, and the classifier uses it."""
from __future__ import annotations

import json
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))
if "engine" not in sys.modules:
    pkg = types.ModuleType("engine")
    pkg.__path__ = [str(ROOT / "python" / "engine")]  # type: ignore[attr-defined]
    sys.modules["engine"] = pkg

from engine.error_catalog import (  # noqa: E402
    catalog_path,
    load_catalog,
    load_tools,
    match_catalog,
    normalize_match_text,
    repairs_for_ids,
)
from engine.post_op_verify import regeneration_plan  # noqa: E402
from engine.win11_inplace_policy import classify_setup_failure  # noqa: E402

REQUIRED = ("id", "patterns", "cause", "detection", "syntax", "repair", "rollback", "sources")


def test_catalog_is_sourced_and_complete() -> None:
    payload = json.loads(catalog_path().read_text(encoding="utf-8"))
    assert payload["entries"]
    ids = set()
    for entry in payload["entries"]:
        for field in REQUIRED:
            assert entry.get(field), entry.get("id")
        assert entry["id"] not in ids
        ids.add(entry["id"])
        assert entry["patterns"]
        assert entry["repair"]
        allowed = (
            "https://learn.microsoft.com/",
            "https://support.microsoft.com/",
            "https://sourceforge.net/",
            "https://github.com/",
            "https://www.gnu.org/",
            "https://www.rodsbooks.com/",
            "https://www.system-rescue.org/",
            "https://www.microsoft.com/",
            "https://launchpad.net/",
            "https://ms-sys.sourceforge.net/",
            "https://neosmart.net/",
        )
        for url in entry["sources"]:
            assert url.startswith(allowed), url
    doc = (ROOT / "docs" / "ERROR_REFERENCE.md").read_text(encoding="utf-8")
    assert "learn.microsoft.com" in doc
    print("catalog shape OK")


def test_classifier_uses_the_catalog() -> None:
    french = match_catalog("Les arguments spécifiés pour cette commande ne sont pas valides.")
    assert french[0]["id"] == "diskpart-arguments"
    specific = match_catalog("Setup failed 0xC1900101-0x20017")
    assert specific[0]["id"] == "setup-0xC1900101-0x20017"
    assert specific[0]["cause"] == "boot"
    assert classify_setup_failure(1, "0xC1900101-0x20017 boot configuration") == "boot"
    assert classify_setup_failure(1, "0xC1900101 driver rollback") == "driver"
    assert classify_setup_failure(1, "Setup failed 0xC1900200") == "compat"
    assert classify_setup_failure(1, r"C:\$WINDOWS.~BT\Sources\Rollback\setuperr.log") == "unknown"
    stop = match_catalog("Status: 0xc000000e Info: The boot selection failed")
    assert stop[0]["id"] == "stop-0xc000000e"
    assert "fix-device-refs" in stop[0]["repair"]
    plan = regeneration_plan([{"name": "file:BCD", "ok": False}, {"name": "drive-map", "ok": True}])
    assert plan[0] == "bcdedit-import"
    assert plan == repairs_for_ids(["file:BCD"])[:4]
    assert len(load_catalog()) >= 20
    grub = match_catalog("error: GRUB rescue")
    assert grub[0]["id"] == "grub-rescue"
    assert grub[0]["repair"][0] == "preserve-linux-efi"
    tools = load_tools()
    names = {item["name"] for item in tools}
    for required in ("Boot-Repair", "rEFInd", "OpenCore", "GRUB", "SystemRescue", "TestDisk", "ms-sys", "EasyBCD", "Rufus", "SetupDiag"):
        assert required in names
    for tool in tools:
        assert tool["reuse"] is False
        assert tool["license"]
        assert tool["source"].startswith(
            (
                "https://learn.microsoft.com/",
            "https://support.microsoft.com/",
                "https://sourceforge.net/",
                "https://github.com/",
                "https://www.gnu.org/",
                "https://www.rodsbooks.com/",
                "https://www.system-rescue.org/",
                "https://www.microsoft.com/",
                "https://launchpad.net/",
                "https://ms-sys.sourceforge.net/",
                "https://neosmart.net/",
            )
        )
        assert tool["maps_to"]
        assert "paid" not in tool["license"].lower()
    assert next(item for item in tools if item["name"] == "OpenCore")["license"] == "BSD-3-Clause"
    assert next(item for item in tools if item["name"] == "ms-sys")["reuse"] is False
    print("classifier OK")


def test_legacy_bios_setup_error_matches_both_apostrophes() -> None:
    straight = "The PC must use UEFI firmware (Legacy BIOS isn't supported)."
    curly = "The PC must use UEFI firmware (Legacy BIOS isn’t supported)."
    quoted_curly = '"The PC must use UEFI firmware (Legacy BIOS isn’t supported)."'
    assert "'" in straight
    assert "\u2019" in curly
    assert normalize_match_text(curly) == straight
    for sample in (straight, curly, quoted_curly, f"Setup stopped: {curly}"):
        hits = match_catalog(sample)
        assert hits, sample
        assert hits[0]["id"] == "setup-legacy-bios-uefi-required", sample
        assert "KB5143468" in hits[0]["cause"]
        assert "KB5142933" in hits[0]["cause"]
        assert "24H2" in hits[0]["cause"]
        assert "26H2" in hits[0]["cause"]
        assert hits[0]["repair"] == [
            "mbr2gpt-then-uefi",
            "openduet-opencore",
            "target-supported-win11",
        ]
        assert any(
            url.startswith("https://support.microsoft.com/") and "kb5143468" in url
            for url in hits[0]["sources"]
        )
    plan = repairs_for_ids(["setup-legacy-bios-uefi-required"])
    assert plan[0] == "mbr2gpt-then-uefi"
    assert "openduet-opencore" in plan
    assert "target-supported-win11" in plan
    # Requirement bypasses cannot restore removed Legacy BIOS boot components.
    assert classify_setup_failure(1, straight) != "compat"
    assert classify_setup_failure(1, curly) != "compat"
    doc = (ROOT / "docs" / "ERROR_REFERENCE.md").read_text(encoding="utf-8")
    assert "setup-legacy-bios-uefi-required" in doc
    assert "kb5143468-legacy-bios-boot-support-removal-from-future-windows-releases" in doc
    assert "isn't supported" in doc
    assert "isn’t supported" in doc
    print("legacy BIOS Setup error OK")


if __name__ == "__main__":
    test_catalog_is_sourced_and_complete()
    test_classifier_uses_the_catalog()
    test_legacy_bios_setup_error_matches_both_apostrophes()
    print("ALL error catalog tests passed")
