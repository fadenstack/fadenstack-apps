"""Tests of the publish workflow's scripts: python -m pytest publish/tests (pyyaml, cryptography, packaging)."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import plistlib
import sys
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app_entry  # noqa: E402
import desktop  # noqa: E402
import desktop_index  # noqa: E402
import desktop_mac  # noqa: E402

NOW = datetime(2026, 12, 1, 9, 0, 0, tzinfo=UTC)
VERSION = "0.0.1-preview.1"  # the rehearsal's: below every real release
TAG = f"desktop-v{VERSION}"
KEY_SHA256 = hashlib.sha256(b"a test cosign public key").hexdigest()


@pytest.fixture
def key(monkeypatch: pytest.MonkeyPatch) -> ec.EllipticCurvePrivateKey:
    """A P-256 key the app 'trusts' for the test (added to TRUSTED, gone afterwards)."""
    made = ec.generate_private_key(ec.SECP256R1())
    public = base64.b64encode(made.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
    monkeypatch.setitem(desktop_index.TRUSTED, "test-key", public)
    return made


# ---- the index's signature ----------------------------------------------------------------------------------------------


def test_a_signed_index_verifies_and_names_its_key(key):
    sig = desktop_index.sign(b'{"Assets":[]}', "releases.preview-win-x64.json", key, "test-key", NOW)

    key_id, expires = desktop_index.verify(b'{"Assets":[]}', sig, "releases.preview-win-x64.json", NOW + timedelta(days=13))

    assert key_id == "test-key"
    assert expires == NOW + timedelta(days=14)
    envelope = json.loads(sig)
    assert envelope["algorithm"] == "ES256" and len(base64.b64decode(envelope["signature"])) == 64


def test_a_changed_index_another_name_an_expired_statement_or_an_unknown_key_is_refused(key):
    sig = desktop_index.sign(b"index", "releases.preview-win-x64.json", key, "test-key", NOW)

    with pytest.raises(desktop_index.IndexProblem, match="not the one that was signed"):
        desktop_index.verify(b"index ", sig, "releases.preview-win-x64.json", NOW)
    with pytest.raises(desktop_index.IndexProblem, match="names another index"):
        desktop_index.verify(b"index", sig, "releases.stable-win-x64.json", NOW)
    with pytest.raises(desktop_index.IndexProblem, match="expired"):
        desktop_index.verify(b"index", sig, "releases.preview-win-x64.json", NOW + timedelta(days=14))
    desktop_index.verify(b"index", sig, "releases.preview-win-x64.json", NOW + timedelta(days=30), allow_expired=True)
    with pytest.raises(desktop_index.IndexProblem, match="does not trust"):
        desktop_index.verify(b"index", sig, "releases.preview-win-x64.json", NOW, trusted={"other": "x"})


def test_a_key_the_app_does_not_trust_signs_nothing():
    stranger = ec.generate_private_key(ec.SECP256R1())

    with pytest.raises(desktop_index.IndexProblem, match="not one the app trusts"):
        desktop_index.key_id_of(stranger, desktop_index.TRUSTED)


def test_the_key_file_is_pkcs8_base64_as_feed_sign_writes_it(key):
    text = base64.b64encode(key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption())).decode() + "\n"

    loaded = desktop_index.load_private_key(text)

    assert desktop_index.key_id_of(loaded, desktop_index.TRUSTED) == "test-key"
    with pytest.raises(desktop_index.IndexProblem):
        desktop_index.load_private_key("not a key")


# ---- apps.yaml ------------------------------------------------------------------------------------------------------------


APPS = """# The header stays.
# Two lines of it.

apps:
- id: desktop
  name:
    en: Desktop agent
  page: https://fadenstack.com/agents/desktop/
  releases: []
"""


def test_a_release_goes_first_and_the_header_stays(tmp_path):
    apps = tmp_path / "apps.yaml"
    apps.write_text(APPS, encoding="utf-8")
    (tmp_path / "e.json").write_text(json.dumps({"version": "0.1.0-preview.2", "files": []}), encoding="utf-8")
    source = yaml.safe_load(APPS)
    source["apps"][0]["releases"] = [{"version": "0.1.0-preview.1", "files": []}]
    apps.write_text(APPS.split("apps:")[0] + yaml.safe_dump(source, sort_keys=False), encoding="utf-8")

    assert app_entry._main(["--apps", str(apps), "--app", "desktop", "--entry", str(tmp_path / "e.json")]) == 0

    text = apps.read_text(encoding="utf-8")
    assert text.startswith("# The header stays.\n# Two lines of it.\n\n")
    assert [r["version"] for r in yaml.safe_load(text)["apps"][0]["releases"]] == ["0.1.0-preview.2", "0.1.0-preview.1"]


def test_a_listed_version_in_any_spelling_or_an_unknown_app_is_refused():
    source = yaml.safe_load(APPS)
    source["apps"][0]["releases"] = [{"version": "0.1.0rc1", "files": []}]

    with pytest.raises(app_entry.EntryProblem, match="never replaced"):
        app_entry.add(source, "desktop", {"version": "0.1.0-preview.1", "files": []})
    with pytest.raises(app_entry.EntryProblem, match="not in apps.yaml"):
        app_entry.add(source, "office", {"version": "1.0.0", "files": []})
    with pytest.raises(app_entry.EntryProblem, match="an entry has only"):
        app_entry.add(source, "desktop", {"version": "0.2.0", "files": [], "url": "https://x"})


# ---- the desktop's step -------------------------------------------------------------------------------------------------


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def prerelease(folder: Path, key: ec.EllipticCurvePrivateKey, *, extra: dict[str, bytes] | None = None) -> Path:
    """A private prerelease as the desktop's release.yml and the supply chain leave it."""
    folder.mkdir()
    files = {
        desktop.setup_name(VERSION): b"setup",
        desktop.zip_name(VERSION): b"portable zip",
        desktop.full_package_name(VERSION): b"full package",
        "THIRD-PARTY-NOTICES.txt": b"notices",
    }
    assets = [{"PackageId": "Fadenstack.Desktop", "Version": VERSION, "Type": "Full",
               "FileName": desktop.full_package_name(VERSION), "SHA256": _sha(b"full package").upper(), "Size": 12}]
    index = json.dumps({"Assets": assets}).encode()
    files[desktop.index_name(VERSION)] = index
    files[desktop.index_name(VERSION) + ".sig"] = desktop_index.sign(index, desktop.index_name(VERSION), key, "test-key",
                                                                     NOW - timedelta(days=20))
    files.update(extra or {})
    for name, data in files.items():
        (folder / name).write_bytes(data)
    (folder / "SHA256SUMS").write_text("".join(f"{_sha(d)}  {n}\n" for n, d in sorted(files.items())), encoding="ascii")
    # The supply chain's documents, added after SHA256SUMS.
    for name in (desktop.setup_name(VERSION), desktop.zip_name(VERSION), desktop.full_package_name(VERSION)):
        (folder / f"{name}.sigstore.json").write_text("{}", encoding="ascii")
    return folder


def run_layout(src: Path, work: Path, verified: list[str] | None = None, **kwargs) -> dict:
    seen = verified if verified is not None else []
    kwargs.setdefault("repo_root", work.parent / "repository")  # nothing committed unless a test puts it there
    return desktop.layout(src, work, TAG, VERSION, summary=kwargs.pop("summary", ""), severity="normal",
                          today="2026-12-01", now=NOW, verify_blob=lambda bundle, file: seen.append(file.name),
                          key_sha256=kwargs.pop("key_sha256", KEY_SHA256), **kwargs)


def test_a_good_prerelease_is_laid_out_for_the_public_release_the_repo_and_the_app_list(tmp_path, key):
    src = prerelease(tmp_path / "src", key)
    verified: list[str] = []
    changelog = f"# Changelog\n\n## {VERSION}\n\n- The rehearsal.\n\n## 0.0.9\n\n- Older.\n"

    entry = run_layout(src, tmp_path / "work", verified, changelog=changelog)

    assert sorted(verified) == sorted([desktop.setup_name(VERSION), desktop.zip_name(VERSION),
                                       desktop.full_package_name(VERSION)])
    assert sorted(p.name for p in (tmp_path / "work" / "files").iterdir()) == sorted(p.name for p in src.iterdir())
    assert (tmp_path / "work" / "repo" / "updates" / "v1" / "desktop" / "releases.preview-win-x64.json").read_bytes() == \
        (src / "releases.preview-win-x64.json").read_bytes()
    assert entry["channel"] == "preview" and entry["summary"] == {"en": f"Fadenstack desktop agent {VERSION}"}
    assert entry["notes_url"] == f"https://github.com/fadenstack/fadenstack-apps/releases/tag/{TAG}"
    setup, portable = entry["files"]
    assert (setup["platform"], setup["kind"], portable["kind"]) == ("windows-x64", "setup", "portable")
    assert setup["url"] == f"https://github.com/fadenstack/fadenstack-apps/releases/download/{TAG}/" + desktop.setup_name(VERSION)
    assert (setup["sha256"], setup["size"]) == (_sha(b"setup"), 5)
    assert json.loads((tmp_path / "work" / "entry.json").read_text(encoding="utf-8")) == entry
    notes = (tmp_path / "work" / "notes.md").read_text(encoding="utf-8")
    assert "- The rehearsal." in notes and "Older" not in notes
    # next to the checksums: the public key, its SHA-256 and the command that checks a file with it
    assert "SHA256SUMS" in notes and f"(SHA-256 `{KEY_SHA256}`)" in notes
    assert ("cosign verify-blob --key https://fadenstack.com/security/agents-cosign.pub --bundle <file>.sigstore.json "
            "--insecure-ignore-tlog=true <file>") in notes
    # the notes end with where to report a vulnerability and where to get help
    assert notes.rstrip("\n").endswith(
        "To report a vulnerability: security@fadenstack.com, or this repository's Security tab; never in a public issue. "
        "Help: https://fadenstack.com/support/ (German: https://fadenstack.com/de/support/).")


def test_a_section_that_ends_with_where_to_report_a_vulnerability_does_not_say_it_twice(tmp_path, key):
    changelog = (f"## {VERSION}\n\n- The rehearsal.\n\n### Known limitations\n\n- Write to security@fadenstack.com.\n\n"
                 "Report a vulnerability to security@fadenstack.com, never in a public issue. Help: "
                 "<https://fadenstack.com/support/>\n(German: <https://fadenstack.com/de/support/>).\n\n## 0.0.9\n")

    run_layout(prerelease(tmp_path / "src", key), tmp_path / "work", changelog=changelog)

    notes = (tmp_path / "work" / "notes.md").read_text(encoding="utf-8")
    assert "Report a vulnerability to" not in notes and "(German: <https" not in notes
    # the rest of the section stays, a list item that names the address too
    assert "- The rehearsal." in notes and "- Write to security@fadenstack.com." in notes
    assert notes.count("To report a vulnerability") == 1
    assert notes.rstrip("\n").endswith("(German: https://fadenstack.com/de/support/).")


def test_a_section_whose_last_paragraph_only_names_the_address_keeps_it():
    section = "- The rehearsal.\n\n### Known limitations\n\n- Write to security@fadenstack.com."
    assert desktop.without_closing(section) == section
    assert desktop.without_closing("Report a vulnerability to security@fadenstack.com.") == \
        "Report a vulnerability to security@fadenstack.com."


def test_the_entry_passes_core_s_rules_for_files(tmp_path, key):
    entry = run_layout(prerelease(tmp_path / "src", key), tmp_path / "work", summary="  The   first preview. ")

    assert entry["summary"] == {"en": "The first preview."}
    for f in entry["files"]:
        assert set(f) == {"platform", "kind", "url", "sha256", "size"}
        assert len(f["sha256"]) == 64 and f["size"] > 0


@pytest.mark.parametrize("change, problem", [
    ("symbols", "never public"),
    ("sums", "does not match its SHA-256"),
    ("bundle", "has no cosign bundle"),
    ("index", "is not the one that was signed"),
    ("package", "which SHA256SUMS does not"),
])
def test_a_prerelease_that_is_not_right_is_refused(tmp_path, key, change, problem):
    src = prerelease(tmp_path / "src", key, extra={"symbols-win-x64.zip": b"pdbs"} if change == "symbols" else None)
    if change == "sums":
        (src / desktop.zip_name(VERSION)).write_bytes(b"another zip")
    elif change == "bundle":
        (src / f"{desktop.setup_name(VERSION)}.sigstore.json").unlink()
    elif change == "index":
        index = src / desktop.index_name(VERSION)
        index.write_bytes(index.read_bytes().replace(b"Full", b"full"))
        sums = (src / "SHA256SUMS").read_text(encoding="ascii").splitlines()
        (src / "SHA256SUMS").write_text("".join(
            (f"{_sha(index.read_bytes())}  {index.name}" if line.endswith(f"  {index.name}") else line) + "\n"
            for line in sums), encoding="ascii")
    elif change == "package":
        index = src / desktop.index_name(VERSION)
        data = json.loads(index.read_bytes())
        data["Assets"].append({"Version": VERSION, "Type": "Delta", "FileName": "missing-delta.nupkg"})
        index.write_bytes(json.dumps(data).encode())
        (src / f"{index.name}.sig").write_bytes(desktop_index.sign(index.read_bytes(), index.name, key, "test-key", NOW))
        sums = (src / "SHA256SUMS").read_text(encoding="ascii").splitlines()
        fixed = {index.name: _sha(index.read_bytes()), f"{index.name}.sig": _sha((src / f"{index.name}.sig").read_bytes())}
        (src / "SHA256SUMS").write_text("".join(
            (f"{fixed[line.split('  ', 1)[1]]}  {line.split('  ', 1)[1]}" if line.split("  ", 1)[1] in fixed else line) + "\n"
            for line in sums), encoding="ascii")

    with pytest.raises(desktop.StepProblem, match=problem):
        run_layout(src, tmp_path / "work")


@pytest.mark.parametrize("version", ["0.1.0-preview.0.rehearsal", "0.1.0-alpha.1", "0.1.0-pre-1"])
def test_a_version_core_s_app_list_cannot_read_or_another_pre_release_is_refused(tmp_path, version):
    with pytest.raises(desktop.StepProblem, match="PEP 440|only that"):
        desktop.layout(tmp_path, tmp_path / "work", f"desktop-v{version}", version, summary="", severity="normal",
                       today="2026-12-01", now=NOW, verify_blob=lambda bundle, file: None, key_sha256=KEY_SHA256)


def test_a_failing_cosign_check_stops_the_step(tmp_path, key):
    src = prerelease(tmp_path / "src", key)

    def refuse(bundle: Path, file: Path) -> None:
        raise desktop.StepProblem(f"{file.name}: cosign did not verify it")

    with pytest.raises(desktop.StepProblem, match="cosign did not verify"):
        desktop.layout(src, tmp_path / "work", TAG, VERSION, summary="", severity="normal", today="2026-12-01", now=NOW,
                       verify_blob=refuse, key_sha256=KEY_SHA256)
    assert not (tmp_path / "work" / "files").exists()  # nothing laid out


@pytest.mark.parametrize("key_sha256", ["", "abc", KEY_SHA256.upper(), KEY_SHA256 + "0"])
def test_the_notes_never_name_a_key_hash_that_is_not_one(tmp_path, key, key_sha256):
    with pytest.raises(ValueError, match="key_sha256"):
        run_layout(prerelease(tmp_path / "src", key), tmp_path / "work", key_sha256=key_sha256)
    assert not (tmp_path / "work" / "files").exists()


# ---- the Mac files ------------------------------------------------------------------------------------------------------


MAC_PKG = desktop.mac_setup_name(VERSION)
MAC_FULL = desktop.mac_full_package_name(VERSION)
MAC_INDEX = desktop.mac_index_name(VERSION)
MAC_DELTA = f"Fadenstack.Desktop-{VERSION}-preview-osx-arm64-delta.nupkg"
MAC_SBOM = "sbom-osx-arm64.cdx.json"


def info_plist(fmt=plistlib.FMT_XML, **changes: str) -> bytes:
    info = {"CFBundleIdentifier": "com.fadenstack.desktop", "FadenstackVersion": VERSION,
            "CFBundleShortVersionString": "0.0.1", **changes}
    return plistlib.dumps(info, fmt=fmt)


def nuspec(package_id: str = "Fadenstack.Desktop", version: str = VERSION) -> bytes:
    return (f'<?xml version="1.0" encoding="utf-8"?>\n<package xmlns="http://schemas.microsoft.com/packaging/2010/07/'
            f'nuspec.xsd"><metadata><id>{package_id}</id><version>{version}</version></metadata></package>').encode()


def nupkg(entries: dict[str, tuple[bytes, int]] | None = None, *, more: dict[str, tuple[bytes, int]] | None = None) -> bytes:
    """A small full package: an app tree with two programs, a data file and a link, as vpk lays it out."""
    entries = entries or {
        "lib/app/Contents/MacOS/Faden.Desktop": (b"program", 0o755),
        "lib/app/Contents/MacOS/UpdateMac": (b"updater", 0o755),
        "lib/app/Contents/MacOS/Faden.Alias.__symlink": (b"Faden.Desktop", 0o777),
        "lib/app/Contents/Info.plist": (info_plist(), 0o644),
        "Fadenstack.Desktop.nuspec": (nuspec(), 0o644),
        "[Content_Types].xml": (b"<Types/>", 0o644),
        "_rels/.rels": (b"<Relationships/>", 0o644),
        "package/services/metadata/core-properties/1.psmdcp": (b"<coreProperties/>", 0o644),
    }
    entries = {**entries, **(more or {})}
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, (data, mode) in entries.items():
            info = zipfile.ZipInfo(name)
            info.external_attr = (0o100000 | mode) << 16
            archive.writestr(info, data)
    return buffer.getvalue()


def mac_asset(package: bytes, **changes) -> dict:
    return {"PackageId": "Fadenstack.Desktop", "Version": VERSION, "Type": "Full", "FileName": MAC_FULL,
            "SHA256": _sha(package).upper(), "Size": len(package), **changes}


def mac_index(package: bytes, *more: dict) -> bytes:
    return json.dumps({"Assets": [mac_asset(package), *more]}).encode()


def add_mac(src: Path, *, drop: tuple[str, ...] = (), change: dict[str, bytes] | None = None,
            unlisted: dict[str, bytes] | None = None, package: bytes | None = None) -> Path:
    """The Mac files as they are uploaded to the prerelease; *change* before SHA256SUMS-osx-arm64 is made."""
    package = package or nupkg()
    files = {MAC_PKG: b"installer", MAC_FULL: package, MAC_INDEX: mac_index(package), MAC_SBOM: b"{}"}
    files.update(change or {})
    for name in drop:
        del files[name]
    for name, data in {**files, **(unlisted or {})}.items():
        (src / name).write_bytes(data)
    (src / desktop.MAC_SUMS).write_text("".join(f"{_sha(d)}  {n}\n" for n, d in sorted(files.items())), encoding="ascii")
    return src


def test_a_release_with_mac_files_is_laid_out_with_them(tmp_path, key):
    src = add_mac(prerelease(tmp_path / "src", key))

    entry = run_layout(src, tmp_path / "work")

    work = tmp_path / "work"
    assert sorted(p.name for p in (work / "files").iterdir()) == sorted(p.name for p in src.iterdir())
    assert sorted(p.name for p in (work / "repo" / "updates" / "v1" / "desktop").iterdir()) == \
        [MAC_INDEX, desktop.index_name(VERSION)]
    assert [(f["platform"], f["kind"]) for f in entry["files"]] == \
        [("windows-x64", "setup"), ("windows-x64", "portable"), ("macos-arm64", "setup")]
    assert entry["files"][2] == {"platform": "macos-arm64", "kind": "setup", "sha256": _sha(b"installer"), "size": 9,
                                 "url": f"{desktop.PUBLIC_DOWNLOADS}{TAG}/{MAC_PKG}"}
    notes = (work / "notes.md").read_text(encoding="utf-8")
    assert notes.startswith(f"Fadenstack desktop agent {VERSION} for Windows and macOS (Apple silicon).\n")
    assert "Check a Windows download against SHA256SUMS:" in notes
    assert "The Windows setup, the zip and the full package are signed with cosign" in notes
    # who signs the Mac files: only once a Mac checked them (publish/desktop_mac.py), a mark until then
    assert notes.count(desktop.NOTES_MAC_MARK + "\n") == 1
    assert "Emagin8" not in notes and "pkgutil" not in notes and "SHA256SUMS-osx-arm64" not in notes
    assert "attestation" not in notes


def test_the_notes_of_a_windows_only_release_say_nothing_of_a_mac(tmp_path, key):
    run_layout(prerelease(tmp_path / "src", key), tmp_path / "work")

    notes = (tmp_path / "work" / "notes.md").read_text(encoding="utf-8")
    assert notes.startswith(f"Fadenstack desktop agent {VERSION} for Windows.\n")
    assert "Check a download against SHA256SUMS:" in notes and "The setup, the zip and the full package" in notes
    assert "Mac" not in notes and "Emagin8" not in notes


@pytest.mark.parametrize("how, problem", [
    ("no_pkg", "has no .*Setup.pkg"),
    ("no_nupkg", "has no .*full.nupkg"),
    ("no_index", "need the one index"),
    ("no_sums", "has no SHA256SUMS-osx-arm64"),
    ("index_names_unlisted", "which SHA256SUMS-osx-arm64 does not"),
    ("index_wrong_sha", "its SHA-256 is not the one"),
    ("index_wrong_size", "its size is not the one"),
    ("index_without_sha", "gives no size or no SHA-256"),
    ("file_changed", "does not match its SHA-256"),
    ("sig", "never made"),
    ("two_channels", "need the one index"),
    ("wrong_channel", "need the one index"),
    ("unlisted", "must name exactly the Mac files"),
    ("sums_names_windows_file", "not Mac files: THIRD-PARTY"),
    ("second_pkg", "nothing checks"),
    ("unnamed_nupkg", "nothing checks"),
])
def test_a_mac_set_that_is_not_right_is_refused(tmp_path, key, how, problem):
    src = prerelease(tmp_path / "src", key)
    stable_index = "releases.stable-osx-arm64.json"
    package = nupkg()
    asset = json.loads(mac_index(package))["Assets"][0]
    options: dict = {
        "no_pkg": {"drop": (MAC_PKG,)},
        "no_nupkg": {"drop": (MAC_FULL,)},
        "no_index": {"drop": (MAC_INDEX,)},
        "index_names_unlisted": {"change": {MAC_INDEX: mac_index(package, {**asset, "Type": "Delta",
                                                                           "FileName": MAC_DELTA})}},
        "index_wrong_sha": {"change": {MAC_INDEX: mac_index(b"x" * len(package))}},
        "index_wrong_size": {"change": {MAC_INDEX: json.dumps({"Assets": [{**asset, "Size": 1}]}).encode()}},
        "index_without_sha": {"change": {MAC_INDEX: json.dumps({"Assets": [{**asset, "SHA256": ""}]}).encode()}},
        "sig": {"change": {f"{MAC_INDEX}.sig": b"{}"}},
        "two_channels": {"change": {stable_index: b"{}"}},
        "wrong_channel": {"drop": (MAC_INDEX,), "change": {stable_index: mac_index(package)}},
        "unlisted": {"unlisted": {"notes-osx-arm64.txt": b"?"}},
        "second_pkg": {"change": {"Fadenstack.Desktop-stable-osx-arm64-Setup.pkg": b"other"}},
        "unnamed_nupkg": {"change": {"Fadenstack.Desktop-0.0.0-preview-osx-arm64-full.nupkg": b"old"}},
    }.get(how, {})
    add_mac(src, package=package, **options)
    if how == "no_sums":
        (src / desktop.MAC_SUMS).unlink()
    elif how == "file_changed":
        (src / MAC_PKG).write_bytes(b"another installer")
    elif how == "sums_names_windows_file":
        with (src / desktop.MAC_SUMS).open("a", encoding="ascii") as sums:
            sums.write(f"{_sha(b'notices')}  THIRD-PARTY-NOTICES.txt\n")

    with pytest.raises(desktop.StepProblem, match=problem):
        run_layout(src, tmp_path / "work")
    assert not (tmp_path / "work" / "files").exists()


def test_a_mac_checksum_list_alone_asks_for_the_whole_set(tmp_path, key):
    src = prerelease(tmp_path / "src", key)
    (src / desktop.MAC_SUMS).write_text("", encoding="ascii")

    with pytest.raises(desktop.StepProblem, match="need the one index"):
        run_layout(src, tmp_path / "work")


SIGNER = "Developer ID Installer: Emagin8 UG (haftungsbeschrankt) (MK48G695FY)"
APP_SIGNER = "Developer ID Application: Emagin8 UG (haftungsbeschrankt) (MK48G695FY)"
REQUIREMENT = '=anchor apple generic and certificate leaf[subject.OU] = "MK48G695FY"'
GOOD = {
    "pkgutil": f'Package "x.pkg":\n   Status: signed\n   Certificate Chain:\n    1. {SIGNER}\n       Expires: 2030\n',
    "stapler": "The validate action worked!\n",
    "install": f"x.pkg: accepted\nsource=Notarized Developer ID\norigin={SIGNER}\n",
    "execute": f"Fadenstack.app: accepted\nsource=Notarized Developer ID\norigin={APP_SIGNER}\n",
    "verify": "",
    "verify_program": "",
    "expand": "",
    "display": "CodeDirectory v=20500 size=646 flags=0x10000(runtime) hashes=9+7\nTeamIdentifier=MK48G695FY\n",
}


IN_PAYLOAD = "1.pkg/Payload/Fadenstack.app/Contents/"


def payload() -> dict[str, bytes]:
    """What `pkgutil --expand-full` leaves of a distribution package with one component (Velopack names it 1.pkg); the app has a helper app."""
    return {
        "Distribution": b"<installer-gui-script/>",
        "1.pkg/PackageInfo": b"<pkg-info/>",
        IN_PAYLOAD + "Info.plist": info_plist(plistlib.FMT_BINARY),
        IN_PAYLOAD + "MacOS/Faden.Desktop": b"program",
        IN_PAYLOAD + "Helpers/Helper.app/Contents/Info.plist": info_plist(CFBundleIdentifier="com.example.helper"),
    }


class FakeMac:
    """The macOS tools: what each prints, or an exit code; records what it was asked."""

    def __init__(self, payload_files: dict[str, bytes] | None = None, **answers):
        self.payload = payload() if payload_files is None else payload_files
        self.answers = {**GOOD, **answers}
        self.calls: list[list[str]] = []
        self.seen: dict[str, object] = {}

    def __call__(self, args: list[str]) -> tuple[int, str]:
        self.calls.append(args)
        if args[0] == "xcrun":
            tool = "stapler"
        elif args[0] == "spctl":
            tool = args[args.index("--type") + 1]
        elif args[0] == "codesign":
            tool = "display" if "--display" in args else "verify" if "--deep" in args else "verify_program"
        elif args[:2] == ["pkgutil", "--expand-full"]:
            tool = "expand"
            expanded = Path(args[-1])
            assert not expanded.exists()  # as pkgutil asks
            for name, data in self.payload.items():
                (expanded / name).parent.mkdir(parents=True, exist_ok=True)
                (expanded / name).write_bytes(data)
        else:
            tool = args[0]
        if tool == "verify" and os.path.lexists(Path(args[-1]) / "Contents/MacOS/Faden.Alias"):  # the full package's app
            app = Path(args[-1])
            self.seen = {"link": os.readlink(app / "Contents/MacOS/Faden.Alias"),
                         "executable": os.access(app / "Contents/MacOS/Faden.Desktop", os.X_OK),
                         "plist_executable": os.access(app / "Contents/Info.plist", os.X_OK)}
        answer = self.answers[tool]
        return (answer, "failed") if isinstance(answer, int) else (0, answer)


@pytest.fixture
def mac_work(tmp_path, key) -> Path:
    run_layout(add_mac(prerelease(tmp_path / "src", key)), tmp_path / "work")
    return tmp_path / "work"


def test_the_mac_lines_are_in_the_notes_once_the_mac_check_passed(mac_work):
    before = (mac_work / "notes.md").read_text(encoding="utf-8")

    desktop_mac.check(mac_work, FakeMac(), mac_work.parent / "repository")

    notes = (mac_work / "notes.md").read_text(encoding="utf-8")
    # The Writer's lines 2-4 word for word (Compliance's yes, 28 Dec 2026), in place of the mark and nowhere else.
    mac_lines = (
        "The Mac setup (.pkg) and the update package (.nupkg) are built on a Mac. Emagin8 UG (haftungsbeschränkt) signs "
        "the setup and the app inside both packages. Check a Mac download against SHA256SUMS-osx-arm64. In Terminal, run "
        "`shasum -a 256 <file>`. Check the Mac setup with `pkgutil --check-signature <pkg>` and "
        "`spctl --assess --type install -vv <pkg>`. Both print "
        "`Developer ID Installer: Emagin8 UG (haftungsbeschrankt) (MK48G695FY)`. `spctl` also prints "
        "`source=Notarized Developer ID`.")
    assert notes == before.replace(desktop.NOTES_MAC_MARK, mac_lines)
    assert notes.startswith(f"Fadenstack desktop agent {VERSION} for Windows and macOS (Apple silicon).\n")
    # the certificate's spelling only as what the tools print, the publisher's name in prose with the umlaut
    assert notes.count("haftungsbeschrankt") == 1 and notes.count("haftungsbeschränkt") == 1
    assert "attestation" not in notes and desktop.NOTES_MAC_MARK not in notes


@pytest.mark.parametrize("answers", [{"verify": 1}, {"execute": 3}, {"display": GOOD["display"].replace("(runtime)", "")}])
def test_a_mac_check_that_fails_leaves_the_notes_without_the_mac_lines(mac_work, answers):
    before = (mac_work / "notes.md").read_text(encoding="utf-8")

    with pytest.raises(desktop.StepProblem):
        desktop_mac.check(mac_work, FakeMac(**answers), mac_work.parent / "repository")
    assert (mac_work / "notes.md").read_text(encoding="utf-8") == before


@pytest.mark.parametrize("change", ["none", "twice", "gone"])
def test_the_mac_check_needs_the_notes_mark_once_before_any_tool_runs(mac_work, change):
    notes = mac_work / "notes.md"
    text = notes.read_text(encoding="utf-8")
    if change == "gone":
        notes.unlink()
    else:
        mark = desktop.NOTES_MAC_MARK + "\n"
        notes.write_text(text.replace(mark, "" if change == "none" else mark + mark), encoding="utf-8")
    mac = FakeMac()

    with pytest.raises(desktop.StepProblem, match="mark for the Mac lines exactly once|notes.md is not there"):
        desktop_mac.check(mac_work, mac, mac_work.parent / "repository")
    assert mac.calls == []


def test_the_mac_check_passes_and_unpacks_the_app_as_the_updater_does(mac_work):
    mac = FakeMac()

    line = desktop_mac.check(mac_work, mac, mac_work.parent / "repository")

    assert "3 program(s)" in line and "1 package(s)" in line
    assert mac.seen == {"link": "Faden.Desktop", "executable": True, "plist_executable": False}
    assert [c[0] for c in mac.calls] == ["pkgutil", "xcrun", "spctl", "pkgutil",
                                         "codesign", "codesign", "codesign", "xcrun", "spctl",
                                         "codesign", "codesign", "codesign", "codesign", "codesign", "xcrun", "spctl"]
    # our Developer ID is codesign's own question, the requirement one argument
    verifies = [c for c in mac.calls if "--verify" in c]
    assert len(verifies) == 5 and all(c[-3:-1] == ["-R", REQUIREMENT] and "--strict" in c for c in verifies)
    # the app the setup installs is checked as the full package's app is: signature, ticket, Gatekeeper
    apps = [Path(c[-1]) for c in mac.calls if "--deep" in c]
    assert len(apps) == 2 and apps[0].as_posix().endswith("/setup/1.pkg/Payload/Fadenstack.app")
    assert apps[1].as_posix().endswith("/0/Fadenstack.app")
    assert [Path(c[-1]) for c in mac.calls if c[0] == "xcrun"][1:] == apps
    assert [Path(c[-1]) for c in mac.calls if "execute" in c] == apps
    # the programs only, not the link
    assert [Path(c[-1]).name for c in mac.calls if "--display" in c] == ["Faden.Desktop", "Faden.Desktop", "UpdateMac"]
    assert mac.calls[0][-1] == str(mac_work / "files" / MAC_PKG)


def test_the_mac_check_unpacks_the_full_package_only(tmp_path, key):
    package = nupkg()
    delta = b"only differences"
    delta_name = MAC_FULL.replace("-full.nupkg", "-delta.nupkg")
    index = mac_index(package, {"PackageId": "Fadenstack.Desktop", "Version": VERSION, "Type": "Delta",
                                "FileName": delta_name, "SHA256": _sha(delta).upper(), "Size": len(delta)})
    src = add_mac(prerelease(tmp_path / "src", key), change={MAC_INDEX: index, delta_name: delta}, package=package)
    run_layout(src, tmp_path / "work")
    mac = FakeMac()

    line = desktop_mac.check(tmp_path / "work", mac, tmp_path / "repository")

    assert "1 package(s)" in line
    assert not any(delta_name in arg for call in mac.calls for arg in call)


OFF = "override=security disabled\n"


@pytest.mark.parametrize("answers, problem", [
    ({"pkgutil": GOOD["pkgutil"].replace("MK48G695FY", "AAAAAAAAAA")}, "is not signed by"),
    ({"pkgutil": GOOD["pkgutil"].replace("beschrankt", "beschränkt")}, "is not signed by"),
    ({"pkgutil": GOOD["pkgutil"].replace("1. ", "2. ")}, "is not signed by"),
    ({"pkgutil": 1}, "signature of .* failed"),
    ({"install": GOOD["install"] + OFF}, "overridden"),
    ({"execute": GOOD["execute"] + OFF}, "overridden"),
    ({"install": f"x.pkg: accepted\norigin={SIGNER}\n"}, "not 'source=Notarized Developer ID'"),
    ({"execute": "x: accepted\nsource=Developer ID\n"}, "not 'source=Notarized Developer ID'"),
    ({"install": "x.pkg: accepted\nsource=Notarized Developer ID\norigin=Developer ID Installer: Other\n"},
     "origin is not"),
    ({"execute": 3}, "Gatekeeper on Fadenstack.app failed"),
    ({"stapler": 65}, "ticket of .* failed"),
    ({"verify": 1}, "signature of the app .* failed"),
    ({"display": GOOD["display"].replace("MK48G695FY", "AAAAAAAAAA")}, "not signed by MK48G695FY"),
    ({"display": GOOD["display"].replace("(runtime)", "(none)")}, "lacks the hardened runtime"),
    ({"display": GOOD["display"] + "TeamIdentifier=AAAAAAAAAA\n"}, "not signed by MK48G695FY"),
    ({"display": "TeamIdentifier=MK48G695FY\n" + GOOD["display"]}, "not signed by MK48G695FY"),
    ({"display": GOOD["display"] + "CodeDirectory v=1 flags=0x0(none)\n"}, "lacks the hardened runtime"),
    ({"verify_program": 3}, "signature of Faden.Desktop failed"),
    ({"expand": 1}, "Unpacking .* failed"),
    ({"execute": GOOD["execute"].replace("MK48G695FY", "AAAAAAAAAA")}, "origin is not Developer ID Application"),
    ({"execute": GOOD["execute"] + "origin=Developer ID Application: Other\n"}, "origin is not"),
])
def test_the_mac_check_fails_on(mac_work, answers, problem):
    with pytest.raises(desktop.StepProblem, match=problem):
        desktop_mac.check(mac_work, FakeMac(**answers), mac_work.parent / "repository")


def test_the_mac_check_reads_no_file_whose_sha_256_is_not_the_listed_one(mac_work):
    (mac_work / "files" / MAC_PKG).write_bytes(b"changed")
    mac = FakeMac()

    with pytest.raises(desktop.StepProblem, match="does not match its SHA-256"):
        desktop_mac.check(mac_work, mac, mac_work.parent / "repository")
    assert mac.calls == []


def test_the_mac_check_has_nothing_to_do_without_mac_files(tmp_path, key, capsys):
    run_layout(prerelease(tmp_path / "src", key), tmp_path / "work")

    assert desktop_mac._main(["--work", str(tmp_path / "work")]) == 0
    assert "no Mac files" in capsys.readouterr().out
    # but a missing files/ is no pass
    assert desktop_mac._main(["--work", str(tmp_path / "nothing")]) == 1


@pytest.mark.parametrize("entries", [
    {"lib/app/../../out": (b"x", 0o644)},
    {"lib/app/Contents/out.__symlink": (b"../../..", 0o777)},
    {"lib/app/Contents/abs.__symlink": (b"/etc", 0o777)},
    {"lib/app/a.__symlink": (b".", 0o777), "lib/app/a/b.__symlink": (b"..", 0o777)},
    {"lib/app/a.__symlink": (b"Contents", 0o777), "lib/app/a/file": (b"x", 0o644)},
])
def test_a_package_cannot_write_or_link_outside_the_app(tmp_path, entries):
    package = tmp_path / "p.nupkg"
    package.write_bytes(nupkg({**entries, "Fadenstack.Desktop.nuspec": (nuspec(), 0o644)}))

    with pytest.raises(desktop.StepProblem,
                       match="outside the app|not plain|cannot be unpacked|two entries for one name"):
        desktop_mac.expand_package(package, tmp_path / "deep" / "er" / "Fadenstack.app")
    assert not (tmp_path / "deep" / "out").exists()


# ---- the Mac index is signed later: only checked entries get there ------------------------------------------------------


def commit_index(root: Path, *assets: dict) -> None:
    folder = root / "updates" / "v1" / "desktop"
    folder.mkdir(parents=True)
    (folder / MAC_INDEX).write_text(json.dumps({"Assets": list(assets)}), encoding="utf-8")


def older(version: str = "0.0.0-preview.9", **changes) -> dict:
    name = f"Fadenstack.Desktop-{version}-preview-osx-arm64-full.nupkg"
    return mac_asset(b"older", **{"Version": version, "FileName": name, **changes})


def mac_release(tmp_path: Path, key, index: bytes, **kwargs) -> Path:
    package = kwargs.pop("package", None) or nupkg()
    return add_mac(prerelease(tmp_path / "src", key), package=package, change={MAC_INDEX: index, **kwargs})


def refused(tmp_path: Path, src: Path, problem: str) -> None:
    with pytest.raises(desktop.StepProblem, match=problem):
        run_layout(src, tmp_path / "work")
    assert not (tmp_path / "work" / "files").exists() and not (tmp_path / "work" / "repo").exists()


def test_the_committed_mac_index_is_written_from_the_checked_entries(tmp_path, key):
    package = nupkg()
    delta = mac_asset(b"delta", Type="Delta", FileName=MAC_DELTA)
    full = mac_asset(package, NotesMarkdown="Neu: \u00e4", NotesHTML="<p>Neu</p>", SHA1="AB")
    commit_index(tmp_path / "repository", older())
    uploaded = b"\xef\xbb\xbf" + json.dumps({"Assets": [full, older(), delta]}).encode() + b"\r\n"
    src = mac_release(tmp_path, key, uploaded, package=package, **{MAC_DELTA: b"delta"})

    run_layout(src, tmp_path / "work")

    written = (tmp_path / "work" / "repo" / "updates" / "v1" / "desktop" / MAC_INDEX).read_bytes()
    assert written == (json.dumps({"Assets": [full, older(), delta]}, indent=2) + "\n").encode("utf-8")
    assert (tmp_path / "work" / "files" / MAC_INDEX).read_bytes() == uploaded


@pytest.mark.parametrize("committed, entry", [
    (None, older()),
    (older(), older("9.0.0")),
    (older(), older("9.0.0", FileName="https://example.com/evil.nupkg")),
    (older(), older(FileName="https://example.com/evil.nupkg")),
    (older(), older(Size=5.0)),
    (older(), older(NotesMarkdown="new text")),
])
def test_an_entry_of_another_version_must_be_committed_already(tmp_path, key, committed, entry):
    if committed:
        commit_index(tmp_path / "repository", committed)
    package = nupkg()

    refused(tmp_path, mac_release(tmp_path, key, mac_index(package, entry), package=package), "committed here does not have")


@pytest.mark.parametrize("change, problem", [
    ({"Type": "full"}, "neither Full nor Delta"),
    ({"Type": "Portable"}, "neither Full nor Delta"),
    ({"Type": None}, "neither Full nor Delta"),
    ({"Type": "Delta"}, "the Delta package of .* is"),
    ({"FileName": "https://example.com/" + MAC_FULL}, "the Full package of .* is"),
    ({"PackageId": "Fadenstack.Office"}, "not of Fadenstack.Desktop"),
    ({"Url": "https://example.com"}, "fields it may not have"),
    ({"filename": "x.nupkg"}, "fields it may not have|a key twice"),
    ({"Version": 1}, "has no Version"),
])
def test_an_entry_of_this_version_is_exactly_a_checked_package(tmp_path, key, change, problem):
    package = nupkg()
    index = json.dumps({"Assets": [mac_asset(package, **change)]}).encode()

    refused(tmp_path, mac_release(tmp_path, key, index, package=package), problem)


@pytest.mark.parametrize("how, problem", [
    ("two_fulls", "exactly one full package"),
    ("no_full", "exactly one full package"),
    ("delta_name", "the Delta package of .* is"),
    ("top_key", "exactly the list"),
    ("not_an_object", "not an object"),
    ("key_twice", "a key twice"),
    ("key_in_another_case", "a key twice"),
    ("assets_twice", "a key twice"),
    ("not_json", "not a Velopack index"),
])
def test_a_mac_index_that_could_be_read_two_ways_is_refused(tmp_path, key, how, problem):
    package = nupkg()
    asset = json.dumps(mac_asset(package))
    delta = mac_asset(b"delta", Type="Delta", FileName=MAC_DELTA)
    index = {
        "two_fulls": f'{{"Assets": [{asset}, {asset}]}}',
        "no_full": json.dumps({"Assets": [delta]}),
        "delta_name": mac_index(package, {**delta, "FileName": "other-osx-arm64-delta.nupkg"}).decode(),
        "top_key": f'{{"Assets": [{asset}], "More": []}}',
        "not_an_object": f'{{"Assets": [{asset}, "x"]}}',
        "key_twice": f'{{"Assets": [{{"FileName": "evil", {asset[1:]}]}}',
        "key_in_another_case": f'{{"Assets": [{{"filename": "evil", {asset[1:]}]}}',
        "assets_twice": f'{{"Assets": [], "Assets": [{asset}]}}',
        "not_json": "[" * 100000,
    }[how].encode()

    refused(tmp_path, mac_release(tmp_path, key, index, package=package, **{MAC_DELTA: b"delta"}), problem)


def test_a_delta_goes_only_with_a_full_package_whose_app_is_checked(tmp_path, key):
    package = nupkg()
    index = mac_index(package, mac_asset(b"delta", Type="Delta", FileName=MAC_DELTA))
    src = mac_release(tmp_path, key, index, package=package, **{MAC_DELTA: b"delta"})
    run_layout(src, tmp_path / "work")

    with pytest.raises(desktop.StepProblem, match="signature of the app .* failed"):
        desktop_mac.check(tmp_path / "work", FakeMac(verify=3), tmp_path / "repository")


@pytest.mark.parametrize("name", ["Extra.pkg", "Extra.MPKG", "Extra.dmg"])
@pytest.mark.parametrize("with_mac", [False, True])
def test_an_installer_nothing_checks_is_refused(tmp_path, key, name, with_mac):
    src = prerelease(tmp_path / "src", key, extra={name: b"?"})
    if with_mac:
        add_mac(src)

    refused(tmp_path, src, f"nothing checks: {name}")


def test_a_package_no_index_names_is_refused(tmp_path, key):
    src = prerelease(tmp_path / "src", key, extra={"Other.nupkg": b"?"})

    refused(tmp_path, src, "nothing checks: Other.nupkg")


# ---- what is in the packages -------------------------------------------------------------------------------------------


@pytest.mark.parametrize("entry, problem", [
    ("tools/x", "neither the app nor package metadata"),
    ("evil.exe", "neither the app nor package metadata"),
    ("sub/x.nuspec", "neither the app nor package metadata"),
    ("Lib/app/Contents/MacOS/Faden.Desktop", "not under lib/app/"),
    ("lib/App/x", "not under lib/app/"),
    ("lib/other", "not under lib/app/"),
    ("lib\\app\\x", "backslash"),
    ("lib/app/a\nb", "control character"),
    ("lib/app/a\x7f", "control character"),
    ("lib/app/./x", "not plain"),
    ("lib/app//x", "not plain"),
    ("lib/app/Contents/info.plist", "two entries for one name"),
    ("lib/app/contents/x", "two entries for one name"),
    ("lib/app/Contents/MacOS", "two entries for one name"),
    ("lib/app/Contents/MacOS/Faden.Alias", "two entries for one name"),
    ("lib/app/x.__SYMLINK", "another spelling"),
    ("Second.nuspec", "2 .nuspec files"),
])
def test_a_package_with_an_entry_two_readers_could_take_differently_is_refused(tmp_path, entry, problem):
    package = tmp_path / "p.nupkg"
    package.write_bytes(nupkg(more={entry: (b"x", 0o644)}))

    with pytest.raises(desktop.StepProblem, match=problem):
        desktop_mac.expand_package(package, tmp_path / "app")


def test_a_name_cut_at_a_nul_or_given_twice_is_refused(tmp_path):
    package = tmp_path / "p.nupkg"
    package.write_bytes(nupkg(more={"lib/app/aQb": (b"x", 0o644)}).replace(b"lib/app/aQb", b"lib/app/a\x00b"))
    with pytest.raises(desktop.StepProblem, match="control character"):
        desktop_mac.expand_package(package, tmp_path / "app")

    with pytest.warns(UserWarning, match="Duplicate"), zipfile.ZipFile(package, "w") as archive:
        archive.writestr("lib/app/a", b"1")
        archive.writestr("lib/app/a", b"2")
    with pytest.raises(desktop.StepProblem, match="two entries for one name"):
        desktop_mac.expand_package(package, tmp_path / "again")


@pytest.mark.parametrize("package, problem", [
    (nupkg(more={"lib/app/Contents/Info.plist": (info_plist(CFBundleIdentifier="com.fadenstack.office"), 0o644)}),
     "CFBundleIdentifier is"),
    (nupkg(more={"lib/app/Contents/Info.plist": (info_plist(FadenstackVersion="0.0.0"), 0o644)}), "FadenstackVersion is"),
    (nupkg(more={"lib/app/Contents/Info.plist": (info_plist(CFBundleShortVersionString=VERSION), 0o644)}),
     "CFBundleShortVersionString is"),
    (nupkg(more={"lib/app/Contents/Info.plist": (b"broken", 0o644)}), "cannot be read"),
    (nupkg(more={"Fadenstack.Desktop.nuspec": (nuspec(package_id="Fadenstack.Office"), 0o644)}), "does not give the id"),
    (nupkg(more={"Fadenstack.Desktop.nuspec": (nuspec(version="0.0.0"), 0o644)}), "does not give the version"),
    (nupkg(more={"Fadenstack.Desktop.nuspec": (b"<package", 0o644)}), "is not XML"),
])
def test_the_full_package_is_this_product_in_this_version(tmp_path, key, package, problem):
    run_layout(add_mac(prerelease(tmp_path / "src", key), package=package), tmp_path / "work")
    mac = FakeMac()

    with pytest.raises(desktop.StepProblem, match=problem):
        desktop_mac.check(tmp_path / "work", mac, tmp_path / "repository")
    assert mac.calls == []


@pytest.mark.parametrize("files, problem", [
    ({}, "it installs 0"),
    ({"1.pkg/Payload/Other.app/Contents/Info.plist": info_plist()}, "it installs 2"),
    ({IN_PAYLOAD + "Info.plist": info_plist(FadenstackVersion="0.0.0")}, "FadenstackVersion is"),
    ({IN_PAYLOAD + "Info.plist": info_plist(CFBundleIdentifier="com.fadenstack.office")}, "CFBundleIdentifier is"),
    ({IN_PAYLOAD + "Info.plist": info_plist(CFBundleShortVersionString="9.9.9")}, "CFBundleShortVersionString is"),
    ({IN_PAYLOAD + "a\nb": b""}, "control character"),
])
def test_the_setup_package_installs_this_app_in_this_version(mac_work, files, problem):
    mac = FakeMac({**payload(), **files} if files else {})

    with pytest.raises(desktop.StepProblem, match=problem):
        desktop_mac.check(mac_work, mac, mac_work.parent / "repository")
    assert not any(c[0] == "codesign" for c in mac.calls)


@pytest.mark.parametrize("name", ["evil.exe", "notes.txt", "Fadenstack.Desktop-stable-win-x64-Setup.exe.cdx.json.bak",
                                  "unlisted.bin.sigstore.json"])
def test_a_file_no_checksum_list_accounts_for_is_refused(tmp_path, key, name):
    src = prerelease(tmp_path / "src", key)
    (src / name).write_bytes(b"?")

    with pytest.raises(desktop.StepProblem, match="no checksum list accounts for"):
        run_layout(src, tmp_path / "work")
    assert not (tmp_path / "work" / "files").exists()


def test_the_supply_chains_documents_beside_listed_files_are_published(tmp_path, key):
    src = prerelease(tmp_path / "src", key)
    for name in (desktop.setup_name(VERSION), "THIRD-PARTY-NOTICES.txt"):
        for suffix in desktop._SUPPLY_CHAIN:
            (src / f"{name}{suffix}").write_text("{}", encoding="ascii")

    run_layout(src, tmp_path / "work")

    assert (tmp_path / "work" / "files" / f"{desktop.setup_name(VERSION)}.provenance.intoto.json").is_file()
