"""Tests of the publish workflow's scripts: python -m pytest publish/tests (pyyaml, cryptography, packaging)."""

from __future__ import annotations

import base64
import hashlib
import json
import sys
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
