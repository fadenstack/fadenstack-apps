"""The desktop agent's step of the publish workflow (fadenstack-dev desktop-agent/34 PUB-10).

    python publish/desktop.py --tag desktop-v0.1.0-preview.1 --work WORK [--summary TEXT] [--severity normal]

With GH_TOKEN a read-only token for fadenstack/faden-agent-desktop (the environment's APP_RELEASES_READ_TOKEN). It reads
the private prerelease the desktop's release.yml made on the tag, checks it and lays out what is published:

  - the prerelease is a published prerelease of that tag (not a draft), and it holds nothing private (no symbols);
  - SHA256SUMS: every file it names is there and matches;
  - the setup, the portable zip and the full package carry the supply chain's cosign bundle (<file>.sigstore.json),
    signed with the apps' cosign key pair, one for Chrome, Office and the desktop (publish/keys/agents-cosign.pub, the
    public key https://fadenstack.com/security/agents-cosign.pub; no transparency log: the repository is private);
  - the index releases.<channel>-win-x64.json: its .sig from the tag's run is the app's key's and the index unchanged
    (an expired statement still counts here: the app list job signs it anew), its channel is the version's, and every
    package it names for this version is in the release with that size and SHA-256.

A release may also carry the Mac files (any file whose name has "osx-arm64"), built and signed on a Mac and uploaded to
the same prerelease. With none, everything above is all there is. With any, the whole Mac set is required:
  - SHA256SUMS-osx-arm64 names exactly the Mac files, and every one matches;
  - the setup package, the full package and the index releases.<channel>-osx-arm64.json of the version's channel;
  - no .sig for that index (the feed key never comes to a Mac; the app list job signs it, so what is committed as the
    index is trusted by every installed app). The index is read strictly: only "Assets", only Velopack's fields, no key
    twice. Its entries of this version are one Full and perhaps Deltas, under their exact names, each in
    SHA256SUMS-osx-arm64 with that size and SHA-256. An entry of another version must equal one of the index already
    committed here for the channel. The committed file is written anew from the checked entries.
What a Mac says about their signatures and notarisation is checked next, by publish/desktop_mac.py.

With or without Mac files, the only installer (.pkg, .mpkg, .dmg) a prerelease may hold is the checked Mac setup, and
every .nupkg must be one that an index names for this version.

WORK then holds what the common steps publish (publish/README.md):
  files/      every file of the prerelease: the public release desktop-v<version> in this repository
  repo/       updates/v1/desktop/<index> (and the Mac's, written anew from its checked entries): committed here; the app
              list job signs it and puts it on fadenstack.com
  entry.json  the release for apps.yaml (the setup and the zip, windows-x64; with Mac files the
              setup package too, macos-arm64)
  notes.md    the public release's text: the version's section of the desktop's CHANGELOG.md
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import shutil
import subprocess
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desktop_index  # noqa: E402

SOURCE_REPO = "fadenstack/faden-agent-desktop"
PUBLIC_DOWNLOADS = "https://github.com/fadenstack/fadenstack-apps/releases/download/"
PUBLIC_RELEASE = "https://github.com/fadenstack/fadenstack-apps/releases/tag/"
#: This repository: the committed indexes are below updates/v1/desktop/.
REPO_ROOT = Path(__file__).resolve().parent.parent
COSIGN_KEY = Path(__file__).resolve().parent / "keys" / "agents-cosign.pub"
#: The same public key where people get it (core's keys/agents-cosign.pub; the page's section #signing-key): the release
#: notes name it, with its SHA-256, in the command that checks a file.
SIGNING_KEY_URL = "https://fadenstack.com/security/agents-cosign.pub"
_SHA256 = re.compile(r"[0-9a-f]{64}")
RUNTIME = "win-x64"
PLATFORM = "windows-x64"
MAC_RUNTIME = "osx-arm64"
MAC_PLATFORM = "macos-arm64"
MAC_SUMS = f"SHA256SUMS-{MAC_RUNTIME}"
#: The Mac certificates (installer and app), exactly as pkgutil and spctl print them (Apple's have no umlaut).
MAC_TEAM = "MK48G695FY"
MAC_SIGNER = f"Developer ID Installer: Emagin8 UG (haftungsbeschrankt) ({MAC_TEAM})"
MAC_APP_SIGNER = f"Developer ID Application: Emagin8 UG (haftungsbeschrankt) ({MAC_TEAM})"
#: Installers: of these only the checked Mac setup is ever published.
_INSTALLERS = (".pkg", ".mpkg", ".dmg")
#: The supply chain's documents that the desktop's release.yml adds beside each file of SHA256SUMS, after the list is
#: made (seen on desktop-v0.1.4: SBOM, VEX, provenance and their cosign bundles).
_SUPPLY_CHAIN = (".cdx.json", ".cdx.json.sigstore.json", ".openvex.json", ".provenance.intoto.json",
                 ".provenance.sigstore.json", ".sbom.sigstore.json", ".sigstore.json")
#: What an entry of the Mac index may have. Velopack writes "NotesHTML".
_ASSET_FIELDS = frozenset({"PackageId", "Version", "Type", "FileName", "SHA1", "SHA256", "Size", "NotesMarkdown",
                           "NotesHtml", "NotesHTML"})
#: Files that install or run something: with Mac files, only the checked setup and packages may be of these kinds.
_MAC_PROGRAMS = (".pkg", ".nupkg", ".dmg", ".zip", ".exe", ".msi", ".tar", ".gz", ".tgz", ".xz", ".command", ".sh")

# The notes' sentences about the Mac files: the Writer's, with Compliance's yes (28 Dec 2026). publish/desktop_mac.py
# writes them in place of NOTES_MAC_MARK, and only once its check passed on exactly the files that get published.
NOTES_MAC_PLATFORMS = "Windows and macOS (Apple silicon)"
NOTES_MAC_BUILD = ("The Mac setup (.pkg) and the update package (.nupkg) are built on a Mac. "
                   "Emagin8 UG (haftungsbeschränkt) signs the setup and the app inside both packages.")
NOTES_MAC_SUMS = f"Check a Mac download against {MAC_SUMS}. In Terminal, run `shasum -a 256 <file>`."
NOTES_MAC_SIGNER = ("Check the Mac setup with `pkgutil --check-signature <pkg>` and `spctl --assess --type install -vv <pkg>`. "
                    f"Both print `{MAC_SIGNER}`. `spctl` also prints `source=Notarized Developer ID`.")
NOTES_MAC = f"{NOTES_MAC_BUILD} {NOTES_MAC_SUMS} {NOTES_MAC_SIGNER}"
#: Where the Mac lines go in notes.md until the Mac check has passed: an HTML comment, so it shows nowhere.
NOTES_MAC_MARK = "<!-- The Mac files' lines: publish/desktop_mac.py writes them here once its check passed. -->"

#: The desktop's versions: x.y.z on the stable channel, x.y.z-preview.N on the preview channel (build-release.ps1 picks
#: the channel so); PEP 440 reads both (0.1.0-preview.1 is 0.1.0rc1), as core's app list does. Nothing else is published.
_VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-preview\.(0|[1-9][0-9]*))?")
_SUM_LINE = re.compile(r"([0-9a-f]{64}) [ *]([^/\\]+)")
#: Never public (desktop-agent/34 §3.1): the debug symbols and the obfuscation's name map have their own artifact.
_PRIVATE = re.compile(r"(^symbols-|\.pdb$|name-?map)", re.IGNORECASE)


class StepProblem(Exception):
    """The prerelease is not one to publish."""


def channel_of(version: str) -> str:
    return "preview" if "-" in version else "stable"


def setup_name(version: str) -> str:
    return f"Fadenstack.Desktop-{channel_of(version)}-{RUNTIME}-Setup.exe"


def zip_name(version: str) -> str:
    return f"Fadenstack-Desktop-{version}-{RUNTIME}.zip"


def full_package_name(version: str) -> str:
    return f"Fadenstack.Desktop-{version}-{channel_of(version)}-{RUNTIME}-full.nupkg"


def index_name(version: str) -> str:
    return f"releases.{channel_of(version)}-{RUNTIME}.json"


def mac_setup_name(version: str) -> str:
    return f"Fadenstack.Desktop-{channel_of(version)}-{MAC_RUNTIME}-Setup.pkg"


def mac_full_package_name(version: str) -> str:
    return f"Fadenstack.Desktop-{version}-{channel_of(version)}-{MAC_RUNTIME}-full.nupkg"


def mac_index_name(version: str) -> str:
    return f"releases.{channel_of(version)}-{MAC_RUNTIME}.json"


def mac_files(folder: Path) -> list[str]:
    """The names of the Mac files in *folder*; any one of them means the release must have the whole Mac set."""
    return sorted(p.name for p in folder.iterdir() if MAC_RUNTIME in p.name.lower())


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def check_sums(src: Path, sums_name: str = "SHA256SUMS") -> dict[str, str]:
    """SHA256SUMS (or the Mac's list) of the prerelease: each named file there and matching; returns name to SHA-256."""
    sums_file = src / sums_name
    if not sums_file.is_file():
        raise StepProblem(f"the prerelease has no {sums_name}")
    sums: dict[str, str] = {}
    for line in sums_file.read_text(encoding="ascii").splitlines():
        if not line.strip():
            continue
        match = _SUM_LINE.fullmatch(line.strip())
        if match is None:
            raise StepProblem(f"{sums_name} has a line that is not '<sha256>  <file>': {line!r}")
        digest, name = match.groups()
        path = src / name
        if not path.is_file():
            raise StepProblem(f"{sums_name} names {name}, which the prerelease does not have")
        if _sha256(path) != digest:
            raise StepProblem(f"{name} does not match its SHA-256 in {sums_name}")
        sums[name] = digest
    return sums


def check_index(src: Path, version: str, sums: dict[str, str], now: datetime) -> Path:
    """The index of the version's channel: signed by the tag's run with the app's key, unchanged, its packages here."""
    name = index_name(version)
    index = src / name
    if not index.is_file():
        raise StepProblem(f"the prerelease has no {name}")
    others = sorted(p.name for p in src.glob(f"releases.*-{RUNTIME}.json") if p.name != name)
    if others:
        raise StepProblem(f"the prerelease has the index of another channel too: {', '.join(others)}")
    for needed in (name, f"{name}.sig"):
        if needed not in sums:
            raise StepProblem(f"SHA256SUMS does not name {needed}")
    signature = Path(f"{index}.sig")
    try:
        desktop_index.verify(index.read_bytes(), signature.read_bytes(), name, now, allow_expired=True)
    except desktop_index.IndexProblem as exc:
        raise StepProblem(f"{name}: {exc}") from exc
    check_packages(src, index, version, sums, "SHA256SUMS")
    return index


def version_assets(index: Path, version: str) -> list[dict]:
    """What the index lists for *version*."""
    try:
        assets = json.loads(index.read_bytes()).get("Assets")
    except (ValueError, AttributeError) as exc:
        raise StepProblem(f"{index.name} is not a Velopack index") from exc
    if not isinstance(assets, list):
        raise StepProblem(f"{index.name} lists no Assets")
    return [a for a in assets if isinstance(a, dict) and str(a.get("Version", "")) == version]


def check_packages(src: Path, index: Path, version: str, sums: dict[str, str], sums_name: str,
                   *, complete: bool = False) -> list[str]:
    """Every package the index names for *version* is listed in *sums* with that size and SHA-256 (*complete*: the
    index must give both); returns their names."""
    name = index.name
    mine = version_assets(index, version)
    if not any(a.get("Type") == "Full" for a in mine):
        raise StepProblem(f"{name} has no full package of {version}")
    for asset in mine:
        file = str(asset.get("FileName", ""))
        if not file or Path(file).name != file or file not in sums:
            raise StepProblem(f"{name} names {file!r} for {version}, which {sums_name} does not")
        path = src / file
        if complete and (asset.get("Size") is None or not asset.get("SHA256")):
            raise StepProblem(f"{name} gives no size or no SHA-256 for {file}")
        if asset.get("Size") is not None and asset.get("Size") != path.stat().st_size:
            raise StepProblem(f"{file}: its size is not the one {name} gives")
        if asset.get("SHA256") and str(asset["SHA256"]).lower() != sums[file]:
            raise StepProblem(f"{file}: its SHA-256 is not the one {name} gives")
    return [str(a["FileName"]) for a in mine]


def _unique_keys(pairs: list[tuple[str, object]]) -> dict:
    """A JSON object that says nothing twice: another reader might take the other value."""
    if len({key.casefold() for key, _ in pairs}) != len(pairs):
        raise StepProblem(f"an object has a key twice (in any case): {', '.join(repr(k) for k, _ in pairs)}")
    return dict(pairs)


def read_index(index: Path) -> list[dict]:
    """The entries of a Mac index, read strictly: only "Assets", each entry only Velopack's fields, of its product."""
    try:
        data = json.loads(index.read_bytes(), object_pairs_hook=_unique_keys)
    except StepProblem as exc:
        raise StepProblem(f"{index.name}: {exc}") from exc
    except (ValueError, RecursionError) as exc:
        raise StepProblem(f"{index.name} is not a Velopack index") from exc
    if not isinstance(data, dict) or set(data) != {"Assets"} or not isinstance(data["Assets"], list):
        raise StepProblem(f'{index.name} is not a Velopack index: it has exactly the list "Assets"')
    for asset in data["Assets"]:
        if not isinstance(asset, dict):
            raise StepProblem(f"{index.name}: an entry of Assets is not an object")
        unknown = sorted(set(asset) - _ASSET_FIELDS)
        if unknown:
            raise StepProblem(f"{index.name}: an entry has fields it may not have: {', '.join(map(repr, unknown))}")
        if asset.get("PackageId") != "Fadenstack.Desktop":
            raise StepProblem(f"{index.name}: an entry is not of Fadenstack.Desktop: {asset.get('PackageId')!r}")
        if not isinstance(asset.get("Version"), str):
            raise StepProblem(f"{index.name}: an entry has no Version")
    return data["Assets"]


def check_mac_index(src: Path, version: str, sums: dict[str, str], repo_root: Path) -> list[dict]:
    """The uploaded Mac index has no signature, and what is committed gets one: every entry must be a package checked
    here or one that is committed already. Returns the entries."""
    name = mac_index_name(version)
    assets = read_index(src / name)
    committed_file = repo_root / "updates" / "v1" / "desktop" / name
    # Compared as JSON text, so that 1, 1.0 and true stay apart.
    committed = {json.dumps(a, sort_keys=True) for a in read_index(committed_file)} if committed_file.is_file() else set()
    delta = f"Fadenstack.Desktop-{version}-{channel_of(version)}-{MAC_RUNTIME}-delta.nupkg"
    names = {"Full": mac_full_package_name(version), "Delta": delta}
    fulls = 0
    for asset in assets:
        other = asset["Version"]
        if other != version:
            if json.dumps(asset, sort_keys=True) not in committed:
                raise StepProblem(f"{name} has an entry of {other!r} that the index committed here does not have")
            continue
        kind, file = asset.get("Type"), asset.get("FileName")
        if kind not in ("Full", "Delta"):
            raise StepProblem(f"{name}: an entry of {version} is neither Full nor Delta: {kind!r}")
        if file != names[kind]:
            raise StepProblem(f"{name}: the {kind} package of {version} is {names[kind]}, not {file!r}")
        fulls += kind == "Full"
    if fulls != 1:
        raise StepProblem(f"{name} must name exactly one full package of {version}, {names['Full']}; it names {fulls}")
    check_packages(src, src / name, version, sums, MAC_SUMS, complete=True)
    return assets


def check_mac(src: Path, version: str, repo_root: Path = REPO_ROOT) -> list[dict] | None:
    """The Mac files, if the release has any: the whole set and nothing unchecked. Returns their index's entries, or
    None."""
    present = mac_files(src)
    if not present:
        return None
    name = mac_index_name(version)
    indexes = [n for n in present if n.lower().startswith("releases.")]
    if any(n.lower().endswith(".sig") for n in indexes):
        raise StepProblem(f"the prerelease has a .sig for the Mac index, which is never made: {', '.join(indexes)}")
    if indexes != [name]:
        raise StepProblem(f"the Mac files need the one index {name}; the prerelease has: {', '.join(indexes) or 'none'}")
    sums = check_sums(src, MAC_SUMS)
    listed, expected = set(sums), set(present) - {MAC_SUMS}
    if listed != expected:
        raise StepProblem(f"{MAC_SUMS} must name exactly the Mac files; missing from it: "
                          f"{', '.join(sorted(expected - listed)) or 'none'}; not Mac files: "
                          f"{', '.join(sorted(listed - expected)) or 'none'}")
    for needed in (mac_setup_name(version), mac_full_package_name(version)):
        if needed not in sums:
            raise StepProblem(f"the prerelease has no {needed}")
    assets = check_mac_index(src, version, sums, repo_root)
    checked = {mac_setup_name(version), *(a["FileName"] for a in assets if a["Version"] == version)}
    unchecked = [n for n in present if n.lower().endswith(_MAC_PROGRAMS) and n not in checked]
    if unchecked:
        raise StepProblem(f"the prerelease has Mac files nothing checks: {', '.join(unchecked)}")
    return assets


def check_installable(src: Path, version: str, index: Path, mac_assets: list[dict] | None) -> None:
    """No installer but the checked Mac setup, and no package that no index names for this version."""
    setups = {mac_setup_name(version)} if mac_assets is not None else set()
    packages = {a.get("FileName") for a in version_assets(index, version)}
    packages |= {a["FileName"] for a in mac_assets or [] if a["Version"] == version}
    unchecked = sorted(p.name for p in src.iterdir()
                       if (p.name.lower().endswith(_INSTALLERS) and p.name not in setups)
                       or (p.name.lower().endswith(".nupkg") and p.name not in packages))
    if unchecked:
        raise StepProblem(f"the prerelease has installers or packages nothing checks: {', '.join(unchecked)}")


def check_accounted(src: Path, sums: dict[str, str], mac: bool) -> None:
    """Every file of the prerelease is accounted for: named in SHA256SUMS (or, with Mac files, SHA256SUMS-osx-arm64),
    one of the two lists, or a supply-chain document of a file SHA256SUMS names. Anything else would go public unchecked."""
    allowed = set(sums) | {"SHA256SUMS"} | {f"{name}{suffix}" for name in sums for suffix in _SUPPLY_CHAIN}
    if mac:
        allowed |= set(check_sums(src, MAC_SUMS)) | {MAC_SUMS}
    stray = sorted(p.name for p in src.iterdir() if p.name not in allowed)
    if stray:
        raise StepProblem(f"the prerelease has files that no checksum list accounts for: {', '.join(stray)}")


def run_cosign(key: Path, bundle: Path, file: Path) -> None:
    """cosign verify-blob with the apps' public key and the supply chain's bundle (no transparency log)."""
    result = subprocess.run(
        ["cosign", "verify-blob", "--key", str(key), "--bundle", str(bundle), "--insecure-ignore-tlog=true", str(file)],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise StepProblem(f"{file.name}: cosign did not verify it with the apps' key: {result.stderr.strip()[-400:]}")


def check_signatures(src: Path, version: str, verify_blob: Callable[[Path, Path], None]) -> None:
    """The setup, the zip and the full package each carry a cosign bundle that verifies."""
    for name in (setup_name(version), zip_name(version), full_package_name(version)):
        file = src / name
        bundle = src / f"{name}.sigstore.json"
        if not file.is_file():
            raise StepProblem(f"the prerelease has no {name}")
        if not bundle.is_file():
            raise StepProblem(f"{name} has no cosign bundle ({bundle.name})")
        verify_blob(bundle, file)


def changelog_section(changelog: str, version: str) -> str:
    """The section '## <version>' (to the next '## ') of the desktop's CHANGELOG.md, or ''."""
    lines = changelog.splitlines()
    heading = re.compile(rf"^##\s+\[?{re.escape(version)}\]?(\s|$)")
    for i, line in enumerate(lines):
        if heading.match(line):
            body = []
            for rest in lines[i + 1:]:
                if rest.startswith("## "):
                    break
                body.append(rest)
            return "\n".join(body).strip()
    return ""


#: The closing paragraph the desktop's release rule gives a CHANGELOG section: "Report a vulnerability to
#: security@fadenstack.com, never in a public issue. Help: ...".
_CLOSING = re.compile(r"(To report|Report) a vulnerability\b[^\n]*security@fadenstack\.com", re.IGNORECASE)


def without_closing(section: str) -> str:
    """*section* without its last paragraph when that says where to report a vulnerability: the notes end with their
    own such paragraph (layout), so a section that ends so does not say it twice."""
    breaks = list(re.finditer(r"\n[ \t]*\n", section))
    if breaks and _CLOSING.match(section[breaks[-1].end():].strip()):
        return section[:breaks[-1].start()].rstrip()
    return section


def layout(src: Path, work: Path, tag: str, version: str, *, summary: str, severity: str, today: str, now: datetime,
           verify_blob: Callable[[Path, Path], None], key_sha256: str, changelog: str = "",
           repo_root: Path = REPO_ROOT) -> dict:
    """Checks the downloaded prerelease in *src* and writes files/, repo/, entry.json and notes.md into *work*;
    *key_sha256* is the SHA-256 of the cosign public key the files were checked with, for the notes."""
    if not _SHA256.fullmatch(key_sha256):
        raise ValueError("key_sha256 is not a SHA-256 in lower-case hex")
    if not _VERSION.fullmatch(version) or tag != f"desktop-v{version}":
        raise StepProblem(f"{tag} is not desktop-v<x.y.z> or desktop-v<x.y.z>-preview.<n>, the versions the desktop's "
                          "channels and core's app list (PEP 440) read")
    private = sorted(p.name for p in src.iterdir() if _PRIVATE.search(p.name))
    if private:
        raise StepProblem(f"the prerelease holds files that are never public: {', '.join(private)}")
    sums = check_sums(src)
    index = check_index(src, version, sums, now)
    check_signatures(src, version, verify_blob)
    mac_assets = check_mac(src, version, repo_root)
    check_installable(src, version, index, mac_assets)
    check_accounted(src, sums, mac_assets is not None)

    files = work / "files"
    files.mkdir(parents=True)
    for path in sorted(src.iterdir()):
        if path.is_file():
            shutil.copy2(path, files / path.name)
    repo = work / "repo" / "updates" / "v1" / "desktop"
    repo.mkdir(parents=True)
    shutil.copy2(index, repo / index.name)
    if mac_assets is not None:
        # Not the uploaded bytes: only what was checked, so no other reader can find more in them.
        (repo / mac_index_name(version)).write_text(json.dumps({"Assets": mac_assets}, indent=2) + "\n",
                                                    encoding="utf-8", newline="\n")

    def file_entry(name: str, kind: str, platform: str = PLATFORM) -> dict:
        path = src / name
        return {"platform": platform, "kind": kind, "url": f"{PUBLIC_DOWNLOADS}{tag}/{name}", "sha256": _sha256(path),
                "size": path.stat().st_size}

    entry = {
        "version": version,
        "channel": channel_of(version),
        "date": today,
        "severity": severity,
        "summary": {"en": " ".join(summary.split()) or f"Fadenstack desktop agent {version}"},
        "notes_url": f"{PUBLIC_RELEASE}{tag}",
        "files": [file_entry(setup_name(version), "setup"), file_entry(zip_name(version), "portable")],
    }
    if mac_assets is not None:
        entry["files"].append(file_entry(mac_setup_name(version), "setup", MAC_PLATFORM))
    (work / "entry.json").write_text(json.dumps(entry, indent=2) + "\n", encoding="utf-8", newline="\n")
    section = without_closing(changelog_section(changelog, version))
    platforms = NOTES_MAC_PLATFORMS if mac_assets is not None else "Windows"
    notes = [f"Fadenstack desktop agent {version} for {platforms}.", ""]
    if section:
        notes += [section, ""]
    notes += [
        f"Check a {'Windows ' if mac_assets is not None else ''}download against SHA256SUMS: in PowerShell, `Get-FileHash <file>`. "
        f"The {'Windows ' if mac_assets is not None else ''}setup, the zip and the full package are signed with cosign (`<file>.sigstore.json`) with Fadenstack's public key, "
        f"{SIGNING_KEY_URL} (SHA-256 `{key_sha256}`). Check a file with "
        f"`cosign verify-blob --key {SIGNING_KEY_URL} --bundle <file>.sigstore.json --insecure-ignore-tlog=true <file>`: "
        "it says `Verified OK`. The signatures are not in Sigstore's public log, hence `--insecure-ignore-tlog=true`. "
        "The SBOMs and the vulnerability report are beside them.",
        "",
        *([NOTES_MAC_MARK, ""] if mac_assets is not None else []),
        "Download page: https://fadenstack.com/agents/desktop/",
        "",
        # Every release's notes end with where to report a vulnerability and where to get help (Compliance, 5 Dec 2026).
        "To report a vulnerability: security@fadenstack.com, or this repository's Security tab; never in a public issue. "
        "Help: https://fadenstack.com/support/ (German: https://fadenstack.com/de/support/).",
    ]
    (work / "notes.md").write_text("\n".join(notes) + "\n", encoding="utf-8", newline="\n")
    return entry


def _gh(*args: str) -> str:
    result = subprocess.run(["gh", *args], capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise StepProblem(f"gh {args[0]} {args[1] if len(args) > 1 else ''}: {result.stderr.strip()[-400:]}")
    return result.stdout


def fetch(tag: str, dest: Path) -> str:
    """Downloads the private prerelease's files into *dest*; returns the desktop's CHANGELOG.md at the tag."""
    info = json.loads(_gh("release", "view", tag, "--repo", SOURCE_REPO, "--json", "tagName,isDraft,isPrerelease"))
    if info.get("tagName") != tag or info.get("isDraft") or not info.get("isPrerelease"):
        raise StepProblem(f"{SOURCE_REPO} {tag} is not a published prerelease of that tag")
    dest.mkdir(parents=True)
    _gh("release", "download", tag, "--repo", SOURCE_REPO, "--dir", str(dest))
    raw = json.loads(_gh("api", f"repos/{SOURCE_REPO}/contents/CHANGELOG.md?ref={tag}"))
    return base64.b64decode(raw.get("content", "")).decode("utf-8", errors="replace")


def _main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--summary", default="")
    parser.add_argument("--severity", choices=["normal", "security", "critical"], default="normal")
    args = parser.parse_args(argv)
    version = args.tag.removeprefix("desktop-v")
    now = datetime.now(UTC)
    try:
        # Checked before the tag reaches gh: desktop-v<SemVer> only.
        if not _VERSION.fullmatch(version) or args.tag != f"desktop-v{version}":
            raise StepProblem(f"{args.tag} is not desktop-v<x.y.z> or desktop-v<x.y.z>-preview.<n>")
        if not COSIGN_KEY.is_file():
            raise StepProblem(f"{COSIGN_KEY.name} is missing: the apps' cosign public key (the owner's key pair)")
        if args.work.exists() and any(args.work.iterdir()):
            raise StepProblem(f"{args.work} is not empty")
        changelog = fetch(args.tag, args.work / "src")
        entry = layout(args.work / "src", args.work, args.tag, version, summary=args.summary, severity=args.severity,
                       today=now.date().isoformat(), now=now, changelog=changelog,
                       verify_blob=lambda bundle, file: run_cosign(COSIGN_KEY, bundle, file),
                       key_sha256=hashlib.sha256(COSIGN_KEY.read_bytes()).hexdigest())
    except (StepProblem, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"desktop {version}: {len(list((args.work / 'files').iterdir()))} files checked; "
          f"setup {entry['files'][0]['sha256']}, zip {entry['files'][1]['sha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
