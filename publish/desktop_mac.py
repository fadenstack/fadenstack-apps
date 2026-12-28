"""The macOS check of the desktop's release: what a person's Mac would say about the files that get published.

    python publish/desktop_mac.py --work WORK

Runs on macOS, after publish/desktop.py, on WORK/files (the bytes of the public release). A release without Mac files
passes at once. Otherwise, first every file it looks at matches SHA256SUMS-osx-arm64; then
  - the full package of this version, unpacked as the updater does: nothing in it but the app under lib/app/ and the
    package's own metadata, no name two readers could take differently; its .nuspec and the app's Info.plist say
    Fadenstack.Desktop (com.fadenstack.desktop) in this version;
  - the setup package: signed with our Developer ID Installer certificate, stapled, notarised for Gatekeeper, and the one
    app in it has the same Info.plist;
  - the app in the setup package and the app of the full package: codesign accepts each and every program in
    Contents/MacOS against the requirement of our Developer ID (Apple anchor, our Team ID), every program has the
    hardened runtime, and each app is stapled and notarised for Gatekeeper as ours.
Any doubt fails, also a Gatekeeper that accepts only because it is switched off. The publish workflow publishes nothing
unless this passes. Only then does it write the notes' Mac lines into WORK/notes.md, where publish/desktop.py left
their mark: the public notes say who signs the Mac files only after a Mac checked exactly those files (Compliance,
28 Dec 2026).
"""

from __future__ import annotations

import argparse
import json
import os
import plistlib
import re
import stat
import subprocess
import sys
import tempfile
import unicodedata
import xml.etree.ElementTree as ElementTree
import zipfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desktop  # noqa: E402

#: Runs a program with these arguments (no shell); returns its exit code and everything it printed.
Runner = Callable[[list[str]], tuple[int, str]]

_IN_PACKAGE = "lib/app/"
_LINK = ".__symlink"
BUNDLE_ID = "com.fadenstack.desktop"
PACKAGE_ID = "Fadenstack.Desktop"
#: What codesign itself checks, so no text of a signature has to be believed.
REQUIREMENT = f'=anchor apple generic and certificate leaf[subject.OU] = "{desktop.MAC_TEAM}"'
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
#: The zip extra field that gives an entry a second name.
_UNICODE_PATH = 0x7075


def run_tool(args: list[str]) -> tuple[int, str]:
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
    return result.returncode, result.stdout.decode("utf-8", errors="replace")


def _checked(run: Runner, what: str, args: list[str]) -> str:
    code, output = run(args)
    if code != 0:
        raise desktop.StepProblem(f"{what} failed ({code}): {output.strip()[-600:]}")
    return output


def _notarised(run: Runner, kind: str, path: Path) -> str:
    """Gatekeeper's answer on *path*: accepted because it is notarised, never because of a setting of this Mac."""
    what = f"Gatekeeper on {path.name}"
    output = _checked(run, what, ["spctl", "--assess", "--type", kind, "-vv", str(path)])
    if "override=" in output:
        raise desktop.StepProblem(f"{what}: its answer is overridden (assessments off?): {output.strip()[-600:]}")
    if not re.search(r"(?m)^source=Notarized Developer ID$", output):
        raise desktop.StepProblem(f"{what}: not 'source=Notarized Developer ID': {output.strip()[-600:]}")
    return output


def check_installer(run: Runner, package: Path) -> None:
    signer = re.escape(desktop.MAC_SIGNER)
    output = _checked(run, f"The signature of {package.name}", ["pkgutil", "--check-signature", str(package)])
    if not re.search(rf"(?m)^\s*1\. {signer}\s*$", output):
        raise desktop.StepProblem(f"{package.name} is not signed by {desktop.MAC_SIGNER}: {output.strip()[-600:]}")
    _checked(run, f"The ticket of {package.name}", ["xcrun", "stapler", "validate", str(package)])
    output = _notarised(run, "install", package)
    if not re.search(rf"(?m)^origin={signer}$", output):
        raise desktop.StepProblem(f"Gatekeeper on {package.name}: the origin is not {desktop.MAC_SIGNER}")


def _fold(name: str) -> str:
    """As a Mac's file system compares names: without case and Unicode form."""
    return unicodedata.normalize("NFD", name).casefold()


def _extra_ids(extra: bytes) -> set[int]:
    ids = set()
    while len(extra) >= 4:
        ids.add(int.from_bytes(extra[:2], "little"))
        extra = extra[4 + int.from_bytes(extra[2:4], "little"):]
    return ids


def check_entries(archive: zipfile.ZipFile, package: str) -> None:
    """Fails on anything the updater on a Mac might take differently than this script: only the app under exactly
    lib/app/ and the package's metadata, every name plain and once."""
    seen: dict[str, tuple[str, bool]] = {}  # folded path: its spelling, and whether it is a folder
    nuspecs = 0
    for info in archive.infolist():
        name = info.orig_filename

        def refuse(why: str, name: str = name) -> desktop.StepProblem:
            return desktop.StepProblem(f"{package} has {why}: {name!r}")

        if _CONTROL.search(name) or "\\" in name:
            raise refuse("a name with a control character or a backslash")
        if info.filename != name or _UNICODE_PATH in _extra_ids(info.extra):
            raise refuse("an entry with two names")
        if not name.isascii() and not info.flag_bits & 0x800:
            raise refuse("a name that does not say it is UTF-8")
        if info.flag_bits & 0x1:
            raise refuse("an encrypted entry")
        if stat.S_IFMT(info.external_attr >> 16) not in (0, stat.S_IFREG, stat.S_IFDIR):
            raise refuse("an entry that is neither a file nor a folder")
        folder = name.endswith("/")
        parts = name.removesuffix("/").split("/")
        if any(part in ("", ".", "..") for part in parts):
            raise refuse("a path outside the app or one that is not plain")
        in_app = name.startswith(_IN_PACKAGE)
        if _fold(name).startswith("lib/") and not in_app:
            raise refuse(f"an entry under lib/ that is not under {_IN_PACKAGE}")
        nuspec = len(parts) == 1 and not folder and name.endswith(".nuspec")
        nuspecs += nuspec
        if not (in_app or nuspec or name == "[Content_Types].xml" or name.startswith(("_rels/", "package/"))):
            raise refuse("an entry that is neither the app nor package metadata")
        if name.casefold().endswith(_LINK) and not name.endswith(_LINK):
            raise refuse("a link's name in another spelling")
        if not folder:
            parts[-1] = parts[-1].removesuffix(_LINK)  # a link takes the name without the suffix
        for depth in range(1, len(parts) + 1):
            path = "/".join(parts[:depth])
            is_folder = folder or depth < len(parts)
            before = seen.get(_fold(path))
            if before is not None and not (is_folder and before == (path, True)):
                raise refuse("two entries for one name")
            seen[_fold(path)] = (path, is_folder)
        archive.open(info).close()  # the entry's own header names it the same
    if nuspecs != 1:
        raise desktop.StepProblem(f"{package} has {nuspecs} .nuspec files at its root, not one")


def expand_package(package: Path, app: Path) -> None:
    """The app in a full package as the updater writes it: *.__symlink files are links, programs stay executable.

    Nothing may land outside *app*: the links are made after the files, so no file is written through one."""
    links: list[tuple[Path, str]] = []
    app.mkdir(parents=True)
    root = Path(os.path.realpath(app))
    try:
        with zipfile.ZipFile(package) as archive:
            check_entries(archive, package.name)
            for info in archive.infolist():
                if not info.filename.startswith(_IN_PACKAGE) or info.filename.endswith("/"):
                    continue
                inside = info.filename[len(_IN_PACKAGE):]
                path = root.joinpath(*PurePosixPath(inside).parts)
                if inside.endswith(_LINK):
                    links.append((path.with_name(path.name.removesuffix(_LINK)), archive.read(info).decode("utf-8")))
                    continue
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("xb") as out:
                    out.write(archive.read(info))
                mode = stat.S_IMODE(info.external_attr >> 16) & 0o777
                if mode:
                    path.chmod(mode | stat.S_IRUSR)
        for link, target in links:
            # Checked before anything is made: the folder may lead through a link made just before.
            if not Path(os.path.realpath(link.parent)).is_relative_to(root):
                raise desktop.StepProblem(f"{package.name} has a link outside the app: {link.name}")
            link.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(target, link)
        for link, _ in links:
            if not Path(os.path.realpath(link)).is_relative_to(root):
                raise desktop.StepProblem(f"{package.name} has a link outside the app: {link.name}")
    except (zipfile.BadZipFile, FileExistsError, NotADirectoryError, IsADirectoryError, NotImplementedError,
            UnicodeError) as exc:
        raise desktop.StepProblem(f"{package.name} cannot be unpacked: {exc}") from exc


def check_nuspec(package: Path, version: str) -> None:
    """The package calls itself this product in this version."""
    with zipfile.ZipFile(package) as archive:
        (name,) = [n for n in archive.namelist() if "/" not in n and n.endswith(".nuspec")]
        data = archive.read(name)
    what = f"{package.name}: its {name}"
    try:
        document = ElementTree.fromstring(data)
    except (ElementTree.ParseError, ValueError, LookupError) as exc:
        raise desktop.StepProblem(f"{what} is not XML") from exc

    def children(element: ElementTree.Element, tag: str) -> list[ElementTree.Element]:
        return [child for child in element if child.tag.rsplit("}", 1)[-1] == tag]

    metadata = children(document, "metadata")
    for tag, expected in (("id", PACKAGE_ID), ("version", version)):
        found = [(e.text or "").strip() for m in metadata for e in children(m, tag)]
        if len(metadata) != 1 or found != [expected]:
            raise desktop.StepProblem(f"{what} does not give the {tag} {expected}: {found}")


def check_info(app: Path, version: str, where: str) -> None:
    """The app's Info.plist says it is our desktop app in this version: no older one, and no other app of ours."""
    path = app / "Contents" / "Info.plist"
    # The file itself, reached through no link.
    if os.path.realpath(path) != os.path.join(os.path.realpath(app), "Contents", "Info.plist") or not path.is_file():
        raise desktop.StepProblem(f"the app in {where} has no Info.plist of its own")
    try:
        info = plistlib.loads(path.read_bytes())
    except Exception as exc:  # plistlib raises many kinds for a broken file
        raise desktop.StepProblem(f"the app in {where} has an Info.plist that cannot be read") from exc
    if not isinstance(info, dict):
        raise desktop.StepProblem(f"the app in {where} has an Info.plist that is no dictionary")
    expected = {"CFBundleIdentifier": BUNDLE_ID, "FadenstackVersion": version,
                "CFBundleShortVersionString": version.split("-", 1)[0]}
    for key, value in expected.items():
        if info.get(key) != value:
            raise desktop.StepProblem(f"the app in {where}: {key} is {info.get(key)!r}, not {value!r}")


def installer_app(expanded: Path) -> list[Path]:
    """The apps a setup package installs: every <x>.app with an Info.plist below a Payload folder of the expanded
    package, not one inside another app.

    Velopack's setup package (seen 27 Dec 2026 on a notarised test package) has one component, 1.pkg, with
    Payload/<name>.app; this still assumes no component name and no depth below Payload."""
    apps = []
    for folder, folders, files in os.walk(expanded):  # follows no link
        for name in [*folders, *files]:
            if _CONTROL.search(name):
                raise desktop.StepProblem(f"the setup package has a name with a control character: {name!r}")
        path = Path(folder)
        parts = path.relative_to(expanded).parts
        if "Payload" not in parts:
            continue
        below = parts[parts.index("Payload") + 1:]
        inside = [part for part in below if part.casefold().endswith(".app")]
        if len(inside) == 1 and below[-1] == inside[0] and os.path.lexists(path / "Contents" / "Info.plist"):
            apps.append(path)
    return apps


def check_setup(run: Runner, package: Path, version: str, scratch: Path) -> Path:
    """The setup package installs one app, and it is the desktop's in this version; returns that app."""
    expanded = scratch / "setup"  # pkgutil makes it
    _checked(run, f"Unpacking {package.name}", ["pkgutil", "--expand-full", str(package), str(expanded)])
    apps = installer_app(expanded)
    if len(apps) != 1:
        raise desktop.StepProblem(f"{package.name} must install exactly one app; it installs {len(apps)}")
    check_info(apps[0], version, package.name)
    return apps[0]


def notes_mark(work: Path) -> list[str]:
    """notes.md's lines, with the Mac lines' mark exactly once."""
    path = work / "notes.md"
    if not path.is_file():
        raise desktop.StepProblem(f"{path} is not there: publish/desktop.py writes it first")
    lines = path.read_text(encoding="utf-8").split("\n")
    if lines.count(desktop.NOTES_MAC_MARK) != 1:
        raise desktop.StepProblem(f"{path.name} must have the mark for the Mac lines exactly once")
    return lines


def programs_of(app: Path, package: str) -> list[Path]:
    folder = app / "Contents" / "MacOS"
    programs = sorted(p for p in folder.iterdir() if p.is_file() and not p.is_symlink()) if folder.is_dir() else []
    if not programs:
        raise desktop.StepProblem(f"the app in {package} has no program in Contents/MacOS")
    return programs


def check_app(run: Runner, app: Path, package: str) -> int:
    """The unpacked app of *package*; returns how many programs it has."""
    programs = programs_of(app, package)
    _checked(run, f"The signature of the app in {package}",
             ["codesign", "--verify", "--deep", "--strict", "-R", REQUIREMENT, str(app)])
    for program in programs:
        _checked(run, f"The signature of {program.name}",
                 ["codesign", "--verify", "--strict", "-R", REQUIREMENT, str(program)])
        details = _checked(run, f"The signature of {program.name}",
                           ["codesign", "--display", "--verbose=2", str(program)])
        lines = details.split("\n")
        # Once each: a signature's own text could add a line that says what we want to read.
        teams = [line for line in lines if line.startswith("TeamIdentifier=")]
        if teams != [f"TeamIdentifier={desktop.MAC_TEAM}"]:
            raise desktop.StepProblem(f"{program.name} in {package} is not signed by {desktop.MAC_TEAM}")
        directories = [line for line in lines if line.startswith("CodeDirectory ")]
        if len(directories) != 1 or not re.search(r"flags=0x[0-9a-f]+\([^)]*\bruntime\b", directories[0]):
            raise desktop.StepProblem(f"{program.name} in {package} lacks the hardened runtime")
    _checked(run, f"The ticket of the app in {package}", ["xcrun", "stapler", "validate", str(app)])
    output = _notarised(run, "execute", app)
    if [line for line in output.split("\n") if line.startswith("origin=")] != [f"origin={desktop.MAC_APP_SIGNER}"]:
        raise desktop.StepProblem(f"Gatekeeper on the app in {package}: the origin is not {desktop.MAC_APP_SIGNER}")
    return len(programs)


def check(work: Path, run: Runner = run_tool, repo_root: Path = desktop.REPO_ROOT) -> str:
    """Checks the Mac files in *work*/files and, once all passed, writes the notes' Mac lines; returns the line that
    says what was found."""
    files = work / "files"
    if not files.is_dir():
        raise desktop.StepProblem(f"{files} is not there: publish/desktop.py lays it out first")
    if not desktop.mac_files(files):
        return "desktop: this release has no Mac files; nothing to check on macOS"
    version = str(json.loads((work / "entry.json").read_text(encoding="utf-8"))["version"])
    # The whole set again, on the bytes that get published: every Mac file matches SHA256SUMS-osx-arm64 before any
    # tool reads it.
    assets = desktop.check_mac(files, version, repo_root)
    assert assets is not None  # there are Mac files
    notes = notes_mark(work)
    # The app is in the full package; a delta holds only differences (its bytes are checked against the list above,
    # and the updater checks the package it rebuilds from it against the full package's SHA-256 in the index).
    packages = [a["FileName"] for a in assets if a["Version"] == version and a["Type"] == "Full"]
    programs = 0
    with tempfile.TemporaryDirectory() as folder:
        scratch = Path(folder)
        apps = []
        # Unpacked and read before any tool runs.
        for number, name in enumerate(packages):
            app = scratch / str(number) / "Fadenstack.app"
            expand_package(files / name, app)
            check_nuspec(files / name, version)
            check_info(app, version, name)
            apps.append((app, name))
        setup = files / desktop.mac_setup_name(version)
        check_installer(run, setup)
        programs += check_app(run, check_setup(run, setup, version, scratch), setup.name)
        for app, name in apps:
            programs += check_app(run, app, name)
    # Everything passed: only now the notes say who signs the Mac files.
    notes[notes.index(desktop.NOTES_MAC_MARK)] = desktop.NOTES_MAC
    (work / "notes.md").write_text("\n".join(notes), encoding="utf-8", newline="\n")
    return (f"desktop: the Mac setup, the app in it and {len(packages)} package(s) are signed by {desktop.MAC_TEAM}, "
            f"notarised and stapled; {programs} program(s) with the hardened runtime; the notes' Mac lines are written")


def _main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--work", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        line = check(args.work)
    except (desktop.StepProblem, OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(line)
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
