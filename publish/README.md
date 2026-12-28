# Publishing an agent release

How a release of a Fadenstack agent reaches its users, and what each part of this folder does. The owner's decisions of
19 Nov 2026 set it up so (fadenstack-dev `sdk/51-standalone-030/agent-release-readiness-2026-11-19.md` §6).

## The way of a release

1. **The app's own repository** builds, tests and signs on its tag (owner's go) into a private prerelease. Nothing of it
   reaches users yet.
2. **"Publish an agent release"** (`.github/workflows/publish.yml`), started by hand from `main` with the app and the
   prerelease's tag. Its job `publish` runs in the environment `publish`. GitHub holds the run as *Waiting* until the
   owner approves it, and only then hands the job the environment's secrets. After the approval:
   - the app's step fetches the prerelease with a read-only token, checks it and lays out what is published;
   - the public release `<app>-v<version>` here, with those files;
   - the app's release in `apps.yaml`, checked with Fadenstack's builder as servers read it;
   - the commit to `main`, and the app list run.
3. **The app list run** (`.github/workflows/app-list.yml`, also daily) signs `apps.json` and the desktop's indexes and puts
   them on fadenstack.com. A signed list and a signed index are valid 14 days, so the daily run renews them.

**A rehearsal** (the input `rehearsal`, on by default) does all of step 2 except what users would see:
- the public release stays a **draft**;
- nothing is committed;
- the app list run is not started.

The run's artifact holds the entry, the release text, the diff of this repository and the list as it would be built.
Delete the draft afterwards: a draft of the same tag stops the next run.

## Older releases: the archive

The public releases here are the release archive of the Chrome extension, the Office add-ins and the desktop agent.
The owner set its rule on 11 Dec 2026 in the support period text. The source is fadenstack-dev `c05a1213`:
`compliance/agents/support-period.de.md` (binding) and `.en.md`. In English:

> Every version, with its security notices, stays available for at least ten years after its release, and at least
> until the end of the support period. Our release archive (currently on GitHub) offers it publicly, marked as
> superseded: older versions get no security updates, so install the latest. A version with a known exploitable
> vulnerability is available on request only, from support@fadenstack.com.

**A newer release supersedes the one before it.** Once the newer one is public, give the older release's text this
first line:

`Superseded by [<app>-v<version>](<its release>). Install the latest version for security updates.`

Its entry in `apps.yaml` stays as it is. Servers show only an app's newest release. They tell the administrator when
people still run an older one (core, `backend/faden_backend/services/updates/apps.py`).

**A version with a known exploitable vulnerability** is available on request only. On the owner's go:
1. Keep a copy of its files, signatures and `SHA256SUMS`. We answer requests from that copy.
2. Remove its files from the public release. The release and its text stay.
3. Add this line to its text, with a link to the security advisory:
   `A version with a known exploitable vulnerability is available on request only, from support@fadenstack.com.`
4. Set its `files` to `[]` in `apps.yaml`, by a reviewed commit. The app list run then publishes the list without them.

The Nextcloud app's releases are in `fadenstack/faden-agent-nextcloud` and in Nextcloud's App Store. The same rule
applies there.

## Settings and secrets (the owner, before the first run)

**The environment `publish`:**
- required reviewer: the owner only;
- "Prevent self-review" off (the owner starts and approves);
- deployment branches: `main` only;
- no admin bypass of the protection rules.

**Environment secrets**, released only after the approval:

| Secret | What it is |
|---|---|
| `APP_RELEASES_READ_TOKEN` | A fine-grained token, read only: *Contents* of the private app repositories (`faden-agent-desktop`, then the Office and Chrome ones), for their prereleases and `CHANGELOG.md` |

**The environment `feeds`** (deployment branches: `main` only; no reviewer, since the daily run waits for no one) holds the
keys of the app list run (`app-list.yml`). Moved there, they reach no workflow run on another branch. **Delete the
repository-level copies after the move:** otherwise a workflow without `environment:` still reads them. Each key reaches
only the step that signs with it.

| Secret (`feeds`) | What it is |
|---|---|
| `APPS_FEED_SIGNING_KEY` | Signs `apps.json` (core's key; today a repository secret) |
| `DESKTOP_FEED_SIGNING_KEY` | Signs the desktop's indexes: the private half of `fadenstack-desktop-2026-11` (`%USERPROFILE%\.fadenstack-release\desktop-feed-signing.key`, the same as the desktop repository's secret) |
| `FEED_DEPLOY_SSH_KEY`, `FEED_DEPLOY_HOST`, `FEED_DEPLOY_KNOWN_HOSTS` | Put the signed files on fadenstack.com (today repository secrets) |

The list and the desktop's indexes are signed in two jobs, so a problem with an index never stops the list's renewal.

**Python packages** come from `publish/requirements.txt` with their hashes (`pip install --require-hashes`), in every job
that holds a key or writes.

**Files the owner adds by review:** `publish/keys/agents-cosign.pub`, the public half of the apps' cosign key pair: one
pair for Chrome, Office and the desktop (`COSIGN_PRIVATE_KEY` and `COSIGN_PASSWORD` in each app's repository), the same
file as core's `keys/agents-cosign.pub` and <https://fadenstack.com/security/agents-cosign.pub>. Without it the desktop's
step refuses: its files are checked against it, and the public release's notes give its SHA-256.

**Settings:** pushes to `main` by `github-actions[bot]` allowed (the daily heartbeat needs them already).

## An app's step: the contract

A step `"<app>: fetch and check"` in `publish.yml`, with its own secrets only, runs `publish/<app>.py`. It gets the tag
and `WORK`, an empty folder, and leaves in `WORK`:

| Path | What |
|---|---|
| `files/` | Exactly the files of the public release, `SHA256SUMS` among them |
| `entry.json` | The release for `apps.yaml`: `version`, `channel`, `date`, `severity`, `summary` (`{"en": ...}`), `notes_url`, `files` (`platform`, `kind`, `url`, `sha256`, `size`) |
| `notes.md` | The public release's text |
| `repo/` | Optional: files this repository keeps, only below `updates/v1/<app>/` |

It exits non-zero on any check that fails; nothing is published then. The common steps refuse:
- a version `apps.yaml` lists already;
- a draft of the same tag;
- a published release of the same tag with other files.

**When a run stops halfway** (for whoever is on duty):
- *The push to `main` was refused* (`main` moved since the job's checkout, say a heartbeat commit): the public release
  exists, the list does not name it yet. Run the workflow again with the same inputs: the same `SHA256SUMS` goes on, and the
  commit is made on the new `main`.
- *The push went through, but starting the app list run failed*: a new run would stop at "listed already". Start
  **App list** by hand (Actions, App list, Run workflow, `main`); it signs and publishes what `main` holds.

**Adding an app** (Office, Chrome, Nextcloud):
1. an option of the input `app`;
2. its tag pattern in the job `check`;
3. its step;
4. `publish/<app>.py`, with tests in `publish/tests/`;
5. the app itself in `apps.yaml` (name, page, `reports_as`), by review.

## The desktop's step

`publish/desktop.py` checks the prerelease of `fadenstack/faden-agent-desktop`:
- it is a published prerelease of the tag, without symbols or a name map;
- every file in `SHA256SUMS` matches;
- the setup, the zip and the full package each verify with cosign (the apps' key, no transparency log: the repository is
  private); the public release's notes tell people how to check a file the same way;
- the index `releases.<channel>-win-x64.json` carries the tag run's signature with a key the app trusts, and every package
  it names for the version is there with its size and SHA-256.

**The Mac files** are optional per release. They are built and signed on a Mac and uploaded to the same prerelease:
`Fadenstack.Desktop-<channel>-osx-arm64-Setup.pkg`, `...-<version>-<channel>-osx-arm64-full.nupkg` (and `-delta.nupkg`),
`releases.<channel>-osx-arm64.json` without a `.sig` (the feed key never comes to the Mac; the app list run signs the
index), perhaps an SBOM with `osx-arm64` in its name, and `SHA256SUMS-osx-arm64` naming exactly these. The private
repository's `SHA256SUMS` stays as it is. A release with any file named `osx-arm64` needs the whole set.

The app list run signs whatever index is committed, and every installed app trusts that signature. So the uploaded Mac
index is read strictly (only `Assets`, only Velopack's fields, no key twice):
- its entries of this version are one `Full` and perhaps `Delta`s, under their exact names, listed with size and SHA-256;
- an entry of another version must equal one in the index already committed here for that channel;
- the committed file is written anew from the checked entries, not copied.

With or without Mac files, the only installer (`.pkg`, `.mpkg`, `.dmg`) a prerelease may hold is the checked Mac setup,
and every `.nupkg` must be one that an index names for this version.

`publish/desktop_mac.py` then checks, on the job's macOS runner, the bytes that get published:
- every file's SHA-256 against `SHA256SUMS-osx-arm64`;
- the full package: only the app under `lib/app/` and the package's metadata, no name two readers could take differently;
  its `.nuspec` says `Fadenstack.Desktop` in this version;
- the app in the full package and the one app the `.pkg` installs: `Info.plist` says `com.fadenstack.desktop` in this
  version (`FadenstackVersion`, and `CFBundleShortVersionString` as its `x.y.z`);
- the `.pkg`: signed by our Developer ID Installer certificate, stapled, and accepted by Gatekeeper as notarised;
- the app the `.pkg` installs and the app in the full package: `codesign` accepts each and every program in
  `Contents/MacOS` against the requirement of our Team ID, every program has the hardened runtime, and each app is
  stapled and accepted by Gatekeeper as notarised, from our Developer ID Application certificate.

An answer from a runner with Gatekeeper switched off fails.

Only once all of this passed does it write the notes' Mac lines (who builds and signs the Mac files, how to check them)
into `notes.md`, in place of the mark `publish/desktop.py` left for them; the public notes say "signs" only of files a Mac
checked (Compliance, 28 Dec 2026). A failed check leaves the mark, an HTML comment that shows nowhere.

It lays out:
- every file of the prerelease, for the public release;
- the index (and the Mac's), for `updates/v1/desktop/`;
- the setup and the zip, and the Mac setup package if there is one, for the app list.

`publish/desktop_index.py` signs and checks the index as the app does (ES256, the statement of `FeedSignature`). A run
from the C# side (`tools/release/feed-sign.cs verify`) and from this side agree; the tests check the rest.

**The desktop's versions are `x.y.z` or `x.y.z-preview.N`**, the ones its channels and core's app list (PEP 440) read.
The rehearsal's tag is `desktop-v0.0.1-preview.1`: a preview below every real release, so no copy would ever take it.

## Tests

```
pip install pyyaml cryptography packaging pytest
python -m pytest publish/tests
```
