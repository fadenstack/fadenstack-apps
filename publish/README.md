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

**Repository secrets**, used by the daily app list run, which no one approves:

| Secret | What it is |
|---|---|
| `APPS_FEED_SIGNING_KEY` | Signs `apps.json` (core's key; already in use) |
| `DESKTOP_FEED_SIGNING_KEY` | Signs the desktop's indexes: the private half of `fadenstack-desktop-2026-11` (`%USERPROFILE%\.fadenstack-release\desktop-feed-signing.key`, the same as the desktop repository's secret) |
| `FEED_DEPLOY_SSH_KEY`, `FEED_DEPLOY_HOST`, `FEED_DEPLOY_KNOWN_HOSTS` | Put the signed files on fadenstack.com (already in use) |

**Files the owner adds by review:** `publish/keys/desktop-cosign.pub`, the public half of the desktop repository's cosign
key (`COSIGN_PRIVATE_KEY` there). Without it the desktop's step refuses: its files are checked against it.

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
- the setup, the zip and the full package each verify with cosign (the desktop's key, no transparency log: the repository
  is private);
- the index `releases.<channel>-win-x64.json` carries the tag run's signature with a key the app trusts, and every package
  it names for the version is there with its size and SHA-256.

It lays out:
- every file of the prerelease, for the public release;
- the index, for `updates/v1/desktop/`;
- the setup and the zip, for the app list.

`publish/desktop_index.py` signs and checks the index as the app does (ES256, the statement of `FeedSignature`). A run
from the C# side (`tools/release/feed-sign.cs verify`) and from this side agree; the tests check the rest.

**The desktop's versions are `x.y.z` or `x.y.z-preview.N`**, the ones its channels and core's app list (PEP 440) read.
The rehearsal's tag is `desktop-v0.0.1-preview.1`: a preview below every real release, so no copy would ever take it.

## Tests

```
pip install pyyaml cryptography packaging pytest
python -m pytest publish/tests
```
