# Security policy

## Reporting a vulnerability

Please tell us privately first. Do not report a security problem in a public issue, pull request or discussion.

Report it in one of these ways:

- **By e-mail:** <security@fadenstack.com>.
- **On GitHub:** this repository's **Security** tab, **Report a vulnerability**. Only the maintainers see the
  report.

Describe what you found and how to reproduce it:

- the app and its version (the Chrome extension, the Office add-ins, the desktop agent), the operating system, and
  whether it was connected to an organisation's Fadenstack server or to the person's own AI;
- the steps, or a small proof of concept;
- what an attacker gains, and what they need first.

English and German are both fine. The Fadenstack Agent for Nextcloud has its own repository and policy:
<https://github.com/fadenstack/faden-agent-nextcloud/security>.

## What happens next

We confirm that we received your report and keep you informed while we fix it. A fix ships in a new release of the
app; we then publish a security advisory that describes the problem and names you, if you want to be named. Please
keep the details to yourself until that release is out.

We keep your name and contact details only while the case is open, and delete them when it closes; the technical
record of the problem and its fix stays, without them.

When a vulnerability in one of the apps is actively exploited, or an incident affects its security, we tell its users
without undue delay, in a security advisory and on <https://fadenstack.com/security/>, with what to do.

## Please don't

- test against installations you do not own or are not allowed to test;
- access, change or delete data that isn't yours;
- disrupt a service.

## Supported versions

Security fixes go into the newest release of each app. Install it to stay protected.

| App | Security fixes |
| --- | --- |
| The Chrome extension, the Office add-ins and the desktop agent | The newest release of each, until at least 8 December 2027; we may extend this period |
| Older releases of these apps | No: install the newest release |

## Checking a download

Each release contains `SHA256SUMS`: compare a file's SHA-256 with its line there (see the [README](README.md)).

The Office add-ins (from 0.3.9) and the desktop agent (from 0.1.0) are also signed. Their release files that come with a
`<file>.sigstore.json` are signed with our cosign key (public key: <https://fadenstack.com/security/#signing-key>). On
Windows, their installers and our program files in them are signed with Authenticode by Emagin8 UG
(haftungsbeschränkt). The [README](README.md) shows how to check both.
