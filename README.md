# Fadenstack apps

The released builds of the Fadenstack apps: the clients people use with their organisation's Fadenstack server or an
AI service of their own.

| App | What it is | Where it runs |
|---|---|---|
| Desktop agent | An assistant on your computer | Windows |
| Office add-ins | Assistants in Word, Excel, PowerPoint and classic Outlook | Windows, Microsoft Office |
| Nextcloud app | An assistant in Nextcloud | Nextcloud 31 to 35 |
| Chrome extension | An assistant in the browser | Chrome, through the Chrome Web Store |

More about each app: [fadenstack.com/agents](https://fadenstack.com/agents/).

The apps are free to use. This repository contains no source code.

- The desktop agent, the Office add-ins and the Chrome extension are not open source. Their licence agreements:
  https://fadenstack.com/legal/
- The Nextcloud app is open source under AGPL-3.0-or-later. Its source code is published with its first release.

## Getting an app

The easiest way is your organisation's Fadenstack server: if an administrator offers an app, the server's **Apps**
page links to its download and shows how to connect it. You can also download a release here.

Each app has its own releases, tagged `desktop-v…`, `office-v…` and `chrome-v…`. Pre-releases are marked as such. A
release contains the app's files and their SHA-256 checksums: `SHA256SUMS`, or a `.sha256` file beside each file. The
Chrome extension comes from the Chrome Web Store; its releases here hold the release notes and the agent's recommended
definition. The Nextcloud app comes from the Nextcloud App Store.

### Checking a download

Compare the file's SHA-256 with its line in the release's `SHA256SUMS`, or with its `.sha256` file:

```sh
sha256sum <file>                        # Linux
shasum -a 256 <file>                    # macOS
Get-FileHash <file> -Algorithm SHA256   # Windows PowerShell
```

## How Fadenstack servers learn about new releases

Once a day, a Fadenstack server reads a signed list of these releases from fadenstack.com. It is the same public file
for every server, and nothing about the server or its apps is sent. The server compares the list with the app versions
in use and tells its administrators. They decide which apps their people are offered.

## Reporting a problem

To report a problem in the Chrome extension, the Office add-ins or the desktop agent, open an issue here. The Nextcloud
app has its own repository.

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md).
