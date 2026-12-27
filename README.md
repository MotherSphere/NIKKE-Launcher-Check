# NIKKE Launcher Check

[![Latest release](https://img.shields.io/github/v/release/MotherSphere/NIKKE-Launcher-Check)](https://github.com/MotherSphere/NIKKE-Launcher-Check/releases/latest)
[![Build](https://github.com/MotherSphere/NIKKE-Launcher-Check/actions/workflows/build.yml/badge.svg)](https://github.com/MotherSphere/NIKKE-Launcher-Check/actions/workflows/build.yml)

NIKKE Launcher Check (`nikke-check`) has two checks for the NIKKE PC launcher. You pick one on the start screen:

- November 2026 looks for the traces left by the compromise of the launcher: the script loaded from insightjs.com, the remote-access agent that script downloaded, and the DLL and registry key the agent adds on Windows so that Google Chrome loads it.
- December 2026 is about nikkelauncher[.]com, a domain the launcher connected to and that someone unknown registered on December 24, 2026. On December 27, NIKKE released a launcher update that uses its own domain, nikke-global.com, instead ([notice](https://x.com/NIKKE_en/status/2137114560146677878)). The check reads one file of the launcher, `Launcher\intl_service\redirecturl.ini`, and tells you if the launcher is not updated yet, or if the file is missing or empty. The [guide](https://gist.github.com/MotherSphere/0639d6dcbf40e2f522710e5e6c12653f) has the background.

It only reads files: it does not change, move or delete anything, and it makes no network connections. The only file it writes is a report you save yourself with "Save report...". It also checks whether your hosts file blocks the domains, but it never edits that file.

It runs on Windows, on Linux (Proton, Steam Deck, Lutris, Heroic, Bottles, Faugus) and on macOS, where NIKKE runs through Wine-based tools such as CrossOver, Whisky and Wineskin. The window and the report come in 16 languages.

> [!CAUTION]
> **Microsoft Defender can quarantine nikke-check as a trojan. This is a false positive.** Defender's cloud machine learning started flagging the program on its own with version 0.5.1, most likely because about 72,000 copies of new, unsigned files were downloaded within three days. nikke-check is the open-source code in this repository, and GitHub Actions builds every release file from it. We have asked the SignPath Foundation to sign the Windows release. Until then, [Antivirus warnings](#antivirus-warnings) explains how to check your file before you restore it or allow it.

<p>
  <img src="docs/images/home.png" width="49%" alt="The start screen, with the November 2026 and December 2026 checks side by side, and the Scan this computer and Scan a folder... buttons">
  <img src="docs/images/result.png" width="49%" alt="The What happened tab of an Infected result, with the verdict and the four answers">
</p>

## Antivirus warnings

A few antivirus programs flag nikke-check. These are false positives.

The likely reason: to tell you what the agent could reach on your PC, nikke-check carries in plain text the same lists as the malware, 33 browser profile folders, 28 crypto wallet extension IDs and 43 credential files such as SSH keys ([`src/exposure.rs`](src/exposure.rs)), plus the attack's domains and file names. Password and wallet stealers carry the same kind of lists, and heuristic engines flag programs that contain them. nikke-check only checks whether those paths exist and opens none of them. The program is also unsigned, and each release is a new file with no reputation yet.

On VirusTotal, 1 to 3 of about 70 engines flag a release, all with heuristic or machine-learning verdicts: Kaspersky `Trojan-PSW.Win64.Coins`, Rising `Stealer.Coins` and SentinelOne "Static AI". Microsoft Defender's `Trojan:Win32/Bearfoos.A!ml` comes from its machine-learning cloud (the `!ml` suffix), and the Microsoft engine on VirusTotal does not flag the file. We are in contact with Microsoft to remove the detection: a false-positive report for version 0.5.1 is open with Microsoft Security Intelligence, and its result will be posted in [issue #22](https://github.com/MotherSphere/NIKKE-Launcher-Check/issues/22). We are also in contact with the [SignPath Foundation](https://signpath.org), which signs open-source projects for free, to get the Windows release signed. Until then, the file stays unsigned.

How the release files are made:

- The source code is in this repository. When a release is published, [`release.yml`](.github/workflows/release.yml) and [`build.yml`](.github/workflows/build.yml) build each file from the release tag on GitHub's own runners with `cargo build --release --locked`, run the tests, and only then attach the files. No release file is built or uploaded by hand.
- The same run writes `SHA256SUMS.txt` next to the files. [Check the download](docs/usage.md#check-the-download) shows how to compare your file with it. On Windows, in PowerShell: `Get-FileHash .\nikke-check-windows-x86_64.exe -Algorithm SHA256`.
- You can also [build it yourself](docs/building.md).

If your antivirus quarantines the file, check its SHA-256 first, then restore it or allow that one file. Do not turn the antivirus off or exclude a whole folder. The [write-up](https://gist.github.com/MotherSphere/d6c049a09ba8ac3085c51ee9df24a4e5#check-if-you-are-infected) also explains how to do the main checks by hand, without any program.

## Code signing policy

Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org).

- Committers and reviewers: [MotherSphere](https://github.com/MotherSphere)
- Approvers: [MotherSphere](https://github.com/MotherSphere)

Privacy policy: This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it. nikke-check makes no network connection at all.

## Download

Download the file for your system from the [latest release](https://github.com/MotherSphere/NIKKE-Launcher-Check/releases/latest).

| System | File |
|---|---|
| Windows, 64-bit | `nikke-check-windows-x86_64.exe` |
| Linux and Steam Deck, 64-bit (glibc 2.35 or later) | `nikke-check-linux-x86_64` |
| macOS on Apple silicon | `nikke-check-macos-arm64` |

Each release also has `SHA256SUMS.txt`, the SHA-256 of each file. [Check the download](docs/usage.md#check-the-download) shows how to compare it on each system. Signing follows the [code signing policy](#code-signing-policy).

## Quick start

### Windows

Double-click `nikke-check-windows-x86_64.exe`. The program is not signed, so SmartScreen can warn about an unknown publisher. Click "More info", then "Run anyway". If your antivirus blocks the file, see [Antivirus warnings](#antivirus-warnings).

### Linux and Steam Deck

A browser download loses the permission to run the file. On a Steam Deck, switch to Desktop Mode and open Konsole. Open a terminal and run these commands. The first one goes to the Downloads folder; if you saved the file somewhere else, use that folder.

```
cd ~/Downloads
chmod +x nikke-check-linux-x86_64
./nikke-check-linux-x86_64
```

### macOS

Gatekeeper blocks unsigned programs. Open Terminal and run these commands. The first one goes to the Downloads folder; if you saved the file somewhere else, use that folder.

```
cd ~/Downloads
chmod +x nikke-check-macos-arm64
xattr -d com.apple.quarantine nikke-check-macos-arm64
./nikke-check-macos-arm64
```

### In the window

Pick November 2026 on the left or December 2026 on the right, then start one of three scans. "Scan this computer" is a quick scan: the install paths the launcher records, the usual Wine prefix folders, and every folder up to 5 levels deep, usually in seconds. "Full scan" opens every folder on every local drive, for an install the quick scan misses. "Scan a folder..." scans one folder you pick, such as a game library on another drive.

The result has three tabs. "What happened" answers four questions for November: did the malware run, is anything still active, is there something to clean up, and are you protected for next time. For December it says whether the file is in place and the launcher updated. "What to do" lists only the steps that match what the scan found, in order, with buttons that open the folder to clean, Task Manager or Registry Editor, or copy a path, a key or a command. The tool never deletes anything itself. "Details" has every finding, the files the agent could read, and the locations checked.

"Save report..." writes the text report to a file you choose, and "Copy report" puts it on the clipboard. Turn on "Hide my info" before you share it: it replaces your computer name, user names, agent ID and home folder in the saved or copied report (`--redact` on the command line). [Using the tool](docs/usage.md) covers the window, the report and the `--cli` mode.

### Language

The window and the report use the language of your system, so most people have nothing to set. The tool has 16 languages: English, Japanese, Korean, Simplified Chinese, Traditional Chinese, Thai, Vietnamese, Indonesian, French, German, Spanish, Portuguese (Brazil), Russian, Polish, Turkish and Italian. If the system language is not one of them, the tool tries the next language in the system's list of preferred languages, and uses English when none matches. The country does not matter, except for Chinese: French from Canada gives French and Portuguese from Portugal gives Portuguese (Brazil), while Chinese from Taiwan, Hong Kong or Macau gives Traditional Chinese and other Chinese gives Simplified Chinese.

To switch, open the menu at the bottom left of the window. It shows the current language under its own name, such as 日本語 or Français. The change applies at once, also to a result already on screen and to the saved or copied report, without a new scan. The choice is not saved: the next start uses the system language again. To start in one language, add `--lang` and its code, such as `--lang fr` or `--cli --lang ja`. [Language](docs/usage.md#language) lists the codes, how the system language is read on each system, and how to make a Windows shortcut that always opens in one language.

## Verdicts

The November check:

| Verdict | Meaning |
|---|---|
| No traces found | No trace of the malicious script or the agent was found in the NIKKE files this scan located. |
| Exposed | The launcher loaded the malicious script or contacted insightjs.com, but no sign that the agent ran was found. |
| Infected | Critical traces were found: the agent was downloaded or ran, the launcher contacted analytics.insightjs.com, or the agent left persistence. Treat this computer as compromised. |
| NIKKE not found | No NIKKE install or launcher data was found in the places this scan checked. |

The December check:

| Verdict | Meaning |
|---|---|
| The file is fine | Every NIKKE launcher this scan found is updated: its `redirecturl.ini` names nikke-global.com. |
| Update the launcher | At least one launcher still uses nikkelauncher[.]com. Its file is fine, and the official update replaces the domain. |
| Do not open the launcher yet | In at least one launcher the file is missing, empty, changed or could not be read. |
| NIKKE not found | No NIKKE launcher was found in the places this scan checked. |

Finding nothing is not proof that the computer is clean. [What it checks](docs/checks.md) lists the traces behind each verdict, and [Using the tool](docs/usage.md#command-line) has the `--cli` exit codes.

## What to do

If the December check says "Do not open the launcher yet", keep the launcher closed and follow the "What to do" tab, or [this list](docs/what-to-do.md#do-not-open-the-launcher-yet). The rest of this section is about the November check.

If the result is Infected, start with these steps:

1. Close the NIKKE launcher now (on Windows, if it does not close, open Task Manager with Ctrl+Shift+Esc and end nikke_launcher.exe, or nikke_launcher_google.exe for the Google Play Games build) and disconnect this computer from the network.
2. Click "Save report..." before you delete anything. Deleting the launcher cache also deletes one of the traces.
3. Before you open the launcher again, delete its cache folder, `tbs_cache`. Level Infinite confirmed a fix on November 4, 2026, but the cache can still hold the modified files, and the launcher would load them again.

Then follow the "What to do" tab, or [What to do](docs/what-to-do.md#infected). It covers the launcher cache, blocking the domains and the attacker's two IP addresses, removing the DLL and its registry key on Windows (the key first, then a restart, then the DLL folder), and changing your passwords from a clean device (a phone or another computer that never ran the NIKKE launcher).

Whatever the result, delete `tbs_cache` before you open the NIKKE launcher again. Scan first, or copy the folder, if you want to keep the evidence. Keep the domains and the two IP addresses blocked: it is still unknown how the attacker got write access to the CDN. If the result is Exposed and the launcher was open on or after October 23, 2026, also change your passwords from a clean device. [What to do](docs/what-to-do.md#exposed) has the steps.

## Documentation

- [Using the tool](docs/usage.md): checking the download, the window and its tabs, the language and how it is detected, saving and redacting the report, the command line and its exit codes.
- [What to do](docs/what-to-do.md): the steps for each verdict, with the paths to clean on each system.
- [What happened](docs/incident.md): the incident, a timeline and the indicators of compromise.
- [What it checks](docs/checks.md): every check and its severity, how the verdict is chosen, and the limits.
- [Where it looks](docs/locations.md): the search locations on Windows, Linux and macOS, and how Wine prefixes are read.
- [Building and releases](docs/building.md): building from source, the tests, CI and the release process.

## The incident

On 2026-09-27, four files on Level Infinite's CDN were changed to load a script from insightjs.com inside the NIKKE PC launcher. From October 23, 2026 at the latest, on some launches, that script downloaded a remote-access agent that can run commands, read files, take screenshots and collect browser data. [What happened](docs/incident.md) has the details. The full analysis is in [this write-up](https://gist.github.com/MotherSphere/d6c049a09ba8ac3085c51ee9df24a4e5), with a link to each of its 15 translations. On November 4, Level Infinite confirmed a fix and published [manual security check instructions](https://nikke-en.com/newsdetail.html?content_id=ecdccd40a55a5a46aaa9abda64d436082db7).

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
