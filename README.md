# tool_wireshark: Capture Analyser

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)
[![TypeScript](https://img.shields.io/badge/TypeScript-Node_24-3178c6.svg)](app/package.json)
[![Podman](https://img.shields.io/badge/Podman-rootless_%2B_Quadlet-892ca0.svg)](quadlet/)
[![MariaDB](https://img.shields.io/badge/MariaDB-12.3_LTS-003545.svg)](quadlet/wireshark-db.container)
[![Suricata](https://img.shields.io/badge/Suricata-ET_Open-ef3b24.svg)](suricata/Containerfile)

Upload a Wireshark capture (`.pcap` / `.pcapng`) in your browser and get a plain-language report back: which devices talked to what, why, and anything that looks harmful. The analysis is rules-based and uses no AI.

## Table of Contents

- [What the report contains](#what-the-report-contains)
- [Screenshots](#screenshots)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Install and run](#install-and-run)
- [Login and access](#login-and-access)
  - [Set the login password](#set-the-login-password)
  - [If you didn't set one](#if-you-didnt-set-one)
  - [See the current password](#see-the-current-password)
  - [Login behaviour](#login-behaviour)
- [API keys](#api-keys)
  - [Get the keys](#get-the-keys)
  - [Add or change keys](#add-or-change-keys)
  - [Check that a key works](#check-that-a-key-works)
  - [Remove a key](#remove-a-key)
  - [How the abuse.ch lists are matched](#how-the-abusech-lists-are-matched)
- [Reading a report](#reading-a-report)
  - [Host map](#host-map)
- [Deleting captures](#deleting-captures)
- [Whitelist, blacklist and to-do](#whitelist-blacklist-and-to-do)
- [Search](#search)
- [Lifecycle scripts](#lifecycle-scripts)
- [Testing](#testing)
  - [Unit and property tests](#unit-and-property-tests)
  - [End-to-end tests](#end-to-end-tests)
  - [Mutation testing](#mutation-testing)
- [Settings](#settings)
- [Restarts and start-up cleanup](#restarts-and-start-up-cleanup)
  - [Interrupted analyses](#interrupted-analyses)
  - [Start-up cleanup](#start-up-cleanup)
- [Data and privacy](#data-and-privacy)
- [HTTP API](#http-api)
- [License](#license)

## What the report contains

- **Summary**: time span, packet count, your machine, and a short list of what stood out.
- **Threats and red flags** (high and medium): blocklist hits, Suricata IDS alerts, VirusTotal/AbuseIPDB verdicts, and built-in rules. The Evidence column gives packet numbers or times; for VirusTotal and AbuseIPDB it is a link to that address's page, which opens in a new tab (also in the downloaded `.md`). Reports made before these links were added show them as links in the web view; re-run the capture to get them in its `.md` too.
- **Who's who**: every host, with its role, the names seen for it, owner (RDAP), country, reputation and amount of data.
- **Contacted without a DNS lookup**: internet addresses used directly, with both the *located* country (IP geolocation) and the *registered* country (RDAP).
- **Conversations explained**: who started talking to whom, on which service, and a plain-English "why".
- **Host map**: who talks to whom, one line per pair of hosts with its services and data. The web view is interactive (graph, radial, Sankey and matrix views, filters, host details; see [Host map](#host-map)). The `.md` gets a Mermaid flowchart, with the less busy hosts merged by owner, and a Mermaid Sankey diagram of where the data went. Hosts and lines in a threat finding are red.
- **Timeline**: first contact with each host, new DNS names, and findings.
- **Things worth a look**: low-risk and informational findings.
- **How this report was made**: which sources were used, and what was skipped.

Addresses in reserved and documentation ranges (198.18.0.0/15, the TEST-NETs, 240.0.0.0/4 and similar) are labelled reserved and are not looked up or matched against blocklists. Reverse-lookup (`.arpa`) names don't trigger the DNS-tunnelling rule.

Built-in rules look for plaintext logins (FTP, Telnet, POP3, IMAP, SMTP, HTTP Basic), unencrypted web traffic, port scans and sweeps, regular "check-in" (beaconing) patterns, DNS tunnelling and random-looking names, many failed DNS lookups, ports often used by malware, failed and reset connections, and large uploads.

[↑ Back to TOC](#table-of-contents)

## Screenshots

![Summary Page](summary.png)

![Threats & Red Flags](threatsRedFlags.png)

![Things Worth a Look](thingsWorthLook.png)

![Direct IP without DNS](directIP.png)

![Timeline](timeline.png)

[↑ Back to TOC](#table-of-contents)

## How it works

```mermaid
flowchart LR
  U[Browser] -->|upload pcap| APP[wireshark-app<br/>Node/TS + tshark]
  APP -->|scan request| SUR[wireshark-suricata<br/>ET Open rules]
  APP --> DB[(wireshark-db<br/>MariaDB 12.3)]
  APP --> VOL[(wireshark-data volume<br/>captures + reports)]
  SUR --> VOL
  APP -->|RDAP, rDNS, geolocation,<br/>blocklists, VirusTotal, AbuseIPDB| NET((Internet))
```

```mermaid
sequenceDiagram
  participant B as Browser
  participant A as App
  participant S as Suricata
  participant I as Internet lookups
  B->>A: upload capture
  A->>A: tshark extract (flows, DNS, SNI, HTTP, credentials)
  A->>I: RDAP owners, reverse DNS, geolocation
  A->>A: match blocklists
  A->>S: scan capture
  S-->>A: alerts
  A->>A: built-in rules
  A->>I: AbuseIPDB / VirusTotal (if keys set)
  A-->>B: Markdown report (view + download)
```

All three containers run in one rootless Podman pod (`wireshark`), managed by Quadlet units in [`quadlet/`](quadlet/). Only the web port is published (on `0.0.0.0:10350`, plain HTTP; see [Login and access](#login-and-access)). MariaDB (3306) and the Suricata scan service (10351) are reachable only inside the pod. Captures are analysed one at a time, in upload order.

[↑ Back to TOC](#table-of-contents)

## Requirements

- Rootless Podman with Quadlet support (Podman 4.4 or later).
- A systemd user session (`systemctl --user`).
- Internet access for the lookups, blocklists and Suricata rule updates.

[↑ Back to TOC](#table-of-contents)

## Install and run

```bash
scripts/install.sh   # secrets, images, Quadlet units
scripts/start.sh     # starts the pod and prints the URLs
```

The first `install.sh` prints the web login password once; to choose your own instead, see [Set the login password](#set-the-login-password). Then open `http://<this-host>:10350` from any machine on the LAN, log in, and drop a capture onto the page. Reports can be viewed in the browser or downloaded as `.md`. Uploading works with the keyboard alone, and a **Cancel** button stops an upload in progress.

[↑ Back to TOC](#table-of-contents)

## Login and access

The web page asks for one shared password. It is stored in the Podman secret `wireshark-app-password`; there is no config file to edit.

**The app is published on `0.0.0.0:10350` over plain HTTP, so the login password and the session cookie cross the LAN unencrypted.** If the LAN is not trusted, put the app behind a TLS reverse proxy or firewall the port. Responses carry a strict Content-Security-Policy, `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`.

### Set the login password

`APP_PASSWORD` is an environment variable you put **in front of the install command**, on the same line. Run this from the repo folder:

```bash
APP_PASSWORD='choose-a-password' scripts/install.sh
scripts/restart.sh
```

- Use single quotes, so characters like `$`, `!` or spaces are taken literally.
- Start the line with a space if your shell is set to keep such lines out of its history (bash: `HISTCONTROL=ignorespace`).
- The same two commands change the password later. Running `install.sh` again is safe: it keeps the database, captures and other keys.
- `scripts/restart.sh` is needed because the app reads the password when it starts. Everyone has to log in again afterwards.

[↑ Back to TOC](#table-of-contents)

### If you didn't set one

On the first `scripts/install.sh` without `APP_PASSWORD`, a random password is generated and printed once, in a line like:

```text
2026-12-05 07:47:50 Web login password (shown only now, write it down): ...
```

Later runs of `install.sh` without `APP_PASSWORD` keep the existing password and don't print it.

[↑ Back to TOC](#table-of-contents)

### See the current password

```bash
podman secret inspect --showsecret --format '{{.SecretData}}' wireshark-app-password
```

[↑ Back to TOC](#table-of-contents)

### Login behaviour

- A session expires after `SESSION_IDLE_HOURS` (default 12) without use, or `SESSION_MAX_DAYS` (default 7) in total (see [Settings](#settings)). Restarting the app also ends all logins.
- The failed-login lockout is per address: after 10 wrong passwords within 15 minutes, logins from that address are refused.
- The login cookie is named `wireshark_session`, so it doesn't clash with other apps on the same host (browsers share cookies across ports).
- Uploads, deletes and logins sent from other websites are refused (checked with the `Sec-Fetch-Site` and `Origin` headers), so a page you visit can't use your browser to push files to the app.

[↑ Back to TOC](#table-of-contents)

## API keys

VirusTotal, AbuseIPDB and abuse.ch are optional. Without keys those checks are skipped, and the report says so.

### Get the keys

All three have free accounts.

| Variable | Turns on | Where to get the key |
|---|---|---|
| `ABUSECH_AUTH_KEY` | abuse.ch URLhaus and ThreatFox blocklists | [auth.abuse.ch](https://auth.abuse.ch/): sign in, then create an Auth-Key. |
| `VT_API_KEY` | VirusTotal checks of addresses and domains | [virustotal.com](https://www.virustotal.com/): your profile menu, then **API key**. |
| `ABUSEIPDB_API_KEY` | AbuseIPDB reputation of addresses | [abuseipdb.com](https://www.abuseipdb.com/): **Account**, then **API**, then create a key. |

[↑ Back to TOC](#table-of-contents)

### Add or change keys

Keys can be added at any time, before or after the first install. Put each key in front of the install command, on the same line, then restart. Run this from the repo folder:

```bash
ABUSECH_AUTH_KEY='your-abusech-key' scripts/install.sh
scripts/restart.sh
```

Give one, two or all three on the same line:

```bash
VT_API_KEY='your-vt-key' ABUSEIPDB_API_KEY='your-abuseipdb-key' ABUSECH_AUTH_KEY='your-abusech-key' scripts/install.sh
scripts/restart.sh
```

- Only the keys you name change. The other keys, the login password, the database and the captures are kept.
- `scripts/restart.sh` is needed because the app reads the keys when it starts.
- The keys are stored as Podman secrets (`wireshark-vt-key`, `wireshark-abuseipdb-key`, `wireshark-abusech-key`), never in files.

[↑ Back to TOC](#table-of-contents)

### Check that a key works

- The status line on the page changes from ✖ to ✔ for VirusTotal and AbuseIPDB.
- For abuse.ch, "Blocklists 3/5 loaded" becomes "5/5" once URLhaus and ThreatFox have downloaded, which happens right after the restart.
- If abuse.ch rejects the key, the status line and each report say so, and those two lists are not used.
- Keys only apply to captures analysed after the restart. Existing reports don't change; upload a capture again to recheck it.

[↑ Back to TOC](#table-of-contents)

### Remove a key

Set it to `none`, then restart:

```bash
VT_API_KEY=none scripts/install.sh
scripts/restart.sh
```

When the abuse.ch key is removed or rejected, the URLhaus and ThreatFox entries already downloaded are deleted, so they stop matching.

[↑ Back to TOC](#table-of-contents)

### How the abuse.ch lists are matched

- Malware URLs are matched exactly against plain-HTTP requests in the capture, so a malware file hosted on a shared site (GitHub, Discord, Google Drive, …) doesn't flag the whole site. HTTPS hides the URL, so those requests can't be matched by URL.
- Domains and IP addresses from ThreatFox are matched as hosts. ThreatFox entries last seen more than `THREATFOX_MAX_AGE_DAYS` days ago (default 90) are ignored.

[↑ Back to TOC](#table-of-contents)

## Reading a report

In the report list, **View** opens a finished capture's report and **.md** downloads it. **Re-run** (on finished and failed captures) analyses it again, as described below.

- **Tabs**: each section of the report is a tab, shown as a filled button. **Summary** comes first and is open when a report opens. The other tabs show how many rows they hold, for example "Threats and red flags (3)"; Summary, Host map and How this report was made have no count. A link inside the report to another section opens that tab.
- **⬇ Download .md** saves the report as Markdown. Under the title, the severity summary is plain-text pills (`HIGH 3` …), so viewing a report makes no request to a third party. The download's first lines are a plain-text count of high, medium and low findings and packets, and it carries a small style block so its tables span the full width in Markdown viewers that allow it. The web view ignores that block.
- **↻ Re-run analysis** (or **Re-run** in the list) analyses the same capture again with the current rules, blocklists and lookups, for example after new blocklist entries or API keys. The page goes back to the report list, where the capture shows as queued, then being analysed. The old report stays readable until the new one replaces it, and marks are kept. A capture that is already queued or being analysed can't be re-run, and a re-run fails if the capture file has been deleted.

[↑ Back to TOC](#table-of-contents)

### Host map

The **Host map** tab draws every host pair in the capture (loopback traffic left out). Arrows point from the host that started the conversation, and thicker lines carried more data.

- **Views**:
  - **Graph**: hosts in blocks: local network on the left, your machine in the middle, internet hosts on the right (grouped by owner), and multicast / broadcast below. Bigger hosts sent and received more; thicker lines carried more data. Line labels show when there are 24 lines or fewer; otherwise hover or click a line.
  - **Radial**: your machine in the centre, local hosts on the next ring, and internet hosts on the outer ring, sorted by owner.
  - **Sankey**: the data from the hosts that started conversations, through the service, to who runs the destination. Each column shows up to 12 entries; the rest are merged into "Other".
  - **Matrix**: rows are the hosts that started conversations and columns the hosts they talked to. Darker cells carried more data. It shows up to 30 × 30.
  - **Static (as in .md)**: the Mermaid diagrams exactly as they appear in the downloaded file.
- **Filters**: show or hide local, internet and multicast hosts, **Threats only**, one **Service**, and **Hide hosts under** a traffic size. When a capture has more than 150 hosts, the map opens with a threshold that shows about the busiest 150. **Find host** highlights hosts whose name, IP address or owner matches, and dims the rest; Enter selects the first match. If the map fails to load, **Try again** reloads it. The Sankey and Matrix views can be used with the keyboard. **Fit** fits the graph to the window, and **Reset** clears the filters. The report's **Hide whitelisted / blacklisted** filter applies to the map too.
- **Details**: click a host for its names, owner, country, data, blocklist hits and the hosts it talks with. Its **✓ White**, **⛔ Black** and **☐ To-do** buttons work like the ones on report rows: click a lit button, then **Remove?**, to take the mark off. **Find in report** searches the report's tables for the host. Click a line or a matrix cell for that pair's services, ports, data each way, packets, connections and first and last time.
- **Colours**: blue for your machine, green for local, light blue for internet, grey for multicast, and red for anything in a threat finding. A double ring means whitelisted, and a dashed ring means blacklisted.
- Reports made before the interactive map existed show the static diagram with a hint. Re-run them to get the interactive map.

[↑ Back to TOC](#table-of-contents)

## Deleting captures

- Each capture in the list has a **Delete** button; click it, then click **Confirm** within 5 seconds. It removes the capture file and its report. A capture that is being analysed can't be deleted until it has finished.
- Automatic deletion is off by default. Set `RETENTION_DAYS` (see [Settings](#settings)) to remove finished captures older than that many days; the check runs at start-up and every hour. Whitelist, blacklist and to-do marks are never deleted by it (see [Whitelist, blacklist and to-do](#whitelist-blacklist-and-to-do)).
- Deleting a capture never deletes its whitelist, blacklist or to-do marks (see [Whitelist, blacklist and to-do](#whitelist-blacklist-and-to-do)).

[↑ Back to TOC](#table-of-contents)

## Whitelist, blacklist and to-do

In a report, every row in **Threats and red flags**, **Who's who**, **Contacted without a DNS lookup**, **Conversations explained** and **Things worth a look** has a **Mark** column with three buttons:

| Button | Marks | Effect |
|---|---|---|
| **✓ White** | The IP address on that line, in every capture | Adds a "Whitelisted" tag to every row with that address, in every report. |
| **⛔ Black** | The IP address on that line, in every capture | Adds a "Blacklisted" tag to every row with that address, in every report. |
| **☐ To-do** | That one line of that one report | Adds the line to the to-do list. |

- Whitelist and blacklist are labels only: they don't change severities or findings.
- The addresses a line offers come from the Host or Address column in Who's who and Contacted without a DNS lookup, from both From and To in Conversations explained, and from What and Details in the findings tabs.
- If a line has more than one IP address, **White** or **Black** opens a list of them. Click each address to add it to or remove it from that list, use **All** to add every address, and **Close** when done. Addresses on the list light up green (whitelist) or red (blacklist). Lines without an IP address can only get a to-do.
- A host is on one list at a time: blacklisting a whitelisted host moves it to the blacklist, and the other way round.
- To remove a mark, click its button again, then click **Remove?** within 5 seconds.
- The marks show only in the web view; the downloaded `.md` doesn't include them.

Each report also has **Whitelist**, **Blacklist** and **To-do** tabs after its own tabs. Each lists that report's rows carrying the mark, grouped under the section they come from, with their Mark buttons so you can change marks there too. The tab counts show how many rows each holds, and the filter below never hides these tabs.

**☰ Lists** in the header opens the Lists page, with a Whitelist, Blacklist and To-do tab. Each entry shows the host or line, the section, the capture, when it was marked, and a note. Notes are multi-line: Enter starts a new line, the box grows with the text (or drag it taller), and the note saves when you click out of the box. A note can hold up to 65,000 characters. VirusTotal and AbuseIPDB evidence links in a saved line stay clickable and open in a new tab; other web addresses from the capture stay plain text. The report's own Whitelist, Blacklist and To-do tabs keep the rows' links as they are. **Open line** jumps to the marked row in its report, and **Remove** (click, then **Confirm**) deletes the entry. To-dos have a **Done** checkbox that records when they were done.

Marks are kept in their own database table with no link to the captures. Deleting a capture, by hand or by `RETENTION_DAYS`, keeps its marks; the Lists page then shows "(capture deleted)". No retention setting or clean-up ever deletes a mark. A mark is deleted only when you take it off: clicking its lit button off in a report, toggling its address off in the address list, or **Remove** on the Lists page. Moving an address between the whitelist and blacklist only changes its list, and ticking a to-do as done only records the date. The one exception is `scripts/uninstall.sh --purge`, which wipes the whole database, marks included.

**Filter**: a bar above the report tabs has **Hide whitelisted**, **Hide blacklisted** and **Hide to-do** buttons, plus **Hide all** and **Show all**. All are off by default, so every row shows. Turn on any combination to hide rows in those five tabs that carry those marks; a row with two marks is hidden if either is. While rows are hidden, the tab counts read "18 of 24" and the bar says how many rows are hidden. The browser remembers the choice for every report. **Open line** from the Lists page always shows its line, even if the filter would hide it.

A to-do finds its line by the line's text. If a re-run of the capture changes that text, the to-do stays on the list but **Open line** can no longer point at the row.

[↑ Back to TOC](#table-of-contents)

## Search

A **Search** bar above the report's tabs finds words and IP addresses. Separate several terms with spaces.

- Case is ignored. **Any word** shows rows with at least one of the terms; **All words** shows rows with every term. The browser remembers which one is on.
- In an IP address term, only the whole address matches: `10.0.0.1` doesn't match `10.0.0.15`.
- **In the report (default)**: rows filter as you type, in every tab except Summary and Host map. The tab counts read "1 of 2" and the bar says how many rows match. The search and the Hide whitelisted / blacklisted / to-do filter both apply: a row shows only if both let it through. **Clear** empties the search, and each newly opened report starts with none.
- **Search raw packets** searches the capture file itself, on the server, with tshark. An IP address term matches packets to or from that address; a word matches the packet bytes, the protocol name or the packet summary. The matches appear in a box under the bar: packet number, time, source, destination, protocol, length and summary. It shows at most 1,000 packets and stops after 2 minutes, and says so when either happens. It doesn't look up host names, so nothing goes online. It needs the capture file, so it fails once the capture is deleted.

[↑ Back to TOC](#table-of-contents)

## Lifecycle scripts

All scripts are in [`scripts/`](scripts/), work from any directory, and support `-h` / `--help`. Shared names live in [`scripts/common.sh`](scripts/common.sh).

| Script | Does |
|---|---|
| `install.sh` | Checks rootless Podman and the systemd user session, creates the Podman secrets, builds the images, and copies the Quadlet units to `~/.config/containers/systemd/`. Stops with an explanation if the database volume was kept but its password secret is gone (see below). |
| `build.sh [app\|suricata]` | Builds or rebuilds the images (`localhost/wireshark-app`, `localhost/wireshark-suricata`). |
| `start.sh` | Starts the pod, waits for `/api/health`, and prints the URLs. |
| `stop.sh` | Stops the app, Suricata, the database and the pod. |
| `restart.sh` | `stop.sh`, then `start.sh`. |
| `test.sh [--unit-only\|--e2e-only\|--mutation] [--keep]` | Runs the unit and property tests, then the end-to-end tests in a throwaway pod; `--mutation` runs only mutation testing (see [Testing](#testing)). |
| `uninstall.sh [--purge] [--remove-quadlets]` | Removes the pod, containers, images and secrets, except the database password secrets. `--purge` also deletes the volumes (all captures, reports and the database) and the database password secrets. `--remove-quadlets` also removes the units. With both flags nothing from this repo is left behind; the script checks this and exits non-zero if something remains. |

`uninstall.sh` without `--purge` keeps the database volume together with its password secrets (`wireshark-db-password`, `wireshark-db-root-password`), so a later `install.sh` opens the old database again. The other secrets (app password, API keys) are removed; `install.sh` creates a new app password, and the API keys must be set again. If the database secrets are removed by hand while the volume is kept, `install.sh` detects this and stops. Either start fresh with `scripts/uninstall.sh --purge`, or recreate both secrets with the old values before running `install.sh` again.

`uninstall.sh` also removes anything left by the test stack (`wireshark-test*`): its containers, pod, images and secrets always, its volumes only with `--purge`, and its units only with `--remove-quadlets`.

Images are built by `build.sh` (the units use `Image=` with `Pull=never`), not by Quadlet `.build` units.

[↑ Back to TOC](#table-of-contents)

## Testing

`scripts/test.sh` runs everything in containers and never touches the real pod, volumes, secrets or database. It exits 0 only if everything passed.

| Flag | Does |
|---|---|
| (none) | Unit and property tests, then the end-to-end tests. |
| `--unit-only` | Only the unit and property tests. |
| `--e2e-only` | Only the end-to-end tests. |
| `--mutation` | Only mutation testing (Stryker, about 13 minutes); cannot be combined with `--unit-only` or `--e2e-only`. |
| `--keep` | Keeps the end-to-end pod, volumes, secrets, images and units (or the mutation image and container) for debugging. Remove them later with `scripts/uninstall.sh`. |

[↑ Back to TOC](#table-of-contents)

### Unit and property tests

Built with `podman build --target test` from [`app/Containerfile`](app/Containerfile) and run with `node:test` and `fast-check` (`app/test/*.test.mjs`). The test image is removed afterwards.

[↑ Back to TOC](#table-of-contents)

### End-to-end tests

The scenarios run in an isolated throwaway pod `wireshark-test` with its own database, data volume and random secrets, published on `127.0.0.1:10352` only. Its app image `localhost/wireshark-app-e2e` is built from the working tree on every run; the real `localhost/wireshark-app` image is never replaced. For each scenario the script runs a setup step, restarts the test app, then runs a verify step. The test stack is removed when the script exits, also on failure or Ctrl-C, unless `--keep` is given. `--unit-only` never touches it.

[↑ Back to TOC](#table-of-contents)

### Mutation testing

`scripts/test.sh --mutation` runs only [Stryker](https://stryker-mutator.io) mutation testing, in a container (the `mutation` stage of [`app/Containerfile`](app/Containerfile), configured by [`app/stryker.config.json`](app/stryker.config.json)). It changes the compiled cleanup module (`dist/cleanup.js`, which the tests import) in many small ways and checks that the unit tests fail for each change. A run takes about 13 minutes. The HTML report is copied to `reports/mutation/mutation.html` (git-ignored) and the "All files" score is printed at the end. There is no pass/fail threshold: the script exits non-zero only if Stryker itself fails. The container and image are removed afterwards unless `--keep` is given.

[↑ Back to TOC](#table-of-contents)

## Settings

Environment variables of the app container (set in [`quadlet/wireshark-app.container`](quadlet/wireshark-app.container)):

| Variable | Default | Meaning |
|---|---|---|
| `MAX_UPLOAD_MB` | `2048` | Largest capture accepted. |
| `VT_MAX_LOOKUPS` | `20` | VirusTotal lookups per capture (free tier: 4 per minute). |
| `VT_SPACING_MS` | `15500` | Pause between VirusTotal lookups. |
| `BLOCKLIST_REFRESH_HOURS` | `24` | How often the blocklists are downloaded again. |
| `THREATFOX_MAX_AGE_DAYS` | `90` | ThreatFox entries last seen longer ago than this are not used. |
| `RETENTION_DAYS` | `0` | Delete finished captures and their reports this many days after upload. `0` = never. Only a whole number from 0 to 36500 is accepted; anything else (e.g. `0.5`, `-1`, `abc`) logs an error and turns retention off. Captures that are queued, being analysed or being re-run are skipped. |
| `GEO_LOOKUP` | `on` | `off`, `no`, `false` or `0` skips all ip-api.com geolocation lookups (plain HTTP; they send addresses to a third party). Set in the quadlet as `Environment=GEO_LOOKUP=on`. |
| `ANALYSE_TIMEOUT_MIN` | `120` | tshark watchdog: a capture that takes longer fails and the queue moves on. |
| `BLOCKLIST_MAX_MB` | `512` | Cap on the size of one blocklist download. |
| `SESSION_IDLE_HOURS` | `12` | Login session expires after this many idle hours. |
| `SESSION_MAX_DAYS` | `7` | Login session expires this many days after login, however active. |
| `SURICATA_MAX_ALERTS` | `20000` | Set on the Suricata container. Alerts beyond this are dropped, with a note in the report. |
| `TZ` | host time zone | Time zone used for times in the report. |

Only `GEO_LOOKUP` is set in the quadlet; the others use these defaults from the code. To change one, add an `Environment=NAME=value` line to the matching unit in `quadlet/`, then run `scripts/install.sh` and `scripts/restart.sh`.

Blocklists: abuse.ch Feodo Tracker, Spamhaus DROP and FireHOL level 1, plus abuse.ch URLhaus and ThreatFox when an abuse.ch Auth-Key is set (see [API keys](#api-keys)). The status line in the UI and each report show which lists were used. The status line also shows whether geo lookup is on or off.

[↑ Back to TOC](#table-of-contents)

## Restarts and start-up cleanup

### Interrupted analyses

A capture that was queued or being analysed when the app stopped is queued again on start. Each start of an analysis counts as an attempt, and app restarts count too. After 3 interrupted attempts the capture is marked failed with an error starting "Interrupted 3 times". The file is kept; **Re-run** resets the count and tries again.

[↑ Back to TOC](#table-of-contents)

### Start-up cleanup

On start the app:

- empties `incoming/`;
- removes stray `work/` folders;
- removes files in `captures/` and `reports/` that have no matching database row.

If the database has no captures at all while those folders still hold files (for example a wrong database, or a wiped database volume), the orphan sweep is skipped and a warning "orphan sweep skipped" is logged, so files are never lost to an empty database.

[↑ Back to TOC](#table-of-contents)

## Data and privacy

- Captures, reports and the database stay in the named volumes `wireshark-data` and `wireshark-db`.
- Internet addresses from a capture are sent to rdap.org (owners), your DNS resolver (reverse DNS) and ip-api.com (location of addresses used without DNS). ip-api.com's free tier is HTTP only, so those lookups are not encrypted. Set `GEO_LOOKUP=off` to skip them (see [Settings](#settings)).
- With keys set, addresses and domains are also sent to VirusTotal and AbuseIPDB.
- The capture file itself never leaves the pod.
- All times are stored in UTC (`*_UTC` columns) and shown as `yyyy-MM-dd HH:mm:ss` in local time.

[↑ Back to TOC](#table-of-contents)

## HTTP API

| Method and path | Returns |
|---|---|
| `GET /api/health` | `{ ok, time_UTC }` (no login needed) |
| `POST /api/login` | JSON `{ password }`; sets the session cookie. |
| `POST /api/logout` | Ends the session. |
| `GET /api/status` | API key presence, Suricata rule status, blocklist status, queue length. |
| `POST /api/captures` | Upload (multipart field `file`); returns `{ id }`. |
| `GET /api/captures` | Captures with status, stage and finding counts. |
| `GET /api/captures/:id/report` | Report as JSON (`markdown`, `file_name`, `original_name`). |
| `GET /api/captures/:id/report.md` | Report as a Markdown download. |
| `GET /api/captures/:id/hostmap` | Host map data: `{ version, me, nodes: [{ ip, name, names, owner, scope, group, country, bytes, peers, flagged, blocklists, noDns }], edges: [{ source, target, services, ports, bytes, bytesToServer, bytesToClient, packets, flows, connections, resets, established, flagged, first_UTC, last_UTC }], totals }`. 404 for reports made before it was stored. |
| `POST /api/captures/:id/rerun` | Queues the capture for analysis again; returns 202 `{ id }`. 409 if it is already queued or being analysed, 410 if the capture file is gone. |
| `GET /api/captures/:id/packets?q=…&mode=any\|all` | Searches the capture file's packets for the space-separated terms (IP addresses match source or destination; words match packet bytes, protocol or summary, case ignored). Returns `{ packets: [{ no, time_UTC, src, dst, proto, len, info }], more, timed_out, limit }`; at most 1,000 packets, 2-minute limit. 410 if the file is gone. |
| `DELETE /api/captures/:id` | Deletes the capture and its report (409 while it is being analysed). Its marks are kept. |
| `GET /api/marks` | All whitelist, blacklist and to-do marks, with `report_exists` for whether the marked report is still there. |
| `POST /api/marks` | JSON `{ kind, host, capture_id, section, line_text, note }`; `kind` is `whitelist`, `blacklist` or `todo`. `host` (an IP address) is required for whitelist and blacklist and ignored for to-do. Returns `{ id }`. |
| `PATCH /api/marks/:id` | JSON `{ note }` (multi-line, up to 65,000 characters) and/or `{ done }` (to-dos only). |
| `DELETE /api/marks/:id` | Removes one mark. |

All endpoints except health and login need the session cookie.

[↑ Back to TOC](#table-of-contents)

## License

Copyright (C) 2026 UncleJS. This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. See [LICENSE](LICENSE).

[↑ Back to TOC](#table-of-contents)

---

© 2026 UncleJS — Licensed under [AGPL-3.0-or-later](https://www.gnu.org/licenses/agpl-3.0.txt)
