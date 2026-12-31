<h1 align="center">Kashif</h1>

<p align="center"><b>See what your logs can see and your rules can detect, for the threats that matter to you.</b><br>
Threat-informed detection coverage assessment with MITRE ATT&CK® and DeTT&CT, in guided screens.</p>

<p align="center">
  <a href="LICENSE"><img alt="Licence: GPL-3.0" src="https://img.shields.io/badge/licence-GPL--3.0-blue"></a>
  <a href="https://github.com/abdullah-alsuwayhiri/kashif/releases"><img alt="Release" src="https://img.shields.io/github/v/release/abdullah-alsuwayhiri/kashif"></a>
  <a href="https://github.com/abdullah-alsuwayhiri/kashif/actions/workflows/ci.yml"><img alt="Tests" src="https://github.com/abdullah-alsuwayhiri/kashif/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="ATT&CK 18.1" src="https://img.shields.io/badge/MITRE%20ATT%26CK-18.1-red">
</p>

<p align="center"><img src="docs/images/demo.gif" alt="From an empty map to the report of one threat" width="900"></p>

Kashif (كاشف, "the one who reveals") is a web app that runs on one machine. It compares the ATT&CK techniques of a threat with the logs that are collected and
the detection rules that exist, and shows which techniques are **visible**, which have **a rule**, and which are **not visible**. It names the next steps and writes the
report. Nothing leaves the machine.

## Contents
[Who it is for](#who-it-is-for) · [What it does not do](#what-it-does-not-do) · [Why I built this](#why-i-built-this) · [Features](#features) · [How it works](#how-it-works) ·
[Quick start](#quick-start) · [Usage in 5 minutes](#usage-in-5-minutes) · [Editions](#lite-and-full-editions) ·
[Configuration](#configuration) · [Data and privacy](#data-and-privacy) · [Documentation](#documentation) ·
[Credits and licence](#credits-and-licence) · [Author](#author)

## Who it is for

- **SOC and detection engineers**: which rule to write next, and which ways of an attack have no rule.
- **Threat hunters**: techniques that are visible and have no rule.
- **Managers**: a short report with clear numbers.
- **People new to ATT&CK and DeTT&CT**: every page explains its words, and there is sample data to try.

## What it does not do

- It does **not** connect to a SIEM or an EDR, and it does not read logs. A person enters what is collected.
- It does **not** test rules or run attacks. A score says what was entered about a rule, not that the rule works.
- It does **not** write, change or install detection rules. Published rules are shown as ideas to read.
- It has **no user accounts**. Use it on your own machine, or put a login of your own in front of it.
- It covers ATT&CK **Enterprise**. Techniques of ICS and Mobile are named, but not counted.

## Why I built this

I work in threat hunting and detection engineering. Kashif started from a real assessment I did by hand: how
well could we see and detect the email-borne threats that actually target organisations like ours? I did it
with open-source tools: threat groups from MITRE ATT&CK, log sources and their quality scored in DeTT&CT,
visibility and detection layers in the ATT&CK Navigator, and SigmaHQ rules to compare against the rules we had.
The result was useful, but the workflow was long: YAML files edited by hand, a dozen commands in the right
order, layers merged by eye, and the report written separately.

Kashif turns that workflow into guided screens. The analysis is still done by the same open-source tools, run
unchanged, so the numbers are the ones you would get by hand, but anyone on the team can now run an
assessment, repeat it after a change, and hand over a clear report.

## Features

- **Map**: every technique of ATT&CK Enterprise as one square. Black is not visible, blue is visible, and a bar is a rule. It works with the keyboard and as a table.
- **Threat assessment** in three steps and a result: threat, logs, rules. The threat is an ATT&CK group or campaign, a saved threat, a DeTT&CT group file, or chosen techniques.
- **Threat from a report**: finds the technique IDs in PDF, text and HTML reports, Navigator layers, STIX bundles, Attack Flow files and MISP events. A person checks them before anything is saved.
- **Ways**: one technique can be done in several ways. Kashif asks, one question at a time, which of them a rule finds ("2 of 4 ways"). A question about a rule of somebody else goes to its owner
  as Excel. The count stands beside the score, never instead of it.
- **Log sources**: choose the machines and the products, and Kashif offers their logs. The quality has the five scores and the official texts of DeTT&CT. Many logs at once: an Excel template.
- **Rules** from a CSV or Excel file. Their scores are filled in for every assessment.
- **Result**: visible, weak visibility, not visible and with a rule, for all machine groups or one; the next steps; the matrices; and Sigma and Splunk rules as ideas for each gap.
- **Threat report**: page 1 has the figures and the next steps, and the details are behind it. Every text can be edited, with a live preview. HTML and PDF.
- **Two reports without a threat**. *Environment*: priorities, logs to add, and every technique. *Data check*: rules, scores and logs that do not fit together.
- **The same number everywhere**: a label such as "Visible, no rule" has one meaning and one number on the Map, in a result and in the reports. After a change the old numbers say "Outdated".
- **Versions**: every save can be restored. Every run keeps its inputs, the exact commands and the outputs, and two runs can be compared.
- **Works with existing files**: reads and writes the formats of DeTT&CT, exports layers for ATT&CK Navigator.
- Light and dark, phone and desktop, sample data of an invented company.

<p><img src="docs/images/map.png" alt="The map of the sample company: black squares, blue squares, and bars where a rule names the technique"></p>

<table>
  <tr>
    <td><img src="docs/images/results-light.png" alt="The result of an assessment: the figures, the next steps and the techniques"></td>
    <td><img src="docs/images/results-dark.png" alt="The same results in the dark theme"></td>
  </tr>
  <tr>
    <td><img src="docs/images/detection-step.png" alt="The step Rules: one technique at a time, with the score from the rules"></td>
    <td><img src="docs/images/report.png" alt="The report editor with its live preview"></td>
  </tr>
  <tr>
    <td><img src="docs/images/question.png" alt="The question which ways of a technique one rule covers"></td>
    <td><img src="docs/images/report-table.png" alt="The table of the rules in the report"></td>
  </tr>
</table>

## How it works

```mermaid
flowchart LR
    L["Log sources<br/>+ data quality"] --> V["Visibility<br/>per technique"]
    T["Threat<br/>ATT&CK group, campaign<br/>or your own list"] --> V
    T --> D["Detection<br/>per technique"]
    R["Your rules<br/>SIEM / EDR list"] --> D
    V --> O["Matrices · gaps ·<br/>next steps · report"]
    D --> O
```

1. **Threat**: the ATT&CK techniques the threat uses (from ATT&CK 18.1, kept locally).
2. **Visibility** (0 to 4): DeTT&CT calculates it for each of those techniques from the collected logs.
3. **Score** (0 to 5, or none): how good the detection of each technique is. It comes from the rules (one rule set for each assessment) and can be changed by hand.
4. **Result**: both numbers for the techniques of the threat, the gaps, the next steps, and a report.

The analysis engine is [DeTT&CT](https://github.com/rabobank-cdc/DeTTECT) 2.2.0, run unchanged. Kashif adds the
guided input, checks, versioning, matrices and the report. See [docs/architecture.md](docs/architecture.md).

## Quick start

Needs Docker with Compose v2. Windows needs Docker Desktop (it sets up WSL 2 itself); nothing else to install.
Docker Desktop needs a paid subscription in larger companies (more than 250 employees or USD 10 million revenue).

**Download the compose file** (into an empty folder):

```bash
# Linux
curl -fsSLO https://github.com/abdullah-alsuwayhiri/kashif/releases/download/v1.2.1/docker-compose.yml
```
```powershell
# Windows PowerShell
curl.exe -fsSLO https://github.com/abdullah-alsuwayhiri/kashif/releases/download/v1.2.1/docker-compose.yml
```

**Option 1 – Use it on this machine** (Linux and Windows):

```bash
docker compose up -d
```

Open **http://127.0.0.1:8000**.

**Option 2 – Installed in a VM or on a server, open it from another machine:**

```bash
# Linux
echo "KASHIF_BIND=0.0.0.0" >> .env
docker compose up -d
```
```powershell
# Windows PowerShell
Set-Content -Path .env -Value "KASHIF_BIND=0.0.0.0" -Encoding ascii
docker compose up -d
```

Open **http://&lt;the machine's IP&gt;:8000** (find the IP with `ip a` on Linux or `ipconfig` on Windows; a VM needs a
bridged network or a port forward). Kashif has no user accounts yet; do this only on a trusted network.

That is the Lite edition; for Full use `docker compose --profile full up -d`.
Stop with `docker compose down` (Full: `docker compose --profile full down`). Your data stays in its Docker volume.

**Update from an older version**: make a backup ([how](docs/faq.md#backup)), download the new `docker-compose.yml` into the same folder
with the command above, and run `docker compose up -d` again (Full: `docker compose --profile full up -d`). Your data stays. If your `.env`
has a line `KASHIF_VERSION`, remove it.

<details><summary>Other ways to install</summary>

- **From source**: clone the repository and follow [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md#development-setup)
  (`docker-compose.build.yml`).
- **Isolated network**: make an offline bundle with `scripts/offline_bundle.sh` on a connected machine, see
  [docs/offline-install.md](docs/offline-install.md).
</details>

## Usage in 5 minutes

An example with the sample data: *Harbor & Pine Logistics*, an invented company with email, web proxy, DNS and endpoint logs and twelve detection rules.
Every page has **? Explain this page**. All pages are described in the [user guide](docs/user-guide.md).

1. **Map → Load sample data.** This adds the log sources, the rules and an invoice-phishing threat of the company, and starts its assessment. All names start with `sample-`.
   Back on the **Map**, press **Calculate**. The result: 123 visible, 366 weak visibility, 34 not visible, 9 with a rule, of 523 techniques.
2. **Log sources → sample-company-logs.** Eleven logs, for example *Process Creation* from the EDR on workstations, each with its products and its five quality scores.
3. **Assessments → New assessment → New threat → ATT&CK group or campaign.** Type **TA505**, tick it, press **Next**, and choose `sample-company-logs`. The step *Logs* shows 14 visible and 16 weak, of 30
   techniques. TA505 has 34, but 4 of them happen before an attacker reaches the machines and are not counted. In the step *Rules* the scores of the sample rules are filled in. Press **Save and calculate**.
4. **Result.** The figures: 7 of 30 techniques have a rule. **Next steps** starts with "Visible, no rule: 23", and **More** opens the published rules for them.
5. **Create report.** The texts are on the left, the report is on the right. Write the decision that is needed, press **Save report**, then **Print / PDF** or **Download HTML**.

To remove the sample: **Map → Remove**. Only what the sample added is removed.

## Lite and Full editions

One compose file, one data folder. Switching edition only starts or stops containers; your data is not touched.

| | Lite (default) | Full |
|---|---|---|
| Map, assessments, matrices, reports | ✓ | ✓ |
| Report as PDF | a page for printing (browser "Save as PDF") | made on the server |
| Export ATT&CK layer files (JSON) | ✓ | ✓ |
| ATT&CK Navigator 5.3.2 and DeTT&CT Editor 2.2.0, opened from More | – | ✓ (bundled, unmodified) |
| Containers | `kashif` | `kashif`, `pdf`, `navigator`, `dettect` |
| Start | `docker compose up -d` | `docker compose --profile full up -d` |

Kashif detects what is installed and hides what is not (Settings → Edition).

## Configuration

Everything has a safe default. To change something, create a `.env` file next to `docker-compose.yml` (all
options: [.env.example](.env.example)) and run `docker compose up -d` again.

| Variable | Default | What it does |
|---|---|---|
| `KASHIF_BIND` | `127.0.0.1` | Address the ports listen on. `127.0.0.1` = this machine only. |
| `KASHIF_PORT` | `8000` | Port of the web app on the host |
| `KASHIF_ALLOWED_HOSTS` | – | Full names (with dots) people use to open Kashif, comma-separated, for example `kashif.example.internal`. IP addresses, `localhost` and short names always work. |
| `COMPOSE_PROFILES` | – | `full` = Full edition without typing `--profile full` |
| `KASHIF_DATA` | a Docker volume | An absolute folder path to keep the data in a folder instead |
| `NAVIGATOR_PORT`, `DETTECT_EDITOR_PORT` | `4200`, `8080` | Ports of the Full edition's tools |

**Reaching Kashif from other machines.** Set `KASHIF_BIND` to the server's address (for example
`KASHIF_BIND=10.0.0.5`) or `0.0.0.0` for all interfaces. Kashif has no user accounts yet: put it behind your
reverse proxy with single sign-on, or restrict access with a firewall, before you do this. There are no default
credentials anywhere. Behind a reverse proxy, list the public name in `KASHIF_ALLOWED_HOSTS` and let the proxy pass
the browser's `Host` header on (nginx: `proxy_set_header Host $http_host;`); otherwise Kashif refuses the requests.
With `KASHIF_BIND=0.0.0.0` everybody who can reach the machine can open and change everything: Kashif, and in the Full edition the
Navigator and the DeTT&CT Editor too, three ports without a login. The same is true when you start the image without the compose
file: inside the container Kashif listens on every address, so `docker run -p 8000:8000 …` opens it to your whole network. Write
`docker run -p 127.0.0.1:8000:8000 …` to keep it on this machine.
On Linux, ports published by Docker bypass UFW rules: restrict access in the `DOCKER-USER` chain or on the network instead.

## Data and privacy

- Kashif runs **entirely on your machine**. No telemetry, no update checks, no calls to online services while it
  runs. ATT&CK 18.1 and all other reference data are inside the image.
- Your log-source descriptions, rules, assessments and reports are kept in the data folder (a git repository:
  every save is a version). Back it up and protect it like any other security documentation.
- The sample company and its data are fictional.

## Documentation

| | |
|---|---|
| [User guide](docs/user-guide.md) | Every screen, with simple examples |
| [Architecture](docs/architecture.md) | Layers, data, how a run works, tests |
| [FAQ](docs/faq.md) | Common questions |
| [Offline install](docs/offline-install.md) | Isolated networks |
| [Plugins](docs/PLUGINS.md) | Add your own rules, or a report of your own |
| [Release notes](docs/release-notes-1.2.1.md) · [Known fault of 1.0.0](docs/known-issue-1.0.0.md) | What is new, and what to check after 1.0.0 |
| [Contributing](docs/CONTRIBUTING.md) · [Security](docs/SECURITY.md) · [Changelog](docs/CHANGELOG.md) | |

## Credits and licence

Kashif is free software under the **GNU General Public License v3.0** ([LICENSE](LICENSE)). It builds on:

| | Licence |
|---|---|
| [MITRE ATT&CK®](https://attack.mitre.org/) 18.1 (Enterprise, ICS, Mobile) | [ATT&CK Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/) |
| [DeTT&CT](https://github.com/rabobank-cdc/DeTTECT) 2.2.0, analysis engine and Editor | GPL-3.0 |
| [ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator) 5.3.2 (Full edition) | Apache-2.0 |
| [CTID Summiting the Pyramid](https://github.com/center-for-threat-informed-defense/summiting-the-pyramid), implementation catalogue | Apache License 2.0 |
| [SigmaHQ rules](https://github.com/SigmaHQ/sigma) | Detection Rule License (DRL) 1.1 |
| [Splunk security content](https://github.com/splunk/security_content) 5.26.0, detections | Apache-2.0 |
| [CTID Sensor Mappings to ATT&CK](https://github.com/center-for-threat-informed-defense/sensor-mappings-to-attack) | Apache-2.0 |
| [Material Symbols](https://github.com/google/material-design-icons) icon font (Full edition) | Apache-2.0 |
| IBM Plex Mono and Schibsted Grotesk fonts | SIL Open Font License 1.1 |

MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation. Kashif is not affiliated with or
endorsed by MITRE, the DeTT&CT authors, SigmaHQ, Splunk or the Center for Threat-Informed Defense. Full notices:
[NOTICE](NOTICE).

## Author

**Abdullah Alsuwayhiri** – Detection Engineering · Threat Hunting

[LinkedIn](https://www.linkedin.com/in/abdullah-alsuwayhiri/) · [GitHub](https://github.com/abdullah-alsuwayhiri)

If Kashif helps your team, a star or a note about how you use it is very welcome.
