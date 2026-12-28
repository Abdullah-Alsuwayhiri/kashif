<h1 align="center">Kashif</h1>

<p align="center"><b>See what your logs can see and your rules can detect, for the threats that matter to you.</b><br>
Threat-informed detection coverage assessment with MITRE ATT&CK® and DeTT&CT, in guided screens.</p>

<p align="center">
  <a href="LICENSE"><img alt="Licence: GPL-3.0" src="https://img.shields.io/badge/licence-GPL--3.0-blue"></a>
  <a href="https://github.com/abdullah-alsuwayhiri/kashif/releases"><img alt="Release" src="https://img.shields.io/github/v/release/abdullah-alsuwayhiri/kashif"></a>
  <a href="https://github.com/abdullah-alsuwayhiri/kashif/actions/workflows/ci.yml"><img alt="Tests" src="https://github.com/abdullah-alsuwayhiri/kashif/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="ATT&CK 18.1" src="https://img.shields.io/badge/MITRE%20ATT%26CK-18.1-red">
</p>

<p align="center"><img src="docs/images/demo.gif" alt="Threat assessment from choosing a group to the report" width="900"></p>

Kashif (كاشف, "the one who reveals") is a web app that you run on your own machine. Pick a threat, say which logs you collect and
which detection rules you have, and Kashif shows which of the threat's ATT&CK techniques you can **see** and **detect**, where the
gaps are and what to do next. Then it writes the report. Nothing leaves your machine.

## Contents
[Who it is for](#who-it-is-for) · [What it does not do](#what-it-does-not-do) · [Why I built this](#why-i-built-this) · [Features](#features) · [How it works](#how-it-works) ·
[Quick start](#quick-start) · [Usage in 5 minutes](#usage-in-5-minutes) · [Editions](#lite-and-full-editions) ·
[Configuration](#configuration) · [Plugins](#plugins) · [Data and privacy](#data-and-privacy) · [Documentation](#documentation) ·
[Credits and licence](#credits-and-licence) · [Author](#author)

## Who it is for

- **SOC and detection engineers**: which rule to write next, and which ways of an attack your rules miss.
- **Threat hunters**: where you have the logs but no rule.
- **Managers**: a short report with clear numbers.
- **People new to ATT&CK and DeTT&CT**: every step is explained on the page, and there is sample data to try.

## What it does not do

- It does **not** connect to your SIEM or EDR, and it does not read your logs. You tell it what you have.
- It does **not** test your rules or run attacks. A score says what you told Kashif about a rule, not that the rule works.
- It does **not** write, change or install detection rules. Public rules are shown as ideas to read.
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

- **Guided threat assessment** in four steps: threat → my logs → detection → results. Choose any ATT&CK group or
  campaign, a saved scenario, a DeTT&CT group file, or build one from techniques.
- **Threat from reports**: reads the technique IDs in PDF, text and HTML reports, Navigator layers, STIX bundles,
  Attack Flow files and MISP events. You check them before anything is saved.
- **What your rules really catch**: one attack can be done in several ways. Kashif asks, one question at a time, which ways each of your
  rules catches ("2 of 4 ways"). Or fill them in for many rules at once, also in Excel. The count stands beside DeTT&CT's detection score, never instead of it.
- **Visibility from your log sources**: which logs you collect, for which machines, scored on DeTT&CT's five
  data-quality dimensions with the official scoring texts. Manual changes need a reason, and the reason is kept.
- **Detection from your rules**: upload your SIEM/EDR rule list (CSV or Excel) once; scores are prefilled for
  every assessment.
- **Results you can act on**: three ATT&CK-style matrices (visibility, detection, both), a plain-language summary,
  gaps, "what to do next", and Sigma and Splunk rules as ideas for each gap.
- **Report** with generated, editable text and a live preview: a simple table for everybody, the details for the technical team at the end; HTML and PDF.
- **Coverage check** of a log-source set against all of ATT&CK Enterprise.
- **Everything versioned**: every save is a version you can restore; every run keeps its inputs, the exact
  commands and the outputs, and two runs can be compared.
- **Works with your existing files**: reads and writes DeTT&CT's formats, exports ATT&CK Navigator layers.
- **Help on the page**: a small guide opens the first time you use a page, and every score has a **?**.
- Light and dark themes, colour-blind-safe matrix palettes, sample data of a fictional company.

<table>
  <tr>
    <td><img src="docs/images/results-light.png" alt="Assessment results: summary, next steps and matrices"></td>
    <td><img src="docs/images/results-dark.png" alt="The same results in the dark theme"></td>
  </tr>
  <tr>
    <td><img src="docs/images/detection-step.png" alt="Detection step with scores prefilled from the rules"></td>
    <td><img src="docs/images/report.png" alt="Report editor with live preview"></td>
  </tr>
  <tr>
    <td><img src="docs/images/question.png" alt="The question which ways of an attack one rule catches"></td>
    <td><img src="docs/images/report-table.png" alt="The simple detection table of the report"></td>
  </tr>
</table>

## How it works

```mermaid
flowchart LR
    L["Log sources<br/>+ data quality"] --> V["Visibility<br/>per technique"]
    T["Threat<br/>ATT&CK group, campaign<br/>or your scenario"] --> V
    T --> D["Detection<br/>per technique"]
    R["Your rules<br/>SIEM / EDR list"] --> D
    V --> O["Matrices · gaps ·<br/>next steps · report"]
    D --> O
```

1. **Threat**: the ATT&CK techniques the threat uses (from ATT&CK 18.1, kept locally).
2. **Visibility**: DeTT&CT works out, from your log sources and their quality, how well you could see each of
   those techniques (0–4).
3. **Detection**: how well your rules detect each technique (−1 to 5), prefilled from your rules (one rule set per assessment).
4. **Results**: both scales on the threat's techniques, the gaps, and a report.

The analysis engine is [DeTT&CT](https://github.com/rabobank-cdc/DeTTECT) 2.2.0, run unchanged. Kashif adds the
guided input, checks, versioning, matrices and the report. See [docs/architecture.md](docs/architecture.md).

## Quick start

Needs Docker with Compose v2. Windows needs Docker Desktop (it sets up WSL 2 itself); nothing else to install.
Docker Desktop needs a paid subscription in larger companies (more than 250 employees or USD 10 million revenue).

**Download the compose file** (into an empty folder):

```bash
# Linux
curl -fsSLO https://github.com/abdullah-alsuwayhiri/kashif/releases/download/v1.1.0/docker-compose.yml
```
```powershell
# Windows PowerShell
curl.exe -fsSLO https://github.com/abdullah-alsuwayhiri/kashif/releases/download/v1.1.0/docker-compose.yml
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

**Update from 1.0.0** (or from any older version): make a backup ([how](docs/faq.md#backup)), download the new `docker-compose.yml` into the same folder
with the command above, and run `docker compose up -d` again (Full: `docker compose --profile full up -d`). Your data stays. If your `.env`
has a line `KASHIF_VERSION`, remove it.

<details><summary>Other ways to install</summary>

- **From source**: clone the repository and follow [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md#development-setup)
  (`docker-compose.build.yml`).
- **Isolated network**: make an offline bundle with `scripts/offline_bundle.sh` on a connected machine, see
  [docs/offline-install.md](docs/offline-install.md).
</details>

## Usage in 5 minutes

A worked example with the built-in sample: *Harbor & Pine Logistics*, a fictional company with email, web
proxy, DNS and endpoint logs and twelve detection rules. On some pages a small guide opens the first time; read it, or close it with Esc.
More on every screen: [docs/user-guide.md](docs/user-guide.md).

1. **Load the sample data.** On Home, press **Try it with sample data**. Kashif adds the company's log sources,
   twelve detection rules and an invoice-phishing threat (all names start with `sample-`) and a banner says that
   sample data is loaded.
2. **Check the log sources.** Open **My environment → Log sources → sample-company-logs**. You see eleven log
   sources (for example *Process Creation* from the EDR on workstations), each with its products and its five
   data-quality scores.
3. **Run a threat assessment for a known group.** Open **Analyze → Threat assessment → Pick from ATT&CK**, type
   **TA505**, tick it and press **Next: my logs**. Tick `sample-company-logs` and press **Next: see what my logs
   can see**: *"Your log sources sample-company-logs let you see 30 of 30 attack techniques of this threat."* TA505 has 34 techniques,
   but 4 of them happen before an attacker reaches your machines, so they are not counted.
   Press **Next: my detection**: the scores of techniques covered by the sample rules are already filled in
   (marked *from your rules*). Press **Save and see results**.
4. **Read the results.** You see the summary (23 techniques are visible but not detected: the quick wins for
   new rules), the visibility and detection matrices, and **What to do next**: **See Sigma rules for exactly these** for the techniques without a
   rule, and **Review their ways** to say what your rules really catch.
5. **Create the report.** Press **Create report**. Change any text on the left, for example the purpose, and
   the preview on the right follows as you type. Press **Save report**, then **PDF (print page)** (Lite; Full
   has **Export PDF**) or **Export HTML**.

To remove the sample later: Home → **Remove sample data** (only what the sample added is removed).

## Lite and Full editions

One compose file, one data folder. Switching edition only starts or stops containers; your data is not touched.

| | Lite (default) | Full |
|---|---|---|
| Threat assessment, coverage, matrices, gaps, reports | ✓ | ✓ |
| Report as PDF | print-ready page (browser "Save as PDF") | made on the server |
| Export ATT&CK layer files (JSON) | ✓ | ✓ |
| ATT&CK Navigator 5.3.2 and DeTT&CT Editor 2.2.0, opened from Expert tools | – | ✓ (bundled, unmodified) |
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

## Plugins

The administrator of the machine can add a small Python file. There is no page to upload one, on purpose: a plugin is program code
with full access to Kashif and its data. There are three kinds:

| Kind | What it does today |
|---|---|
| Rule source | Adds your own collection of detection rules beside Sigma and Splunk, as ideas for your gaps. |
| Report drafter | Writes a first text for a part of the report. It is marked "AI draft" until you edit it, so check it. Kashif comes without one. |
| Query | **Nothing yet.** Kashif accepts and lists it, but no page uses it. |

There is no kind for scores, pages or log sources. How to write one: [docs/PLUGINS.md](docs/PLUGINS.md).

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
| [Plugins](docs/PLUGINS.md) | Add your own rules |
| [Release notes](docs/release-notes-1.1.0.md) · [Known fault of 1.0.0](docs/known-issue-1.0.0.md) | What is new, and what to check after 1.0.0 |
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
| IBM Plex fonts | SIL Open Font License 1.1 |

MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation. Kashif is not affiliated with or
endorsed by MITRE, the DeTT&CT authors, SigmaHQ, Splunk or the Center for Threat-Informed Defense. Full notices:
[NOTICE](NOTICE).

## Author

**Abdullah Alsuwayhiri** – Detection Engineering · Threat Hunting

[LinkedIn](https://www.linkedin.com/in/abdullah-alsuwayhiri/) · [GitHub](https://github.com/abdullah-alsuwayhiri)

If Kashif helps your team, a star or a note about how you use it is very welcome.
