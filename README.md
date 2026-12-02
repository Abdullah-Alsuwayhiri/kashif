<h1 align="center">Kashif</h1>

<p align="center"><b>See what your logs can see and your rules can detect, for the threats that matter to you.</b><br>
Threat-informed detection coverage assessment with MITRE ATT&CK® and DeTT&CT, in guided screens.</p>

<p align="center">
  <a href="LICENSE"><img alt="Licence: GPL-3.0" src="https://img.shields.io/badge/licence-GPL--3.0-blue"></a>
  <a href="https://github.com/abdullah-alsuwayhiri/kashif/releases"><img alt="Release" src="https://img.shields.io/github/v/release/abdullah-alsuwayhiri/kashif"></a>
  <a href="https://github.com/abdullah-alsuwayhiri/kashif/actions/workflows/ci.yml"><img alt="Tests" src="https://github.com/abdullah-alsuwayhiri/kashif/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="ATT&CK 16.1" src="https://img.shields.io/badge/MITRE%20ATT%26CK-16.1-red">
</p>

<p align="center"><img src="docs/images/demo.gif" alt="Threat assessment from choosing a group to the report" width="900"></p>

Kashif (كاشف, "the one who reveals") is a self-hosted web app for SOC, detection-engineering and threat-hunting
teams. Pick a threat, describe your log sources and rules, and Kashif shows which of the threat's ATT&CK
techniques you can **see** and **detect**, where the gaps are, what to do next, and writes the report.
It runs on your machine; nothing leaves it.

## Contents
[Why I built this](#why-i-built-this) · [Features](#features) · [How it works](#how-it-works) ·
[Quick start](#quick-start) · [Usage in 5 minutes](#usage-in-5-minutes) · [Editions](#lite-and-full-editions) ·
[Configuration](#configuration) · [Data and privacy](#data-and-privacy) · [Documentation](#documentation) ·
[Credits and licence](#credits-and-licence) · [Author](#author)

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
- **Visibility from your log sources**: which logs you collect, for which machines, scored on DeTT&CT's five
  data-quality dimensions with the official scoring texts. Manual changes need a reason, and the reason is kept.
- **Detection from your rules**: upload your SIEM/EDR rule list (CSV or Excel) once; scores are prefilled for
  every assessment.
- **Results you can act on**: three ATT&CK-style matrices (visibility, detection, both), a plain-language summary,
  gaps, "what to do next" and SigmaHQ rules that cover each gap.
- **Report** with generated, editable text and a live preview; matrices readable on A4; HTML and PDF.
- **Coverage check** of a log-source set against all of ATT&CK Enterprise.
- **Everything versioned**: every save is a version you can restore; every run keeps its inputs, the exact
  commands and the outputs, and two runs can be compared.
- **Works with your existing files**: reads and writes DeTT&CT's formats, exports ATT&CK Navigator layers.
- Light and dark themes, colour-blind-safe matrix palettes, sample data of a fictional company.

<table>
  <tr>
    <td><img src="docs/images/results-light.png" alt="Assessment results: summary, next steps and matrices"></td>
    <td><img src="docs/images/results-dark.png" alt="The same results in the dark theme"></td>
  </tr>
  <tr>
    <td><img src="docs/images/detection-step.png" alt="Detection step with scores prefilled from the rules list"></td>
    <td><img src="docs/images/report.png" alt="Report editor with live preview"></td>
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

1. **Threat**: the ATT&CK techniques the threat uses (from ATT&CK 16.1, kept locally).
2. **Visibility**: DeTT&CT works out, from your log sources and their quality, how well you could see each of
   those techniques (0–4).
3. **Detection**: how well your rules detect each technique (−1 to 5), prefilled from your rules list.
4. **Results**: both scales on the threat's techniques, the gaps, and a report.

The analysis engine is [DeTT&CT](https://github.com/rabobank-cdc/DeTTECT) 2.0.0, run unchanged. Kashif adds the
guided input, checks, versioning, matrices and the report. See [docs/architecture.md](docs/architecture.md).

## Quick start

Needs Docker with Compose v2. Windows needs Docker Desktop (it sets up WSL 2 itself); nothing else to install.
Docker Desktop needs a paid subscription in larger companies (more than 250 employees or USD 10 million revenue).

**Download the compose file** (into an empty folder):

```bash
# Linux
curl -fsSLO https://github.com/abdullah-alsuwayhiri/kashif/releases/latest/download/docker-compose.yml
```
```powershell
# Windows PowerShell
curl.exe -fsSLO https://github.com/abdullah-alsuwayhiri/kashif/releases/latest/download/docker-compose.yml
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
Stop with `docker compose down` (your data stays in the `kashif-data` volume). Upgrade with
`docker compose pull && docker compose up -d`.

<details><summary>Other ways to install</summary>

- **From source**: clone the repository and follow [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md#development-setup)
  (`docker-compose.build.yml`).
- **Isolated network**: make an offline bundle with `scripts/offline_bundle.sh` on a connected machine, see
  [docs/offline-install.md](docs/offline-install.md).
</details>

## Usage in 5 minutes

A worked example with the built-in sample: *Harbor & Pine Logistics*, a fictional company with email, web
proxy, DNS and endpoint logs and twelve detection rules. More on every screen: [docs/user-guide.md](docs/user-guide.md).

1. **Load the sample data.** On Home, press **Try it with sample data**. Kashif adds the company's log sources,
   twelve detection rules and an invoice-phishing threat (all names start with `sample-`) and a banner says that
   sample data is loaded.
2. **Check the log sources.** Open **My environment → Log sources → sample-company-logs**. You see eleven log
   sources (for example *Process Creation* from the EDR on workstations), each with its products and its five
   data-quality scores.
3. **Run a threat assessment for a known group.** Open **Analyze → Threat assessment → Pick from ATT&CK**, type
   **TA505**, tick it and press **Next: my logs**. Tick `sample-company-logs` and press **Next: see what my logs
   can see**: *"Your log sources sample-company-logs let you see 25 of 34 attack techniques of this threat."*
   Press **Next: my detection**: the scores of techniques covered by the sample rules are already filled in
   (marked *from My rules*). Press **Save and see results**.
4. **Read the results.** You see the summary (25 of 34 techniques visible, 18 visible but not detected: the
   quick wins for new rules), the visibility and detection matrices, and **What to do next**: the log sources that
   would help most and **See Sigma rules for exactly these** for the techniques without a rule.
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
| ATT&CK Navigator 4.9.5 and DeTT&CT Editor 2.0.0, opened from Expert tools | – | ✓ (bundled, unmodified) |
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
| `COMPOSE_PROFILES` | – | `full` = Full edition without typing `--profile full` |
| `KASHIF_DATA` | volume `kashif-data` | An absolute folder path to keep the data in a folder instead |
| `NAVIGATOR_PORT`, `DETTECT_EDITOR_PORT` | `4200`, `8080` | Ports of the Full edition's tools |

**Reaching Kashif from other machines.** Set `KASHIF_BIND` to the server's address (for example
`KASHIF_BIND=10.0.0.5`) or `0.0.0.0` for all interfaces. Kashif has no user accounts yet: put it behind your
reverse proxy with single sign-on, or restrict access with a firewall, before you do this. There are no default
credentials anywhere.
On Linux, ports published by Docker bypass UFW rules: restrict access in the `DOCKER-USER` chain or on the network instead.

## Data and privacy

- Kashif runs **entirely on your machine**. No telemetry, no update checks, no calls to online services while it
  runs. ATT&CK 16.1 and all other reference data are inside the image.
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
| [Contributing](docs/CONTRIBUTING.md) · [Security](docs/SECURITY.md) · [Changelog](docs/CHANGELOG.md) | |

## Credits and licence

Kashif is free software under the **GNU General Public License v3.0** ([LICENSE](LICENSE)). It builds on:

| | Licence |
|---|---|
| [MITRE ATT&CK®](https://attack.mitre.org/) 16.1 (Enterprise, ICS, Mobile) | [ATT&CK Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/) |
| [DeTT&CT](https://github.com/rabobank-cdc/DeTTECT) 2.0.0, analysis engine and Editor | GPL-3.0 |
| [ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator) 4.9.5 (Full edition) | Apache-2.0 |
| [SigmaHQ rules](https://github.com/SigmaHQ/sigma) | Detection Rule License (DRL) 1.1 |
| [CTID Sensor Mappings to ATT&CK](https://github.com/center-for-threat-informed-defense/sensor-mappings-to-attack) | Apache-2.0 |
| IBM Plex fonts | SIL Open Font License 1.1 |

MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation. Kashif is not affiliated with or
endorsed by MITRE, the DeTT&CT authors, SigmaHQ or the Center for Threat-Informed Defense. Full notices:
[NOTICE](NOTICE).

## Author

**Abdullah Alsuwayhiri** – Detection Engineering · Threat Hunting

[LinkedIn](https://www.linkedin.com/in/abdullah-alsuwayhiri/) · [GitHub](https://github.com/abdullah-alsuwayhiri)

If Kashif helps your team, a star or a note about how you use it is very welcome.
