# User guide

Kashif answers two questions:

- **Am I ready for a specific threat?** (Analyze → Threat assessment) – for the ATT&CK techniques a threat uses:
  can my logs see them, and do my rules detect them?
- **What can my logs see?** (Analyze → Coverage) – one set of log sources against all of ATT&CK Enterprise.

Both start from your **log sources**; a threat assessment also uses your **rules** if you have them. Every screen
says in one line what it does, and every score has a guide next to it (the **?** buttons).

The examples below use the built-in sample, *Harbor & Pine Logistics* (fictional). Load it from Home with
**Try it with sample data**; remove it with **Remove sample data**.

---

## Home

Home shows the goals as cards, a setup checklist while something is missing (log sources, rules), the state of
your environment (log-source sets ready / not scored yet, rules) and your recent work, so you can reopen any
assessment in one click.

*Example:* on a fresh install the threat and coverage cards say "Needs log sources first" until you add log
sources or load the sample.

## My environment

### Log sources

A **set of log sources** describes which logs you collect, for which groups of machines ("systems", for example
*workstations* and *servers*), from which products, and how good the data is. It is stored in DeTT&CT's
data-source format.

- **Start from scratch**: name the set, add your systems (each with its platforms, for example Windows), then tick
  the log sources you collect. The names are the official ATT&CK data sources (for example *Process Creation*,
  *Network Traffic Flow*); they are grouped by theme so you do not need to know them by heart.
- **Upload a file**: a DeTT&CT data-source file you already have, or one exported from Kashif. Kashif checks it
  and shows any problem before saving.
- **Edit**: each log source has a row; open it to set the products, the systems it applies to, dates, and the
  **five data-quality scores** (device completeness, data field completeness, timeliness, consistency,
  retention) from 0 to 5. The texts under each score are DeTT&CT's official scoring table. 0 means "not known /
  not documented", not "bad".
- Every **Save** is a new version; **Details for power users** lists the versions, and **Restore** brings an earlier
  one back.

*Example:* in `sample-company-logs`, *Process Creation* comes from the EDR on workstations. Lower its scores and
save: the next assessment shows a lower visibility for the techniques that rely on it.

A set with no quality scores at all cannot be used yet: Kashif marks it "no quality scores yet" in every picker.

### Detection rules (My rules)

Your own rules – SIEM, EDR, email gateway … – with the system they run in, the ATT&CK techniques they detect, a
score from −1 to 5 and an optional note. They are used to **prefill** detection scores in every assessment.

- **Add one rule**, or **Upload a list (Excel or CSV)**: you see every row and every problem first; nothing is
  saved until you confirm. Download the example file from the upload page to see the columns
  (`name, system, techniques, score, note, applies_to`).
- *Applies to* limits a rule to some of your systems (for example only servers).

*Example:* the row `Macro attachment from external sender, Email gateway, T1566.001, 2` makes every assessment
that includes T1566.001 Spearphishing Attachment start with detection 2 – Fair, "Based on: Email gateway: Macro
attachment from external sender".

## Threat assessment (Analyze → Threat assessment)

Four steps; you can leave at any time and continue from Home → Recent work.

### Step 1 – Threat

Choose how to describe the threat:

| Choice | When |
|---|---|
| **Pick from ATT&CK** | A threat report or your sector names known groups or campaigns (for example TA505, OilRig). Search and tick one or more. |
| **Use a saved threat** | You repeat an assessment, for example every quarter. |
| **Upload a file** | Someone sent you the threat as a DeTT&CT group file. |
| **Build from techniques** | You know the techniques, for example from an incident. Search and tick them, give the scenario a name. |

*Example:* Pick from ATT&CK → type `TA505` → tick **TA505 (G0092)** → **Next: my logs**.

### Step 2 – My logs

Pick one set of log sources and press **Next: see what my logs can see**. Kashif runs DeTT&CT and shows, for each
technique of the threat, the **visibility** (0 None – 4 Excellent), the log sources that see it, and the log
sources that **would also** help.

*Example:* "Your log sources sample-company-logs let you see 25 of 34 attack techniques of this threat."
*T1078.002 Domain Accounts* shows 0 – None and "Would also need: Logon Session Creation, …".

The first analysis after an install loads ATT&CK once and takes longer; after that it takes seconds. The waiting
screen shows the real steps and the elapsed time; you can leave the page.

### Step 3 – My detection

One row per technique: its visibility, a **detection** score (−1 None, 0 Forensics/context, 1 Basic … 5
Excellent), **Based on** (which rules) and a note. Scores from your rules are already filled in and marked; change
anything that is not right. **How do I choose a detection score?** explains every value.

You can also change a **visibility** score here, for example when logs are kept too short to be useful. A change
needs a reason, and the reason is kept and shown in the results and the report.

*Example:* set *T1566.001* visibility from 3 to 1 with the reason "gateway logs kept 7 days only", then
**Save and see results**.

### Step 4 – Results

- A **plain summary** of what you can see and detect.
- Three ATT&CK-style **matrices**: visibility, detection, and both together. Colour = score (legend next to each).
- The technique table, with the reasons for manual changes.
- **What to do next**: for example techniques you can see but have no rule for (quick wins), and techniques you
  cannot see (log sources to add).
- **See Sigma rules for exactly these** opens the SigmaHQ rules for the gaps.
- **Create report →**.

If you change the log sources or rules later, the results say they are out of date: press **Update the results**.

## Coverage (Analyze → Coverage)

Pick a set of log sources (and optionally one system); Kashif checks it against every technique of ATT&CK
Enterprise 16.1 and shows a full-width matrix, how many techniques you can see, and the blind spots.

*Example:* check `sample-company-logs` for *workstations* only to see what an incident on a laptop would leave in
your logs. **Next: am I ready for a specific threat?** takes you to the threat assessment with the same log sources.

## Reports (Results & tools → Reports)

A report is made from one threat assessment. The editor has the text on the left and a **live preview** on the
right. Text marked "generated" was written by Kashif from your data only (no AI); change anything. Numbers,
matrices and tables always come from the assessment and cannot be typed over.

- **Save report** keeps a new version.
- **Export HTML**, **Export PDF** (Full edition: made on the server) or **PDF (print page)** (Lite: the browser's
  "Save as PDF"). Matrices are laid out for A4.
- Settings → Reports: an optional "Made with Kashif" line in the report footer (off by default).

## Sigma suggestions (Results & tools → Sigma suggestions)

Public SigmaHQ rules grouped by ATT&CK technique, as ideas for the rules you are missing. Each rule shows its
title and SigmaHQ ID. Nothing is switched on or saved here.

## Expert tools

For people who already work with DeTT&CT and the ATT&CK Navigator.

- **Threat scenarios**: every threat used in an assessment, as DeTT&CT group files; build, upload, download.
- **Detection scores**: the DeTT&CT technique files behind the assessments (visibility and detection per
  technique, with history).
- **Runs**: every analysis with its inputs, the exact DeTT&CT commands and the outputs. Tick two runs and
  **Compare the two ticked runs** to see what changed.
- **Export layer (JSON)**: download any result as an ATT&CK Navigator layer.
- Full edition: **Open in Navigator** and **Open the log-source editor** (DeTT&CT Editor).

## Rename, duplicate, delete, Trash

Every list has **Rename**, **Duplicate** and **Delete**.

- Rename keeps old links working: runs, reports and bookmarks open the new name.
- Delete moves the item to the **Trash** (Settings → Trash) and shows what still uses it. From the Trash you can
  restore it or delete it permanently.

## Settings

Theme (light/dark), the running edition and what it includes, report options, the Trash,
and **Reference data**: the versions of ATT&CK, DeTT&CT, SigmaHQ and the CTID mappings with their checksums.
