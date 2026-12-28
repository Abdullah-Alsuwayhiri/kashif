# User guide

Kashif answers two questions:

- **Am I ready for a specific threat?** (Analyze → Threat assessment) – for the ATT&CK techniques a threat uses:
  can my logs see them, and do my rules detect them?
- **What can my logs see?** (Analyze → Coverage) – one set of log sources against all of ATT&CK Enterprise.

Both start from your **log sources**; a threat assessment also uses your **rules** if you have them. Every screen
says in one line what it does, and every score has a guide next to it (the **?** buttons). Every **?** works with a click, the keyboard and a touch
screen: a short one shows its text, a long one opens a window.

The examples below use the built-in sample, *Harbor & Pine Logistics* (fictional). Load it from Home with
**Try it with sample data**; remove it with **Remove sample data**.

**New here?** The pages that matter most explain themselves the first time you open them, with a picture and up to four points. Close the window at any
time; the **?** beside the title of the page opens it again. It closes with its buttons or Esc, not with a click beside it. Tick *Don't show again* and it stays closed on that page; the guides of the other pages still open.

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
- **Start from the products you have** (optional, on the same page): tick for example `WinEventLog:Sysmon` and the log
  sources it gives are ticked for you. Only products used on your platforms are offered. The list is ATT&CK's own;
  check the result, because a product gives a log only when that event is switched on in your set-up.
- **Starting quality**: 1 to 5 (Poor to Excellent) for everything you ticked, so the set can be used at once. Until you change the scores of a
  log source, it is marked "not reviewed" and its comment says so; if you agree with the score, clear the comment. The logs of a
  product start on the systems it runs on (Windows event logs on Windows systems; a network sensor on all systems that are not
  only in the cloud); a log source ticked by hand starts on all.
- **Change the quality of one product's log sources at once** (folded, on the page of a set): pick a product; the boxes start on the
  scores its log sources have now. Where they differ, a box says so, and leaves them alone until you choose a score.
- **Not reviewed**: every page that shows visibility says how many of its log sources still have their starting quality. The numbers
  are then what you *could* see if all of them are really collected.
- **Upload a file**: a DeTT&CT data-source file you already have, or one exported from Kashif. Kashif checks it
  and shows any problem before saving.
- **Edit**: each log source has a row; open it to set the products, the machine groups it is for, dates, and the
  **five data-quality scores** (device completeness, data field completeness, timeliness, consistency,
  retention) from 0 to 5. The texts under each score are DeTT&CT's official scoring table. 0 means "not known /
  not documented", not "bad".
- Every **Save** is a new version; **Details for power users** lists the versions, and **Restore** brings an earlier
  one back.

*Example:* in `sample-company-logs`, *Process Creation* comes from the EDR on workstations. Lower its scores and
save: the next assessment shows a lower visibility for the techniques that rely on it.

A set with no quality scores at all cannot be used yet: Kashif marks it "no quality scores yet" in every picker.

### Detection rules

Your own rules – SIEM, EDR, email gateway … – with the tool they run in, the ATT&CK techniques they detect, a
score from −1 to 5 and an optional note. They are used to **prefill** detection scores in an assessment.

Rules are kept in **rule sets**: named lists, for example one per customer or site. The first one is `my-rules`; if
one is enough for you, you never have to think about sets. An assessment uses **one** rule set. With several, step 3
asks which one.

- **Scores you set by hand stay with their rule set.** Pick another set and you see that set's own scores; pick the
  first one again and its scores are back. Nothing is deleted.
- **Duplicate** copies a set with its rules *and* the scores saved with it. After that the two are separate.
- **Rename** moves the scores along. **Delete** moves the set to the Trash together with the scores
  saved with it; restoring the set brings both back. A new set with the same name starts without the old scores.
- **To edit scores in the DeTT&CT Editor:** open the detection scores (link in step 3), download them, change them in the
  Editor and bring the file back on the same page. The download holds one score per day, the last one, because the Editor
  allows only one. The full history stays in Kashif, also after the file comes back.
- **To combine two sets:** duplicate one, download the other (Details for power users) and upload that file into the
  copy.

- **Which rule set?** The upload page asks first. Pick one of your sets, or *New rule set* and a name. Nothing is made or changed until you save.
 and every problem first; nothing is
  saved until you confirm. When some rows are wrong you have two choices: correct them in your file and upload it again, or press
  **Save the 11 correct rows and leave out 3**. The rows left out can be downloaded as Excel, with the reason in a column of its own.
  A rule that is in the file twice is a problem on both rows, and each names the other. An ID that ATT&CK replaced is named with the new
  one ("T1086 was replaced by T1059.001"); one button uses the new IDs, and nothing is changed without it. Download the example file from the upload page to see the columns
  (`name, tool, techniques, score, note, machine groups`; files with the older column names `system`, `where the rule runs` and
  `applies_to` still work).
- A **use-case checklist** from an earlier version of Kashif still uploads here: its marks become rules, and a mark you took away
  removes its rule (the preview shows this first).
- *Duplicate* and *Delete* are in the menu (⋯) at the end of a row; for a rule set also *Rename*.
 The names already used in the set are suggested; "siem" and "SIEM" are one name.
- *Machine groups* limits a rule to some of your machines: tick boxes of the machine groups in your log-source files.
  When two rules reach all your groups only together, step 3 fills in one score per group and shows DeTT&CT's average beside them.

*Example:* the row `Macro attachment from external sender, Email gateway, T1566.001, 2` makes every assessment
that includes T1566.001 Spearphishing Attachment start with detection 2 – Fair, "Based on: Email gateway: Macro
attachment from external sender".

**What it looks for** (optional): the rule's search or query, or a short note. Nobody remembers 400 rules; with this text beside the question you can
answer. In a file the column is `looks for` (`search` and `query` work too); in the workbook of the ways it is on the sheet *My rules*. It stays on
this computer: it is never in a report, a layer or a DeTT&CT file, and the copy of the rules inside a run leaves it out.

### Ways: which ways of a technique a rule detects

One technique can be carried out in several ways, and a rule usually detects some of them. **A rule states the ways it detects.**

**The easy way: one question at a time.** After you save or upload rules, the page *Detection rules* names one next step:
*Which attacks do your rules really catch?* Press *Continue*.

*How do you want to work?* **Start with one threat** asks only about the rules for that threat, so you see a result much sooner. **Go through all my rules**
asks about every technique. Answers are the same in both, so you can switch at any time.

- **Yes or no first.** About half of all techniques have one known way. They come together, up to eight on a screen.
- **Then one rule and one technique at a time.** MITRE's list sometimes describes one attack twice. So the first question can be *Are these
  the same attack?* Kashif says how many steps are similar and marks what differs. Choose *Different* when a rule could catch one and miss the
  other, or when you are not sure: they then stay two ways.
- **Which ones does your rule catch?** Your rule is the headline, and the ways are a list. Tick what would really raise an alert; catching one of
  the steps of a way is enough. Not sure? Leave it empty: it shows as a gap.
- **Closest to your rule** is the step that fits the words of your rule best. *shared* means that other ways have this step too, so catching it
  does not prove this way: creating a task is also the first step of hiding one. When no step stands out, all are shown the same.
- **Several rules on one technique** are asked one after the other. The rules are listed at the top, and each way says which rule catches it.
- **Hint** means that your rule has a rare word that is also in this way, for example "schtasks". Kashif shows the word and chooses nothing.
  *Compare with the search of your rule* looks at a whole search; it is not saved there.
- *Details* has all steps, a public rule for this way, and the other answers (it cannot happen here, it is the same as another way, another
  rule catches it).
- **A new rule** on a technique you answered before is asked about on its own. The same happens when the name of a rule changes to say something else, or it
  runs on more machine groups. Your earlier answers stay.
- **The count at the top** is of saved answers. Every screen is saved on its own, and *Undo* takes the last one back.
- To change an answer later: in step 3 of an assessment, press *Change* under *Which ways are covered?*. You come back to the same row.
 You can stop at any time; *Continue* goes on where you stopped.
- Keys: 1 to 9 tick a way, Y and N answer, Enter saves, S skips, U takes the last answer back.

From step 3 of an assessment, *Answer now* asks only about the techniques of that threat. For the ones without a rule you say *I have no rule*, or
you pick a rule that you forgot to tag: the technique is added to it. Then you are back at step 3.

**In the rule's form** (*Add one rule*, *Edit*): as soon as you type a technique, its known ways are listed under it. Tick the ones
the rule really detects. *What happens* shows the steps of a way and where it leaves traces. *Another way that is not listed* adds one of
your own. Saving the rule saves its ways. The rules table then shows, for example, "2 ways · T1059.001: 3 of 4 covered": first what
this rule detects, then what all your rules detect together. The second part is a link to the technique on the Ways page. "Which ways?"
opens the question for that technique. MITRE lists no ways for four techniques (T1070.001, T1070.002, T1656, T1672): the table says so, and they never count as unfinished.

**In a rules file:** the optional column `ways` holds the names of the ways, separated by `;`. If two techniques of the rule have a way
of the same name, write `T1059.001: name`. A filled cell is the whole list of ways for that rule; an
empty cell leaves the ways of the rule as they are.

**For many rules at once:** *Detection rules → All ways in one table*. It opens on the techniques you have rules for. *Show* and *Threat*
switch to the techniques of an assessment or a threat scenario. For each way:

- **Your rules tagged with the technique but on no way yet** are offered beside each way: one press on "+ the rule" puts it there.
- **Rules that detect it**: click the field, search, and pick one or more. A name you do not have yet can be added as a new rule.
  A way with several rules counts once. A way without a rule is "No rule".
- **This cannot happen here**: leaves a way out of the count, for example a cloud way when you have no cloud.
- **This is a repeat of another way**: MITRE's ways overlap. You say which way it repeats and see both texts side by side first. Ask yourself: could a rule
  detect one and miss the other? If yes, or if you are not sure, keep both. If no, count them as one, and keep the one that covers more. If the
  way has a rule, Kashif offers to move it to the way that is counted. Kashif marks pairs whose names or texts are much alike; that is a hint only.
  At least one way of a technique must stay counted. *Count it again* takes either choice back.

As soon as you choose something for one way, the technique counts as reviewed, and its other ways without a rule are "No rule".
If you have no rule for any of them, tick *Reviewed*. Techniques you do not touch stay "not reviewed".

*Example:* PowerShell (T1059.001) has 4 ways. Two have a rule, and "PowerShell execution" is marked as a repeat of another way. Results and
reports show "2 of 3 ways; 1 counted as a repeat", and list the covered ways with their rules, the open one, and the one not counted.

- **The count does not change the detection score**, and the two can disagree. The score says how good your detection is; the count
  says how many known ways have a rule.
- **A rule for some machines only** covers a way *partly*: "1 of 5 ways; 1 more on some machines only". It is not counted as covered,
  and the machine groups are named. When the rules of a way together reach every group with the technique's platform, the way is
  covered. A way that can only happen on certain groups, for example domain controllers, can say so: open *This way can only happen on
  these machine groups* under it and tick them. A rule for all of those then covers it fully.
- **A rule with score 0** (logged only, no alert) does not cover a way.
- **The count is a guide.** The list is MITRE's (Summiting the Pyramid) and was written with the help of a language model. Some ways
  overlap, some may be missing. Kashif merges two pairs that differ only in spelling: "Space after Filename" (T1036.006) and
  "Patch ETW Functions In-Memory" (T1562.006). The names of the logs are MITRE's for ATT&CK 19; a few differ from the log sources of
  ATT&CK 18.1 that you see elsewhere in Kashif.
- **Excel:** *Download this list as Excel*, fill in the yellow columns ("my rules", several separated by `;`, "not counted" and "repeats this way"), and
  upload it under *Upload a list*. You see what changes before anything is saved. Rows that are not in the file stay as they are.
- **A new rule set** can start with the ways that cannot happen in your environment from another one: choose it beside the name.

## Threat assessment (Analyze → Threat assessment)

Four steps; you can leave at any time and continue from Home → Recent work.

### Step 1 – Threat

Choose how to describe the threat:

| Choice | When |
|---|---|
| **Read a threat report** | You have a threat-intel report (PDF, text, HTML), a Navigator layer, a STIX bundle, an Attack Flow file or a MISP event. |
| **Pick from ATT&CK** | A threat report or your sector names known groups or campaigns (for example TA505, OilRig). Search and tick one or more. |
| **Use a saved threat** | You repeat an assessment, for example every quarter. |
| **Upload a DeTT&CT threat file (YAML)** | Someone sent you the threat as a DeTT&CT group file. |
| **Build from techniques** | You know the techniques, for example from an incident. Search and tick them, give the scenario a name. |

*Example:* Pick from ATT&CK → type `TA505` → tick **TA505 (G0092)** → **Next: my logs**.

**Read a threat report**: Kashif finds the technique IDs (like T1566.001) and shows them on a page of their own, each with the
whole sentence it stands in and the ID marked. An ID is **not ticked** when its sentence has a "not" or the like, or when it stands under a
heading such as appendix, detections or mitigations: it says "Check this one" and why, and you decide. IDs it does not use are listed with the reason. The name of the threat starts as the file name; change it there,
and the assessment, its matrices and its report use your name. Old IDs are
replaced with ATT&CK's own replacement. With several reports, techniques named by more of them rank higher. A report
that describes an attack without IDs has to be mapped by a person: use **Build from techniques** for it.

### Step 2 – My logs

Pick one set of log sources and press **Next: see what my logs can see**. Kashif runs DeTT&CT and shows, for each
technique of the threat, the **visibility** (0 None – 4 Excellent), the log sources that see it, and the log
sources that **would also** help.

*Example:* "Your log sources sample-company-logs let you see 30 of 30 attack techniques of this threat."
*T1583.001 Domains* shows 0 – None: the attacker registers a domain outside your network, so none of your logs record it.

The first analysis after an install loads ATT&CK once and takes longer; after that it takes seconds. The waiting
screen shows the real steps and the elapsed time; you can leave the page.

### Step 3 – My detection

One row per technique: its visibility, a **detection** score (−1 None, 0 Forensics/context, 1 Basic … 5
Excellent), **Based on** (which rules) and a note. Scores from your rules are already filled in and marked; change
anything that is not right. The **?** beside *Detection* explains every value, with an example and the official text.

You can also change a **visibility** score here, for example when logs are kept too short to be useful. A change
needs a reason, and the reason is kept and shown in the results and the report.

*Example:* set *T1566.001* visibility from 3 to 1 with the reason "gateway logs kept 7 days only", then
**Save and see results**.

### Step 4 – Results

- **Cards**: average visibility, average detection, ways with a rule, and what is visible but not detected.
- Three ATT&CK-style **matrices**: the threat, visibility and detection. Colour = score (legend next to each). A detection cell also
  shows the ways: "2 · Fair · 2 of 6".
- The technique table, with the reasons for manual changes.
- **What to do next**: for example techniques you can see but have no rule for (quick wins), and techniques you
  cannot see (log sources to add).
- **Several machine groups:** the score is DeTT&CT's (the rounded average of the groups), with each group beside it: "2 (workstations 3,
  servers 1)". A group without log sources is named: it is not included in the number.
- **Not counted:** techniques that can only happen on machines you have not registered are left out of the averages, and a line says so.
- **A rule for some machines only** is said as such ("a rule exists for workstations only"), not as "no rule". The detection score
  does not count it. A rule whose machine groups include every group of your log sources with the technique's platform misses no
  machine: it counts fully, for the ways and for the score.
- **Where a score came from** stands under it: from the highest-scored rule, or set by hand.
- A technique with several tactics is shown under each of them, as in the ATT&CK Navigator. In the averages it counts once.
- **Open ways** are known ways without a rule: "T1053.005: 4 ways open", with a link to the Ways page of this threat. A technique
  without any rule is named only under "data but no rule".
- **Techniques whose ways you have not reviewed** are named, with a link. Beside the report button one line says what is not reviewed
  yet (ways, log sources). You can make the report anyway.
- **"Based on 14 log sources, none of them reviewed yet"** counts the log sources that see the techniques of this threat, not your whole file.
- **See Sigma rules for exactly these** opens the SigmaHQ rules for the gaps.
- **Create report →**.

**My assessments** (*Results & tools*) lists every assessment, finished ones first, with its results and its report.

If you change the log sources or rules later, the results say they are out of date: press **Update the results**.

## Coverage (Analyze → Coverage)

Pick a set of log sources (and optionally one system); Kashif checks it against every technique of ATT&CK
Enterprise 18.1 and shows a full-width matrix, how many techniques you can see, and the blind spots.

*Example:* check `sample-company-logs` for *workstations* only to see what an incident on a laptop would leave in
your logs. **Next: am I ready for a specific threat?** takes you to the threat assessment with the same log sources.

## Reports (Results & tools → Reports)

A report is made from one threat assessment. The editor has the text on the left and a **live preview** on the
right. Text marked "generated" was written by Kashif from your data only (no AI); change anything. Numbers,
matrices and tables always come from the assessment and cannot be typed over.

- **Detection in the report**: a short table for everybody (technique, detection, rule, ways covered), with a link to the appendix
  *Detection details for the technical team* at the end. The appendix has the score with its number, every way and the scale.
- **Save report** keeps a new version.
- **Export HTML**, **Export PDF** (Full edition: made on the server) or **PDF (print page)** (Lite: the browser's
  "Save as PDF"). Matrices are laid out for A4.
- Settings → Reports: an optional "Made with Kashif" line in the report footer (off by default).

## Sigma suggestions (Results & tools → Sigma suggestions)

Public rules (Sigma, Splunk; tick which) grouped by ATT&CK technique, as ideas for the rules you are missing. They are not counted
anywhere, and nothing is switched on here. *Show, and tick these sources from now on* keeps your choice of sources.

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

**A file that cannot be read** (from a broken backup, or changed by hand) stops nothing: its list names it with the reason. *Download* gives you the
file to correct, *Delete* moves it to the Trash.

Every list has **Rename**, **Duplicate** and **Delete**.

- Rename keeps old links working: runs, reports and bookmarks open the new name.
- Delete moves the item to the **Trash** (Settings → Trash) and shows what still uses it. From the Trash you can
  restore it or delete it permanently.
- Log sources and rule sets take the detection scores saved with them to the Trash. Restoring brings both back; a new
  item with the same name starts without old scores.

## Settings

Theme (light/dark), the running edition and what it includes, report options, the Trash,
and **Reference data**: the versions of ATT&CK, DeTT&CT, SigmaHQ, Splunk and the CTID mappings with their checksums, and the
plugins in use. Plugins are installed by the administrator on the machine: [PLUGINS.md](PLUGINS.md).
