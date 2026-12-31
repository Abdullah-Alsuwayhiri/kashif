# Changelog

All notable changes to Kashif are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/).

## [1.2.1] – 2026-12-31

The short version is in the [release notes](release-notes-1.2.1.md).

### Fixed

- **Machine groups in a file of rules were cut at spaces.** "linux servers" became "linux" and "servers" without a warning, and the rule counted for the wrong machines. A name is now never cut
  at a space. This was in every version since 1.0.0.
- A log-source file with an empty list `systems` showed "Traceback (most recent call last)". It now says that the file has no machine groups.

### New

- **Template for rules**, in place of the example files: a column for every machine group of the log sources, lists for *yes* and for the score, and a sheet with help. The old addresses
  `/rules/example.xlsx` and `/rules/example.csv` give the template.
- **The check page asks** when a file names a machine group that no log source has, or when a row of the template has nothing marked. Nothing is saved before the answer.
- **Rules** says how many saved rules have a machine group that is not in any log sources, and shows them. It changes nothing by itself.

## [1.2.0] – 2026-12-30

The short version is in the [release notes](release-notes-1.2.0.md).

A new design and a new language. The data, the files of DeTT&CT and every score stay as they were, and every address of 1.1.0 still opens its page.

### Where things are now

| In 1.1.0 | Now |
|---|---|
| Home with cards | **Map**: every technique as one square, with the next steps under it |
| My environment → Log sources | **Log sources** |
| My environment → Detection rules | **Rules** |
| Detection rules → Continue | **Rules** → *Review*, or the tab *Not reviewed* |
| Analyze → Threat assessment | **Assessments** → *New assessment* |
| Analyze → Coverage | **Map** → *Show as table* |
| Results & tools → My assessments | **Assessments** |
| Results & tools → Reports | **Reports** |
| Results & tools → Sigma suggestions | **Rules** → *Published rules* |
| Expert tools → Threat scenarios | **Threats** |
| Expert tools → Detection scores | **More** → *Score files* |
| Expert tools → Runs, Export layer, Navigator, Editor | **More** |
| Settings, Trash | **More** → *Settings*, *Deleted items* |
| The three matrices of a result | In the report, and on the page of the run |
| The guide that opened by itself | **? Explain this page**, on every page |
| The **U** key in the questions (take back) | The button *Undo*. **U** now means *Not my rule* |

### New

- **Map** for all machine groups. It has a search, works with the keyboard, and has a table with the same numbers.
- **One set of words** on every page and in every report: *Visible, Weak visibility, Not visible, Some machines only, With a rule, Rule on some machines, Visible, no rule, Records only,
  Rule without score, Rule without logs*. The same label has the same number on the Map, in a result and in the reports.
- **Outdated**: when logs, rules, ways or scores changed after a calculation, the page says so. Opening a page never starts a calculation.
- **New log sources** starts with the machines and the products. The page of a set is one table; the fields of a log open in its row.
- **Log sources by Excel or CSV.** The template has short steps, an example and the usual source of each log, for example "Windows 4688, Sysmon 1". The sources are from ATT&CK, the CTID sensor mappings and the documentation of Microsoft. New, changed and wrong rows are shown
  before anything is saved. A log that nobody reviewed stays *Not reviewed* until all five scores of its row are filled in.
- **Not my rule** puts a question aside for the owner of the rule. These questions go out as Excel and come back with the answers.
- **Every way needs an answer** before a question is saved; *No to the rest* fills in the others.
- **Undo** after a change, instead of a question before it.
- **The step Rules** of an assessment shows one technique at a time, with keys for the scores. *Hide* takes out what is complete.
- **Result**: all machine groups, one, or a comparison, and at most three next steps.
- **Two reports without a threat**, under **Reports → New report**:
  - **Environment**: up to ten priorities with the visibility of each machine group, logs to add, and lists that together have every technique. All techniques as CSV.
  - **Data check**: rules, scores and logs that do not fit together, each with a link to its page.
- **Plugins that write a report**, as programs of their own, with limits. *Settings* decides which ones run and what each may read. Plugins from somebody else are off at first, and a change of their files ends the
  approval. Kashif writes every score in a report, never the plugin. This protects against mistakes, not against a plugin that was written to do harm ([what was tried](SECURITY.md)). The interface is
  **experimental** and may change in any release: [PLUGIN_INTERFACE.md](PLUGIN_INTERFACE.md), [PLUGIN_DATA.md](PLUGIN_DATA.md). `python -m kashif.plugin_check <folder>` tries a plugin without Kashif running.
  Rule sources (`KASHIF_PLUGINS`) work as before.
- **Published rules** in the table of the map, for *Visible, no rule*. They are ideas: no number counts them.
- **Every page fits a phone.**

### Changed

- **All texts are short**: names, numbers and buttons. Explanations are behind **? Explain this page** and the small **?**.
- **The report of an assessment shows the visibility of the best machine group**, as the map and the result do. The number of DeTT&CT for all machine groups together is a column of the appendix, *All machines together*. The
  averages still use it, so they are the same as in 1.1.0. *-1* is printed as "None".
- **Page 1 of that report** has the figures, the decision and the next steps, with the names of the techniques and their published rules. The three matrices stand at its end.
- **With a rule** counts a technique when a rule with a score of 1 or more runs on at least one machine group that has a log for it. 1.1.0 needed a score for all machine groups together.
- **Rule without logs** has one meaning everywhere: on at least one machine group where the rule runs, no log shows the technique.
- When a machine group has no log for a technique, the map shows no number for all groups together, but each group.
- **100% means all, and 0% means none.** 471 of 472 is 99.8%; 1.1.0 rounded it to 100%. The calculation is the same.
- **Logs to add** counts the techniques that are not visible, as the map does. With several machine groups a number can be smaller than in 1.1.0.
- *Mark all as reviewed* asks first.
- **New colours**, light and dark. The first visit follows the setting of the system. Print is always on white.
- A product has one name on every page, for example *Windows Security log*, with the name in the file beside it. The files did not change.
- The head of a long table stays in sight.
- The first page after a start waits for the work that is already running, and does not do it a second time.
- The font of the pages is Schibsted Grotesk. It replaces IBM Plex Sans. Nothing is loaded from the internet.

## [1.1.0] – 2026-12-29

The short version is in the [release notes](release-notes-1.1.0.md).

**Version 1.0.0 can show the results of another assessment, without an error.** It is fixed here; see
[the note](known-issue-1.0.0.md) for how to find old results that may be wrong.

### Your rules, the questions and the report

- **Visibility of 41 network techniques could be one point too low.** The data Kashif loads at its start lacked "Network Traffic
  Content" for them. Every technique now has the visibility plain DeTT&CT gives it, and a test compares all 691. Visibility that an
  older version made is calculated again when you open its assessment; your own scores are kept. Older results and reports say that
  their numbers may be too low.
- **A rule nobody asked you about is no longer called "catches none of the ways".** Kashif now remembers which rules you answered for. A
  new rule on an answered technique, and a rule whose name or machine groups changed in a way that matters, is asked about on its own;
  the earlier answers stay. Results and reports say "First answer which of the ways this rule catches" and never advise to build it.
  *After the update* a rule you once answered "none of these" for is asked about one more time, because older files did not record it.
- **The step closest to your rule comes first** on the question page, then the other steps, short. A step that other ways have too is
  marked as shared: catching it does not prove the way. When no step stands out, all are shown equally.
- **One question at a time.** "Are these the same attack?" comes first and alone. Then your rule is the headline, with a clean list of ways.
  Several rules on one technique are several questions, and each box names its rule. Techniques of a threat without a rule: "I have no
  rule" or "I have one: pick it". When nothing is left, you are back at step 3.
- Steps of two ways are "similar", not "matching", and the words that differ are marked. "Remote Service Creation" and "Remote Windows Service
  Creation" are now suggested as a possible repeat (their names were compared as a whole, and "Windows" made them too different).
- The count at the top is of saved answers only, on every page. "All your rules for Paper Fox are answered" names what it is about.
- **Two rules that reach every machine group only together now count.** One rule for workstations (4) and one for servers (2) made "covered"
  stand beside "no detection". Now each group gets its own entry with its best score, DeTT&CT makes its average (3), and the score of each
  group stands beside it. When a group is still missed the score stays "none", because DeTT&CT's average would leave the gap out. A score
  you set by hand is never replaced: step 3 offers "Use one score per machine group".
- **One file that cannot be read no longer stops any page.** It is listed as "cannot be read", with the reason, *Download* and *Delete*;
  every other file works as before. This also holds for the small files Kashif keeps for itself: a damaged one reads as empty, and it is
  kept beside the new one, never written over.
- The report reader treats a line that starts with appendix, annex, mitigations or detection ideas like a heading, also when its technique
  IDs are on the same line: they are shown as "Check this one" and not ticked.
- **What a rule looks for.** The upload, the rule form and the workbook of the ways have one more, optional field: the rule's search or query, or a
  short note. Kashif shows it beside the question and uses it for the hints and the closest step; it ticks nothing. A column called `search` or `query`
  works too. Files without it stay valid, and uploading one keeps the texts you have. It is your detection logic, so it is never in a report, a layer,
  a DeTT&CT file, a run, a message or the app log.
- **Finding the way.** The upload page starts with *Which rule set do they go into?*, with "New rule set" in the list; the new set is made only when you save.
  *Continue* asks how you want to work: *Start with one threat* (recommended, only the rules for that threat) or *Go through all my rules*. In step 3,
  *Change* beside "Which ways are covered?" opens the questions of that technique and brings you back to its row.
- **The look.** In the dark theme cards, their borders and the buttons stand out from the page. *Details* of a yes-or-no question uses the whole width, so there is no
  empty box under the buttons. In the rules list each row has *Edit* and a small menu (⋯) with the rest. Paths with a space, such as
  `HKLM\Software\Microsoft\Windows NT\...`, are one piece in the code font. Esc closes a menu.
- **A guide the first time a page opens.** A small window shows a picture of the page with an example, says what the page is for, and explains at most
  four points, one at a time. The **?** beside the title opens it again. Pages: *Set up my log sources*, *Detection rules*, the questions, *My detection*.
  It works with the keyboard and a screen reader, does not move when the system asks for less motion, and loads nothing from the internet.
- **Show a public rule like yours.** The examples are chosen by what your rule says (its name, note and search) and the step it looks for. If none is
  close enough, none is shown. They were chosen by one word of the way. The public rules are read at start-up, so the first opening does not wait for them.
- **Help with the two scores.** The **?** beside *Visibility* and *Detection*, wherever they are chosen by hand, opens a small guide to the levels, with
  the names of DeTT&CT.
- **Every ? works the same way**: with a click, the keyboard and a touch screen. A short one shows its text, a long one opens its window. The **?** beside
  *Detection score* in the rules list opens the same window. It now also holds the examples of the older *How do I choose a detection score?*, which is gone.
  The guide of the log sources can be opened from the list and from a set, too.
- **No page waits for a slow name server.** Kashif asks whether the containers of the Full edition are there. On a network whose name server does not answer,
  a Lite page could wait 10 seconds or much longer. The check now runs in the background, and the compose file keeps these names on this machine.
- **Moving a rule to another technique** says first that its saved answers will be cleared, and *Undo* brings them back.
- **Rows of an upload that were not saved** are removed after 24 hours, with their link. Before, they stayed in the data folder.
- The list of log sources says how many were reviewed, not only how many have a score.
- **The report has a simple detection table**: technique, detection, rule ("No rule") and ways covered ("2 of 6", or "Not checked yet"). Everything the table
  had before is in the appendix *Detection details for the technical team*. No number changed.
- **Report.** A line says what a way is. The table of groups is left out when it has only names in it.
- The sample rule list has the present column names (`tool`, `machine groups`). Lists with the older names are still read.
- **The PDF service.** A report is sent only to an address on this machine or in its private network. A proxy from the environment and a redirect are not
  followed. Tests check that no page loads anything from outside.
- **Saving the scores is faster.** DeTT&CT read the same file four times in every command; now it is read once per command, with the same output. The
  waiting page looks every second, and the button says that it is saving.

### The rules area, one question at a time

- **Guided review.** *Detection rules* names one next step. Techniques with one known way are yes-or-no questions, up to eight on a
  screen; the others come one by one, with what each way looks like in the log. Every screen can be taken back with *Undo*, and it works with the keyboard and without scripts.
- **Possible repeats come with a reason** ("3 of 4 steps are similar") and only the steps that differ. Nothing is counted as one until you say so.
- **Hints**: a way that shares a rare word with your rule's name or its search, with the word shown. A hint never chooses anything.
- The rules list has a search and shows long lists in parts; the upload page starts with the file; the rule form finds a technique by
  its name; step 3 shows the scores first and the explanations on request, and *Answer now* leads to the review and back.
- The old table with all ways, and Excel, stay as they were.

### Correct numbers, safe saving, large files and security

**Numbers.** They are DeTT&CT's, and what they leave out stands beside them.
- With several machine groups a technique has the score DeTT&CT gives it (the rounded average), where Kashif took the highest. The
  score of each group stands beside it: "2 (workstations 3, servers 1)". Coverage too. Old results keep their numbers and say so.
- A rule for some machine groups covers a way **partly**, with the groups named, and is no longer reported as "no rule". For each
  way you can say on which machine groups it can happen at all. A rule with score 0 covers no way: "logged only, no alert".
  A rule whose groups include every group of the log sources with the technique's platform misses no machine and counts fully, for
  the ways and for the detection score.
- A machine group without log sources is named beside the number that leaves it out. Techniques for machines you have not registered
  are left out of the averages, with a line that says how many.
- A technique is shown and counted under each of its tactics; totals count it once.
- The report reader shows the whole sentence with the ID marked. An ID in a sentence with a "not", or under a heading such as appendix,
  detections or mitigations, is not ticked: "Check this one".
- `assessment.json` has a schema number, and its fields are described in [ASSESSMENT_JSON.md](ASSESSMENT_JSON.md).

**Saving.** One change of the data folder at a time, also between two processes: two saves at the same moment no longer lose one of
them. Scores typed on an old page are put on the newest file. A run that a stop or restart cut off is marked "interrupted", with a
"Run again" button.

**Large, damaged and hostile files.** Pages of any practical size can be saved (they stopped at 1,000 fields). Uploads stop at their
limit while they come in. YAML that unfolds without end, damaged or oversized Excel files and PDFs that never finish are refused with
the reason and the limit; a PDF is read in a process of its own (pypdf 7.4.2). Slow work no longer stops the other pages. Names of
machine groups that look alike are a warning, not a stop. Errors are pages with a way back: a plugin that fails is named, damaged
reference data is said with the way to restore it. A report says when its assessment was run again after it.

**Security.** Security headers on every answer; the Navigator may read the layers of a run and nothing else; git in the data folder runs
no hooks and no programs named in the folder's settings; the ATT&CK cache is outside the data folder; a change from another site is
refused also without an origin. See [SECURITY.md](SECURITY.md). The first start after the update loads ATT&CK into the new cache.

**Words.** "Machine group" and "Tool" are the only names for these two things; the example file has the columns `tool` and `machine
groups`, and files with the older names (`system`, `where the rule runs`, `applies_to`) are read as before. `commands.sh` of a run can be
run as it is.

### Changed: new log sources start filled
- **The new-log-sources page asks for one starting quality** (1 to 5 on DeTT&CT's scale, with its names; 1 is preselected). Every log source
  you tick starts switched on with it, so the file is useful from the first minute. Its comment says "Starting quality 1, not
  reviewed yet." until you change the scores, the lists say how many are not reviewed, and scoring by product still takes them.
- **"Applies to" starts as the systems the product runs on**, not "all": Windows event logs on the Windows systems, auditd on the
  Linux systems, a network sensor (`NSM:`) on every system that is not only in the cloud. So Windows logs no longer raise the
  visibility of a Linux system. A log source ticked by hand still starts on "all". Existing files are not changed.

### Fixed: "Error 500" while a run is working
- The page that waits for a run could fail with "Error 500" when a temporary file of the run went away while the page was being made. It
  was rare, and in 1.0.0 too; the run itself was not affected.

### Added: detection by ways
- **One technique can be carried out in several ways, and a rule states the ways it detects.** In *Add a rule* and *Edit*, the known
  ways of every typed technique are listed with tick boxes: "Which ways does this rule detect?". "What happens" shows the steps of a
  way and where it leaves traces. Saving the rule saves its ways. A rules file can have a column `ways` for the same.
- **The rules table has a column "Ways"** ("2 ways · T1059.001: 3 of 4 covered": this rule, then all rules, as a link), and marks a rule whose ways were not chosen yet.
- **Several rules can detect one way.** It counts as covered once; pages and reports name all its rules.
- **A way can be left out of the count, with a reason:** "This cannot happen here", or "This is a repeat of another way",
  which names the way it repeats after both texts were compared. Reports list the two apart. MITRE's list itself is never edited.
- ***Detection rules → Ways and my rules*** is the overview, and the place to fill in many at once: rules are added as tags, a new name
  adds a rule. It opens on the techniques you have rules for, and can show only the techniques of an assessment or scenario. The
  same list can be downloaded as Excel, filled in and uploaded.
- **The count, for example "2 of 4 ways have a rule", and one sentence that names the ways** are shown beside the detection score in
  step 3, the results, the run, the report and the comparison of runs. The score, the averages and every DeTT&CT file stay as they
  are. Techniques that are detected but not in every way are a new line, "partly covered", under the gaps.
- The count belongs to the run: an old report keeps what was true then, and runs without ways look as before.
- A new rule set can copy the ways that cannot happen in your environment from another one.
- The rule set `my-rules` stays in the list of rule sets while it is empty.
- **Uploading rules:** the correct rows can be saved without the wrong ones, which come back as Excel with the reasons; a rule that is in the
  file twice is marked on every row; a replaced, a retired and an unknown technique ID are told apart, and the new ID is offered.
- **The results** ask for the ways nobody has reviewed, and say beside the report button what is not reviewed yet.
- **The report** shows the names of the techniques in the summary and the gaps, says how many gaps the summary leaves out, and names the
  log sources the visibility rests on (those that see the techniques, not the whole file) and that a starting quality is no measurement.
- The four techniques MITRE lists no ways for are said so in plain text and never count as unfinished.
- The ways are MITRE's (Center for Threat-Informed Defense, Summiting the Pyramid, commit 9110b92, Apache-2.0, unmodified): 1563 ways
  of 687 techniques. They were written with the help of a language model; the count is a guide.

### Changed: easier to use and to read
- **Log sources:** every page that shows visibility says how many of its log sources nobody reviewed yet. The form for one product's log
  sources is folded and starts on their present scores.
- **Rules:** "System" is now called "Where the rule runs" (the column `system` in a file still works), its names are suggested and have one
  spelling per rule set, and "Applies to" is tick boxes. A system name with a space stays one name.
- **Threat assessment:** the threat cards are named after what you hold. A report's techniques are checked on a page of their own, each
  beside its text. One name for the threat is used everywhere and can be changed in the report. Step 3 suggests the rule set used last.
- **Results:** cards and "What to do next" only, the open ways by technique, and the ways in the detection matrix. "My assessments" lists
  every assessment with its results and report.
- **Report:** a summary on page 1, page numbers, tables that break between rows with their header repeated, tall matrices in parts, one gap
  row per technique that names its open ways, and "Saved" or "Not saved yet" in the editor. Texts and rows you edited are not touched.
- **File pickers** use Kashif's own words in English; keyboard and drag and drop work as before.

### Changed: the use-case checklist
- **It is replaced by the list of ways.** ATT&CK's analytics and the Sigma and Splunk rules are no longer rows to tick and are not
  counted. They stay on the rule ideas page, where you now choose the sources. Rules you marked earlier stay in your rule sets, and
  a checklist from an earlier version still uploads.

### Changed: the pinned stack
- **DeTT&CT 2.0.0 -> 2.2.0, ATT&CK 16.1 -> 18.1, SigmaHQ -> release r2026-04-01.** The three are chosen
  together: DeTT&CT 2.2.0 is the release that supports ATT&CK 18, and r2026-04-01 is the last Sigma release
  whose tags are all techniques of ATT&CK 18.1 (later releases use the IDs of ATT&CK 19, which split Defense
  Evasion). The golden files were made again with the official DeTT&CT 2.2.0 commands; Kashif's outputs equal
  them. File formats are unchanged (data sources 1.1, techniques 1.2), so existing files still load.
- ATT&CK 18 no longer links a data component to a data source. The pick lists still group components under the
  data-source name their own name starts with; eleven components have no group.
- **ATT&CK Navigator 4.9.5 -> 5.3.2.** 5.2.0 (28 October 2025, the day of ATT&CK 18) is the first release that reads
  the detection strategies of ATT&CK 18 (its changelog has no line that says "supports ATT&CK 18"); 5.3.2 has the
  fixes since then. It opens on the local ATT&CK 18.1 only.
- **The Full edition loads nothing from outside.** The DeTT&CT Editor's official files, unmodified, are served by
  Kashif's own web server and Navigator's icon font (Material Symbols Outlined, Google, Apache-2.0) by the Navigator
  container; the browser is told to load nothing else. The Editor's help texts, which are on GitHub, do not open.
  `editor/FILES.sha256` lists the checksums of the Editor files; they are checked at fetch, build and in a browser test.

### Added
- **Splunk's public detections as a second rule source** (security_content v5.26.0, 21 April 2026, Apache-2.0, unmodified):
  1975 rules, 348 techniques, 60 of them without a Sigma rule. Off until ticked where the checklist is downloaded. Its rule
  type (TTP, Anomaly, Hunting) is shown as it is; its platform is derived from the data sources, or "platform not stated".
- **Rule sources are plugins** with a versioned interface (`docs/PLUGINS.md`), installed by the administrator only. A plugin
  that fails or was made for another version is left out and named; the rest keeps working. Report-text drafters loaded
  through `KASHIF_PLUGINS` now need `KASHIF_INTERFACE = 1` and `register(kashif)`.
- **Edit scores in the DeTT&CT Editor and bring them back**: Kashif shows what changes, then adds it to the history.
- **Rule sets**: detection rules as named lists (create, duplicate, rename, delete), one per assessment. Scores belong to
  the rule set they were saved with, and the page says so where a set is picked; duplicating a set copies its scores.
  The rules of 1.0.0 are the first set, `my-rules`, and existing assessments keep their files. The sample rules are a set
  of their own. 1.0.0 still opens the data folder and
  its assessments, but lists `my-rules` only and has no page for the technique file of another set.
- **Threat from reports**: step 1 reads technique IDs from PDF, text and HTML reports, ATT&CK Navigator layers,
  STIX bundles, Attack Flow files and MISP events; several reports become one threat with a group per report.
  Revoked IDs are replaced with ATT&CK's own replacement; nothing is saved before the user has checked it.
- **Product presets** when creating log sources, from ATT&CK 18's own list of log sources per data component,
  and **scoring all log sources of one product at once**.
- **Use-case register** (Excel; replaced by the list of ways, see above): ATT&CK's analytics and the Sigma rules per technique, for one threat, all saved
  threats or every technique on the user's platforms. Download shows what is already marked; upload adds,
  updates and removes. Step 3 shows how many analytics and rules the user has for each technique.

### Fixed
- **A score could go back to an older one in the DeTT&CT Editor** when a technique had two scores of the same day. Files you
  download now hold one score per day, the last one; the full history stays in Kashif.
- For a technique file that is not sorted, Kashif could show another score than DeTT&CT when a day had two. It now follows
  DeTT&CT: times are ignored, the first entry of the newest day counts.
- Log sources that see no technique ended in a Python error; Kashif now says it in plain words before DeTT&CT starts.
- Deleting the detection rules and making them again brought old scores back. Scores now go to the Trash with their rule
  set, and restoring the set brings them back.
- Nothing could be saved under the name `sample` (server error): the data folder's `.gitignore` matched it.
- **An assessment could show the results of another one.** Steps that ran at the same time could be credited with each
  other's files, and the step cache handed those old files to a later run. A second threat on the same log sources could
  show the first threat's techniques; the same threat on other log sources could show the first log sources; or the run
  failed. Wrong results came without an error. Every command now has a private working folder, a command that did not
  write exactly its own file stops the run, and old cache entries are ignored. **1.0.0 has the same fault:** see
  [the note](known-issue-1.0.0.md) and `scripts/check_old_runs.py`, which lists the past runs to make again.
- A manual visibility score was lost when the technique file was made again; it is now kept when the automatic
  score behind it did not change.
- A manual score could be ignored when the server clock was not UTC.
- The results said that visibility scores were "changed by hand" for techniques with a rule but no visibility, which
  nobody had touched.
- Product presets are offered only on the platforms ATT&CK's analytics use them on; the suggested system "network"
  uses the platform name of ATT&CK 18; long lists of changes and warnings are folded.
- `KASHIF_ALLOWED_HOSTS` (names with dots that Kashif may be opened by) can be set in Docker.
- Requests made by other web sites through the user's browser are refused (Host and Origin checks); result
  files can be read cross-origin only by ATT&CK Navigator.

## [1.0.0] – 2026-12-02

First public release.

### Added
- **Guided threat assessment** in four steps: pick a threat (ATT&CK group or campaign, a saved scenario, an
  uploaded DeTT&CT group file, or techniques you pick), pick your log sources, score detection per technique
  (prefilled from your own rules), read the results.
- **Coverage check** of one log-source set against all of ATT&CK Enterprise 16.1, with an ATT&CK-style matrix
  and the techniques you cannot see.
- **Log sources** editor in DeTT&CT's data-source format: systems, products, the five data-quality scores with
  the official DeTT&CT scoring texts, warnings, every save a new version with restore.
- **My rules**: your own detection rules with the techniques they cover and a score; upload from CSV or Excel;
  used to prefill detection scores.
- **Results**: three matrices (visibility, detection, both), a plain summary, gaps, "what to do next", Sigma
  rule suggestions for the gaps (read-only, SigmaHQ).
- **Reports**: generated and editable text with a live preview, A4-readable matrices, HTML and PDF.
- **Runs** with every input, command and output kept, compare two runs, export ATT&CK layer files.
- Delete to Trash with restore, rename (old links keep working), duplicate, on every list.
- Sample data of a fictional company, removable in one click.
- Light and dark themes with colour-blind-safe matrix palettes.
- **Two editions** from one compose file: Lite (default, one container) and Full (adds server-side PDF, ATT&CK
  Navigator 4.9.5 and the DeTT&CT Editor 2.0.0, unmodified).
- Container images on GitHub Container Registry, install with one compose file, offline bundle for isolated
  networks.
- Friendly error pages.

### Engine and data
- DeTT&CT 2.0.0 run unchanged, with ATT&CK loaded once and outputs reused by input checksum
  (a typical assessment takes seconds).
- Reference data pinned and checksummed: MITRE ATT&CK 16.1 (Enterprise, ICS, Mobile), DeTT&CT data-source
  lists and scoring table, SigmaHQ rules at a pinned commit, CTID Sensor Mappings to ATT&CK.

[1.1.0]: https://github.com/abdullah-alsuwayhiri/kashif/releases/tag/v1.1.0
[1.0.0]: https://github.com/abdullah-alsuwayhiri/kashif/releases/tag/v1.0.0
