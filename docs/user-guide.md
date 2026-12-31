# User guide

Which techniques of an attacker do the logs show, and which ones have a rule? Kashif answers it in two ways:

- **Map**: all techniques of ATT&CK Enterprise, for one set of log sources and one rule set.
- **Assessment**: the techniques of one threat. It ends in a report.

The examples use the sample data, *Harbor & Pine Logistics*, an invented company. On an empty Kashif the button is on the Map: **Load sample data**.
**Remove**, also on the Map, takes it away again.

**Every page** has the same menu (*Map, Log sources, Rules, Threats, Assessments, Reports, More*) and the button **? Explain this page**. It has the meaning of every
word and number on the page. A small **?** beside a word explains that word.

## Words

| Word | Meaning |
|---|---|
| **Visible** | Visibility 3 or 4 on the best machine group. |
| **Weak visibility** | Visibility 1 or 2 on the best machine group. |
| **Not visible** | No collected log shows the technique, on any machine group. |
| **Some machines only** | At least one machine group has a log that shows the technique, and at least one other has none. |
| **With a rule** | A rule with a score of 1 or more names the technique, and its log is collected on the same machine group. One group is enough. |
| **Rule on some machines** | With a rule, but not on every machine group where the technique can happen. |
| **Visible, no rule** | A log shows the technique, and no rule names it. |
| **Records only** | A rule with score 0: it writes the event down and tells nobody. |
| **Rule without score** | A rule names the technique and the log is there, but the rule has no score. |
| **Rule without logs** | A rule names the technique, but on at least one machine group where it runs no log shows it. |
| **Not reviewed** | A starting value that nobody has checked. |
| **Outdated** | Something changed after the calculation. **Update** calculates again. |
| **Not calculated** | There is no result yet. This is not zero. |

The same label has the same number on the Map, in a result and in every report.

**No rule is tested.** A state says what was entered about logs and rules.

**Scores** are those of DeTT&CT. *Visibility*: 0 None, 1 Minimal, 2 Medium, 3 Good, 4 Excellent. *Score* of a rule: 0 Forensics / context, 1 Basic, 2 Fair,
3 Good, 4 Very good, 5 Excellent; without a score it says "None". *Ways* is a count beside the score: how many of the known ways to do a technique have a rule.

---

## Map

One square is one technique, under its tactic. A technique with two tactics stands under both and is counted once.

- **Colour**: black and hatched is not visible. Blue is visible, darker is better. Half and half is some machines only.
- **Bar** under a square: a rule names the technique.
- **Figures**: each one opens its techniques in the table.
- **Logs not reviewed**, under the figures: **Review** opens the first of these logs.
- **Change**: another set of log sources or another rule set.
- **Find**: marks the squares that match a name or an ID. Keys: "/" goes to the field, the arrow keys go from square to square.
- **Show as table**: the same techniques with logs, missing logs, rule and groups. With *Visible, no rule* chosen it also has the number of published rules.
- **Next steps**, under the map: at most three, each with its button.

Opening the Map never starts a calculation. After a change of the logs it says *Outdated*, with **Update**.

## Log sources

A **set of log sources** says which logs are collected, on which machine groups, from which products, and how good the data is. It is a data-source file of DeTT&CT.

**New log sources** has three steps on one page:

1. **Machines**: the machine groups, for example *workstations* and *servers*, with their platforms.
2. **Products**: a ticked product ticks its logs. The lists are from ATT&CK. **Show logs** opens the names, and single logs can be unticked. A log only arrives when it is
   switched on at the source. *Other products* (EDR, mail, web, DNS, firewall) have no list in ATT&CK: their logs are chosen by hand.
3. **Logs**: the full list, and the starting quality. Every log starts as *Not reviewed*.

**Save and calculate** saves and calculates the map. **Save** only saves.

**The page of a set**

- One row for each log on its machine groups. **Open** shows every field.
- Five scores from 0 to 5: *device completeness*, *data field completeness*, *timeliness*, *consistency*, *retention*. The texts are those of DeTT&CT. 0 means "not known", not "bad".
- **Review** goes through the logs that are not reviewed, one after the other. A changed score or **Mark as reviewed** makes a log reviewed. **Mark all as reviewed** does it for all, after one question.
- **More**: rename, duplicate, download, upload, delete.
- **Versions**: every save is a version. **Restore** makes an old one the newest.

**Excel and CSV**

- **Download as Excel** has one row for each log on each machine group. **Template** is the same file, empty. Its first sheet has the steps, and *Usually comes from* names the usual
  source of a log, for example "Windows 4688, Sysmon 1". That column is not read.
- **Upload** takes Excel, CSV and the YAML file of DeTT&CT. **Check file** shows what is new, changed and wrong. Nothing is saved before that.
- An empty cell changes nothing. A log that is not in the file stays.
- A log that nobody reviewed is downloaded with empty scores. It becomes reviewed when all five scores of its row are filled in.

The quality does not change the visibility: DeTT&CT counts how many of the needed logs are collected.

## Rules

The detection rules of the SIEM, the EDR or the mail gateway: name, tool, techniques, machine groups and score. An assessment takes its scores from them.

- **Rule set**: a named list, for example one for each customer. An assessment uses one. *Duplicate* copies the scores that were set by hand too.
- **Tabs**: All, Not reviewed, Waiting for the owner, Records only, Rule without logs, Published rules.
- **Add rule**, **Edit** and, after a save, **Undo**.
- **Machine groups**: *all*, or some of them.
- **Search or note** (optional): it stays on this machine. It is never in a report, in a layer or in a DeTT&CT file.

**Upload rules** takes Excel or CSV, one rule for each row. **Template** has a column for every machine group of your log sources: pick *yes* under the groups on which the rule runs. Every
row and every error is shown before anything is saved. Rows with errors can be left out and downloaded with the reason.

- Machine groups are defined in the **log sources** only. Add them there first, then download the template.
- A name in the file that no log source has: Kashif asks once which groups it means, for all its rules. It never cuts or guesses a name.
- Files with one column *machine groups* still work. Separate several groups with a comma, a semicolon, "|" or a new line. An empty cell means *all*.

### Ways

One technique can be done in several ways, and a rule often finds only some of them. The list of ways is from MITRE. The questions ask, for each rule and technique: which ways does the rule find?

- **Rules for one threat** gives a result sooner; **All rules** goes through the whole set. Every answer is saved at once, and the rest can wait.
- **Yes**: the rule finds one of the steps of the way. Not sure: **No**.
- **No to the rest** fills in the other answers. Every way needs an answer before **Save**.
- **Not my rule** puts the question under *Waiting for the owner*. These questions can be downloaded as Excel, without the search text, and uploaded with the answers.
- **Not applicable**: the way cannot happen in this environment, for example a cloud way without a cloud. It is not counted.
- **Duplicate of**: the list describes some ways twice. **Compare** shows the steps side by side.
- **Hint** marks words that the rule and a step have in common. It answers nothing.
- Keys: **Y** yes, **N** no, **1** to **9** go to a way, **J** next, **K** previous, **U** not my rule, **Enter** saves.

A technique without an answer is not in the count. The count never changes a score. A rule on some machines only covers a way *partly*. A rule that records only covers none.
The page **Ways** has all of it in one table, also as Excel.

MITRE's list was written with the help of a language model. The count is a guide, not a measurement.

### Published rules

Rules of Sigma and Splunk for the techniques that are visible and have no rule. They are part of Kashif; nothing is loaded from the internet. They are not tested, and
each one needs its log. No number counts them.

## Threats

A threat is a list of techniques. **New threat** has four sources:

| Source | For |
|---|---|
| **Custom threat** | Techniques that are chosen one by one, for example from an incident. |
| **ATT&CK group or campaign** | A name such as TA505. |
| **Threat report** | PDF, text, Navigator layer, STIX, Attack Flow, MISP. The technique IDs are found and shown with their sentence, and a person checks them. An ID in a sentence with "not", or in an appendix, is not ticked. A report without IDs is not read. |
| **DeTT&CT file** | A group file, for example a downloaded threat. |

The page of a threat has its name as title, its techniques by tactic, and the groups that use them. A darker square means more groups. The name of the file is under **Files**.

## Assessments

**New assessment** has three steps and a result. The line at the top names the threat, the logs and the rules; **Change** opens another one.

1. **Threat**: a saved threat or a new one.
2. **Logs**: the set of log sources. The page shows the visibility of each technique, its logs and its missing logs. The first calculation after an installation takes longer.
3. **Rules**: one technique at a time, with visibility, rule, score and ways.
   - The scores of the rules are filled in. A score is changed with a click or with the keys 0 to 5.
   - *Complete* counts the techniques that need nothing more; **Hide** takes them out of the list.
   - **Change visibility** needs a reason. The value from the logs stays beside it.
   - **Save and calculate** saves everything and opens the result.

**Result**

- Figures: visible, weak visibility, not visible, with a rule, ways.
- **Next steps**: at most three, and **More**.
- **Techniques**: the number on a square is the visibility on the best machine group, the boxes are the score. The table under it has one column for each machine group.
- **Machine group** shows the numbers of one group. **Compare groups** shows where the groups differ.
- *All machines together*, in the opened line of a technique, is the one number of DeTT&CT for all machine groups. It can be lower than on the best group.
- Under **Files**: the averages, the matrices, the layers for ATT&CK Navigator, the commands and all files.

A result does not change by itself. When logs, rules, ways or scores change, it says *Outdated*, with **Update**.

## Reports

**New report** has three kinds. A report keeps the numbers of the day it was made. *Outdated* means that the data changed since.

### Threat assessment

- **Page 1**: the figures, the averages, the decision, and the next steps with their techniques, for example "PowerShell (T1059.001), 219 published rules". With more than ten techniques it
  names the first ten, those that most groups use; all of them are in *Gaps and recommendations*.
- **From page 2**: the map, the logs, the quality, the rules and the ways, the gaps, and two appendices: *Scores and ways*, and the threat, the visibility and the score as maps.
- The visibility is that of the best machine group. *All machines together*, the number of DeTT&CT, is a column of the appendix. The averages use it, as *Method* says.
- **Decision** is typed, or taken from the suggestion. Empty: not printed.
- *automatic* marks a text that is written from the numbers. An edited text is never changed. *Older than the numbers* marks a text that was written before a newer result.
- **Print / PDF** and **Download HTML**. The Full edition makes the PDF on the server; in Lite the print window has "Save as PDF".

### Environment

For one set of log sources and one rule set, without a threat. It needs a map or an assessment, and it calculates nothing.

- **Priorities**: up to ten techniques to write a rule for, with one column of visibility for each machine group (up to four groups). Visibility 3 or 4 comes first, then the techniques that most ATT&CK groups
  use. Techniques of *Discovery* only come last: they look like normal activity.
- **Logs to add**: the logs that would show the most techniques that are not visible.
- **Lists**: *Visible, no rule*, *Rule on some machines*, *Records only*, *Rule without score*, *Not visible*, *Rules without logs*, *With a rule, weak logs only* and *With a rule, all machines*.
  Together they have every technique. Only a technique of *Rules without logs* can stand in a second list; *Method* has the number.
- A closed list is not printed. **Print page 1** prints the short version. All techniques are also a CSV file.
- **Update** makes a new report. The earlier one stays, to compare.

### Data check

Rules, scores and logs that do not fit together, each with a link to its page. For example a rule whose log is missing, a high score with few ways, or a saved score that differs from the score of the rule.

## More

- **Settings**: appearance, edition, reports, data, plugins. Plugins that write reports are turned on and off here: [PLUGINS.md](PLUGINS.md).
- **Deleted items**: **Restore** puts an item back. **Delete** removes it permanently, after one more question.
- **Runs**: every calculation with its inputs, commands and outputs. Two of the same kind can be compared.
- **Score files**: the technique files of DeTT&CT behind the assessments. For a change in the DeTT&CT Editor: download, change, upload on the same page. The download has one score for each day, because the
  Editor allows one; the full history stays in Kashif.
- **Export**: layer files (JSON) for ATT&CK Navigator. The Full edition opens the Navigator and the DeTT&CT Editor.

**Rename, duplicate, delete** are in the menu ⋯ of a row. After a rename the old links still open. Before a delete the page names what uses the item.

**A file that cannot be read** stops nothing. Its list names it with the reason, and it can be downloaded or deleted.
