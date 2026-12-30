"""The lines behind "? Explain this page": what the page is for, what its words mean, and the rules behind its numbers. All meanings that a
page does not say itself stand here (tests/test_frame.py wants an entry for every page). One line for each word or rule: (word, line), or a
line alone. Some pages also have a guide with pictures: services/guide.py."""

from . import words

Line = str | tuple[str, str]

W = lambda *xs: tuple((x.label, x.means) for x in xs)
STATES = W(
    words.WELL,
    words.LITTLE,
    words.DARK,
    words.SOME,
    words.WATCH,
    words.PART,
    words.RECORDS,
    words.UNSAVED,
    words.CANNOT,
    words.NO_RULE,
)
VISIBILITY = (
    'Visibility',
    '0 None, 1 Minimal, 2 Medium, 3 Good, 4 Excellent. DeTT&CT counts how many of the logs that a technique needs are collected. The quality of '
    'the logs is not part of it.',
)
SCORE = ('Score', '0 to 5, given by a person. ' + words.DETECTION.means)
NOT_TESTED = ('Not tested', 'No rule is tested here. A score is what a person entered.')
OUTDATED = (
    'Outdated',
    'Something changed after the calculation. The numbers stay as they were until “Update” is pressed.',
)
SOURCE = ('Source', 'Technique IDs, names and tactics: MITRE ATT&CK® Enterprise 18.1. Calculation: DeTT&CT 2.2.0.')
WAYS = (words.WAYS.label, words.WAYS.means)
LEFT = ('Calculation', 'It goes on when the page is closed.')


def parts(line: Line) -> tuple[str, str]:
    """(word, line); word = '' for a line alone."""
    return ('', line) if isinstance(line, str) else line


# template, or template:variant (the variant is `action` of item_action.html, and `how` of ds_list.html and wz_threat.html)
PAGES: dict[str, tuple[Line, ...]] = {
    'home.html': (
        'Every ATT&CK technique that can happen on the machine groups of these logs. One square is one technique. A technique with two tactics '
        'stands under both and is counted once.',
        *STATES,
        (
            'Colour',
            'Blue: a log shows the technique, darker is better. Black and hatched: not visible. Half and half: some machines only.',
        ),
        ('Bar', 'A bar under a square: a rule names the technique. The legend shows its four kinds.'),
        VISIBILITY,
        ('Click', 'A square opens its technique in the table.'),
        ('Keys', '“/” goes to the search, Enter to the first square found, the arrow keys go from square to square.'),
        (
            'Set by hand',
            'A visibility changed by hand in an assessment is not on the map. The map comes from the logs alone.',
        ),
        OUTDATED,
        LEFT,
        NOT_TESTED,
        SOURCE,
    ),
    'more.html': ('Settings, deleted items, and the files behind the numbers.',),
    'cov_result.html': (
        'Every technique of the map as a table.',
        *STATES,
        VISIBILITY,
        ('Logs', 'Collected logs that show the technique.'),
        ('Missing logs', 'Logs that ATT&CK and DeTT&CT list for the technique and that are not collected.'),
        ('Groups', 'How many attacker groups of ATT&CK use the technique.'),
        (
            'Published rules',
            'Rules of Sigma that name the technique. A starting point: not tested, and the log each one needs may not be collected.',
        ),
        (
            'Logs not reviewed',
            'Their quality is still the starting value. The numbers are true only if these logs are really collected.',
        ),
        ('Logs to add', 'How many techniques that are not visible need the log. One technique can need several logs.'),
        (
            'Parent techniques',
            'DeTT&CT counts parents without their sub-techniques, with one score for all machine groups together. A technique that one '
            'group sees a little can be 0 there.',
        ),
        OUTDATED,
        NOT_TESTED,
        SOURCE,
    ),
    'coverage.html': (
        'Calculates the visibility of every technique for one set of logs, or for one machine group of it (DeTT&CT: “-a”).',
        (
            'Result',
            'The same as on the map, as a table. “Visible” in the list of results: at least one machine group shows the technique; '
            'sub-techniques are not counted.',
        ),
        LEFT,
    ),
    'error.html': (
        'Nothing was saved, unless the page says so.',
        ('Back', 'Opens the page before, with what is saved there.'),
    ),
    'unreadable.html': (
        'One file in the data folder is damaged. Everything else works.',
        ('Download', 'Shows what is wrong in the file.'),
        ('Delete', 'The file goes to “Deleted items”.'),
    ),
    'ds_list.html:upload': (
        (
            'Excel, CSV',
            'One row for one log on one machine group. Columns: Log, Machine group, Product, Device completeness, Data field completeness, '
            'Timeliness, Consistency, Retention, Note. Scores 0 to 5; the template explains them.',
        ),
        ('CSV', 'It has no sheet for the platforms of a machine group: they are set on the page.'),
        (
            'YAML',
            'A data-source-administration file of DeTT&CT, version 1.1, as this page or the DeTT&CT Editor writes it, with the official names. The '
            'health check of DeTT&CT runs before the file is saved.',
        ),
        ('Example', 'A YAML file with email, web, DNS, network and EDR logs.'),
        ('Empty cell', 'Changes nothing.'),
        ('Log not in the file', 'Stays as it is. It is not deleted.'),
        ('Check file', 'Shows the changes. Nothing is saved before that.'),
    ),
    'ds_detail.html': (
        'One row for each log on its machine groups. “Open” shows its scores and every other field.',
        (
            'Quality',
            'Five scores from 0 to 5: how many machines send the log, how complete its fields are, how fast it arrives, how steady it is, and how '
            'long it is kept.',
        ),
        (
            '0',
            'Do not know / not documented / not applicable. It does not mean bad. A log with five zeros counts as not collected.',
        ),
        (
            'Not reviewed',
            'The log still has its starting quality. A changed score, or “Mark as reviewed”, makes it reviewed.',
        ),
        (
            'Mark all as reviewed',
            'Every log then counts as checked, on every machine group. No page marks its quality as not reviewed any more.',
        ),
        ('Products', 'What writes the log, for example Sysmon. Not the SIEM that stores it.'),
        ('Available for analytics', 'The data can be searched and used for rules. It does not change the scores.'),
        ('Machine groups', 'A new name changes in every row. A group that a row uses cannot be removed.'),
        (
            'Change scores by product',
            'All logs of the product get these scores. “no change” keeps scores that differ. “(several products)”: logs '
            'that more than one product writes.',
        ),
        ('Versions', 'Each save is a version. “Restore” makes an old one the newest; nothing is deleted.'),
    ),
    'ds_fill.html': (
        'The set as a file for the DeTT&CT Editor, and back.',
        (
            'In the Editor',
            'Page Data sources, “Select YAML file”. Change products, dates, “available for data analytics” and the five scores, then '
            '“Save YAML file”.',
        ),
        (
            'Check file',
            'Checks the names, the format and the health check of DeTT&CT, and shows the changes. Nothing is saved before that.',
        ),
    ),
    'ds_excel_preview.html': (
        'What the file changes. Nothing is saved until “Save”.',
        ('Row', 'One log on one machine group. The example row of the template is not read.'),
        (
            'Reviewed',
            'All five scores of the row are filled in. With some empty scores the given ones are saved, and the log stays “Not reviewed”.',
        ),
        ('Empty cell', 'Changes nothing.'),
        ('Not in the file', 'These logs stay as they are. They are not deleted.'),
        ('Rows with errors', 'The Excel file holds them with the reason. Correct it and upload it again.'),
    ),
    'ds_import_preview.html': (
        'The changes of an imported file. Its names and format are checked. Nothing is saved until “Save”.',
        ('Remove', 'Logs that are not in this file are removed from the set. That is why it asks first.'),
    ),
    'run_coverage.html': (
        'One result of DeTT&CT with its files and commands. The commands can be repeated by hand and give the same numbers.',
        (
            'Matrix',
            'The colour and the number of a square are the visibility. “+3”: three sub-techniques, named when the pointer is on the square.',
        ),
        (
            'All machines together',
            'The page counts the one score of DeTT&CT for all machine groups. A technique that one group sees a '
            'little can be 0 here; the map counts it.',
        ),
        ('Quality', 'It is not part of a visibility score.'),
        ('Logs to add', 'How many techniques with visibility 0 each log would show, from ATT&CK 18.1.'),
        ('Not shown', 'Tactics without a technique for the platforms of the logs.'),
    ),
    'rule_form.html': (
        'One detection rule: the techniques it finds, where it runs, and how good it is.',
        ('Name', 'The name as it stands in the SIEM or EDR.'),
        ('Tool', 'SIEM, EDR and others. Names that the set already uses are offered.'),
        (
            'Techniques',
            'One field for all: words search the names, an ID counts as it is, and many IDs can be pasted. The rule counts only for the IDs '
            'in the field: T1204 does not include T1204.002.',
        ),
        (
            'Search or note',
            'It is shown beside the questions about the ways, and it is compared with the steps of the attack. It is never in a report or '
            'in a file for others.',
        ),
        SCORE,
        ('No score', 'The rule is listed and does not count until it has a score.'),
        (
            'Machines',
            'The machine groups where the rule runs. The score counts for a technique when the rule runs on every group where the technique '
            'can happen.',
        ),
        WAYS,
        ('Undo', 'A technique that is taken off loses its answers. After saving, “Undo” brings them back.'),
        NOT_TESTED,
    ),
    'rules_upload.html': (
        'Many rules at once, from an Excel or CSV file. Every row is shown before anything is saved.',
        ('Existing rules', 'A row with the same tool and name as a rule of the set replaces that rule.'),
        (
            'Rows',
            'One row for each rule. The first row has the names of the columns: name, tool, techniques, score, note.',
        ),
        ('techniques', 'ATT&CK IDs with spaces or commas between them: T1566.001 T1204.002.'),
        (
            'tool',
            'Where the rule runs, for example SIEM or EDR. May be empty. The names “system” and “where the rule runs” of older files still work.',
        ),
        ('score', '-1 None, 0 Forensics / context, 1 Basic, 2 Fair, 3 Good, 4 Very good, 5 Excellent.'),
        ('machine groups', 'Optional. The groups the rule runs on; empty is all.'),
        (
            'ways',
            'Optional. The ways the rule covers, with “;” between them and the names of the page “Ways”. For a name that two techniques '
            'have: T1059.001: name. An empty cell changes nothing.',
        ),
        (
            'looks for',
            'Optional, also “search” or “query”. The search of the rule or a short note. It stays on this computer. An empty cell keeps the '
            'text of the rule.',
        ),
        (
            'Removed rules',
            'A use-case checklist of an earlier version is read too. A rule that it lists and does not mark “yes” any more is removed. The '
            'page names it first.',
        ),
        ('New IDs', 'ATT&CK replaced some IDs. The file can be read again with the new ones.'),
        ('Ways', 'The Excel file of the page “Ways” is uploaded here too.'),
    ),
    'ways.html': (
        'The ways of each technique, and the rules that find them.',
        WAYS,
        ('With a rule', 'Only the techniques that a rule of the set names.'),
        ('Not covered', 'Techniques with a way that has no rule, or a rule on some machines only.'),
        (
            'Reviewed',
            'A technique is reviewed as soon as one of its ways has an answer. Then its empty ways count as “No rule”.',
        ),
        ('Not applicable', 'The way cannot happen in this environment, for example a cloud way without a cloud.'),
        (
            'Duplicate of',
            'The list describes some ways twice. The question to ask: could a rule find one and miss the other? Yes or not sure: count '
            'both. No: count the one that covers more.',
        ),
        ('Possible duplicate', 'Two ways with similar steps. A hint from their words, it can be wrong.'),
        ('Only on some machine groups', 'None ticked: the way can happen on every group of the platform.'),
        ('New rule', 'A rule that is typed here gets the technique and score 1 (Basic).'),
        (
            'Count and score',
            'The count does not change the score. The score says how good the detection is, the count how many of the known ways have a '
            'rule. A high score with few ways is a reason to look again.',
        ),
        (
            'Trust in the count',
            'The list comes from MITRE (CTID, Summiting the Pyramid) and was written with the help of a language model. Some ways overlap, '
            'and some may be missing. The count is a guide, not a measurement.',
        ),
        ('Excel', 'The download has the techniques of the filter. It can be filled in and uploaded.'),
    ),
    'ways_preview.html': (
        'The changes in an uploaded list of ways. Nothing is saved before “Save”.',
        WAYS,
        ('New rules', 'A name that no rule has yet makes a new rule. A spelling mistake does too.'),
    ),
    'review_start.html': (
        'The questions about the ways, for one threat or for all rules. Every answer is saved at once, and the rest can wait.',
        (
            'Rules for one threat',
            'Only the rules that name a technique of that threat. An assessment of the threat gets its result sooner.',
        ),
        WAYS,
    ),
    'review_same.html': (
        'Two ways of the list may be one attack. This is about the list, not about the rules.',
        ('Different', 'A rule could find one and miss the other. Without an answer two ways stay two.'),
        (
            'Marked words',
            'They stand in one of the two only. The steps are put side by side by their words, so this can be wrong. One marked word can be '
            'the whole difference.',
        ),
    ),
    'review_none.html': (
        'Techniques of the threat that no rule of the set names.',
        (
            'Rule',
            'The technique is added to the chosen rule, and it counts with the score of that rule. Then its ways are asked about.',
        ),
        ('Without an answer', 'The technique stays “Not reviewed”.'),
    ),
    'review_done.html': (
        'Every rule of the set has its answers.',
        WAYS,
        ('Ways not counted', 'Duplicates, and ways that are not applicable.'),
        ('Score', 'The answers about ways do not change a detection score.'),
    ),
    'sigma.html': (
        'Rules of public sources for techniques, grouped by the log each rule needs.',
        ('Visible, no rule', 'The techniques that the logs of the map show and that no rule names.'),
        ('With a published rule', 'How many of them have at least one rule in the chosen sources.'),
        ('Rules for the main technique', 'A rule for T1059 does not name T1059.001. It is listed apart.'),
        (
            'Not tested',
            'The rules come from their authors. They are not tested here, and they work only with the log they need.',
        ),
        ('Left out', 'Rules that their authors marked as deprecated.'),
        ('Keep sources', 'The ticked sources are ticked the next time too.'),
        SOURCE,
    ),
    'threats.html': (
        'A threat is a list of techniques: of an attacker group, of a report, or chosen one by one.',
        ('Source', 'The report or the ATT&CK groups that the techniques come from.'),
        ('Assess', 'Starts a new assessment with this threat. A threat can be used again with other logs or rules.'),
        ('Saved', 'Every threat of an assessment is saved here too. Each save keeps the version before.'),
    ),
    'threat_new.html': (
        'Where the techniques of the threat come from.',
        (
            'Custom threat',
            'For a threat that no report and no known group describes. Techniques are searched by name or ID, and many IDs '
            'can be pasted.',
        ),
        (
            'ATT&CK group or campaign',
            'The attacker groups and campaigns that MITRE describes, with their techniques from ATT&CK 18.1.',
        ),
        (
            'Threat report',
            'The technique IDs in the text are found, for example T1566.001, and shown with their sentence. A person checks '
            'them. A report that describes an attack without IDs is not read.',
        ),
        (
            'DeTT&CT file',
            'A file of groups and their technique IDs (“group administration”), for example a downloaded threat. The IDs must '
            'exist in ATT&CK 18.1.',
        ),
        ('Saved', 'The threat is saved under Threats.'),
    ),
    'threat_builder.html': (
        'The name, the source and the techniques of one threat.',
        (
            'Search',
            'A name or an ID filters the list. Pasted IDs are ticked, many at once, and unknown ones are named.',
        ),
        ('Name', 'It stands in the results and in the report. The name of the file is made from it.'),
        ('Versions', 'Each save is a new version. Nothing is overwritten.'),
    ),
    'threat_view.html': (
        'The techniques of one threat, by tactic.',
        ('Tactic', 'The goal of the attacker.'),
        ('Colour', 'With several groups, a darker square means that more of them use the technique.'),
        ('Disabled groups', 'A group with “enabled: false” stays in the file and is not counted.'),
        ('Score files', 'An expert page: the threat is compared with a technique file that is there already.'),
        ('Versions', 'Each save is a new version. Nothing is overwritten.'),
    ),
    'assessments.html': (
        'One threat against one set of log sources and one rule set. The numbers are those of the last result.',
        ('Visible', words.WELL.means),
        (words.WATCH.label, words.WATCH.means),
        ('draft', 'It has no result yet.'),
        OUTDATED,
        ('Delete', 'It goes to the deleted items. The threat, the logs and the rules stay.'),
    ),
    'assess.html': (
        'An assessment from three files of DeTT&CT: a threat, log sources and a technique file. The files are checked first.',
        ('New assessment', 'The usual way, step by step.'),
        ('Technique file', 'Made under “Score files” from a set of log sources.'),
    ),
    'wz_threat.html': (
        'The first step of an assessment: the threat that is compared with the logs and the rules.',
        ('Saved threat', 'For an assessment that is repeated, for example every quarter.'),
        ('New threat', 'It is saved under Threats too.'),
        (
            'Report',
            'The technique IDs in the text are found and shown with their sentence. With several reports each one is a group of the '
            'threat, and techniques that more reports name come first. Files are read as data: nothing in them is run, and nothing leaves this '
            'computer.',
        ),
        (
            'Check this one',
            'Not ticked: the sentence has a “not” or the like, or the ID stands in an appendix, a list of detections or of '
            'mitigations.',
        ),
        ('Old ID', 'ATT&CK replaced it. The new ID is used.'),
        ('DeTT&CT file', 'Each group has a name and a list of technique IDs. They must exist in ATT&CK 18.1.'),
        (
            'File',
            'The threat is saved as a DeTT&CT file of the kind “group administration”. Groups from ATT&CK are calculated with their '
            'official IDs, and the saved copy keeps one group for each.',
        ),
    ),
    'wz_threat_view.html': (
        'The techniques this assessment looks at.',
        ('Tactic', 'The goal of the attacker.'),
        ('Used by', 'How many groups of the threat use the technique.'),
        ('Another threat', 'It needs a new assessment. This one stays as it is.'),
    ),
    'wz_logs.html': (
        'The logs that the threat is compared with, and what they show of it.',
        *STATES[:4],
        VISIBILITY,
        ('Number on a square', 'The visibility on the machine group that sees the technique best, as on the map.'),
        (
            'All groups together',
            'The number in the table is the score of DeTT&CT for all machine groups together. It can be lower than on '
            'the best one.',
        ),
        ('Logs', 'Collected logs that show the technique.'),
        ('Missing logs', 'Logs that DeTT&CT lists for the technique and that are not collected.'),
        ('By hand', 'A visibility can be changed in the next step, with a reason.'),
        ('Not counted', 'Techniques for machines that are in no machine group. They are in no average.'),
        OUTDATED,
        LEFT,
        SOURCE,
    ),
    'wz_uncalculated.html': (
        'These logs and these rules have no scores together yet, or the scores were deleted. Opening the page starts nothing.',
        LEFT,
    ),
    'wz_rules.html': (
        'The rule set of the assessment.',
        (
            'Saved scores',
            'A score that is set by hand stays with its rule set and its log sources. Another set has its own scores. '
            'When the first set is chosen again, its scores are back. “Duplicate” on Rules copies a set with its scores.',
        ),
        WAYS,
        SCORE,
    ),
    'wz_results.html': (
        'What the logs show of the threat, and which rules name its techniques.',
        *STATES,
        VISIBILITY,
        ('Number on a square', 'The visibility on the machine group that sees the technique best, as on the map.'),
        ('Boxes on a square', 'The score, 1 to 5. Empty boxes: no score. A striped first box: records only.'),
        (
            'Machine group',
            'The squares and the table of one group, with its own scores. The figures at the top are always for all groups.',
        ),
        (
            'Compare groups',
            'Where the groups differ, a thin strip on the square shows each of them from left to right. Grey: not applicable there.',
        ),
        (
            'All machines together',
            'The one number of DeTT&CT for all machine groups, in the opened line. It can be lower than on the best group.',
        ),
        SCORE,
        (
            'Several rules',
            'A technique has the score of the highest rule. An average would go down when a rule is added.',
        ),
        WAYS,
        (
            'Averages',
            'Under “Files”. The visibility divided by 4 and the score divided by 5, over the techniques of the threat; no score '
            'counts as 0. DeTT&CT itself gives no percentage.',
        ),
        (
            'Not counted',
            'Techniques for machines that are in no machine group. They are in no figure and in no average.',
        ),
        OUTDATED,
        LEFT,
        NOT_TESTED,
        SOURCE,
    ),
    'reports.html': (
        'All reports, the newest first. A report keeps the numbers of the day it was made.',
        ('Data', 'The logs, the rules and the threat it was made from.'),
        (
            'Outdated',
            'Logs, rules, ways or scores changed after the report was made. The report itself stays as it is.',
        ),
    ),
    'report_new.html': (
        ('Threat assessment', 'The result of an assessment, with texts that can be edited.'),
        ('Environment', 'All techniques for one set of logs and one rule set: priorities, logs to add, and lists.'),
        ('Data check', 'Rules, scores and logs that do not fit together.'),
    ),
    'report_new.html:assessment': (
        'The first texts are written from the numbers of the assessment. They can be edited afterwards.',
        ('Earlier results', 'A report from any finished calculation, also an older one.'),
        ('File name', 'The name of the file in the data folder: letters, digits and “-”.'),
    ),
    'report_read.html': (
        'The report as it prints, on white in both themes.',
        ('Edit', 'Changes the texts. The numbers stay those of the assessment.'),
        ('Outdated', 'The assessment has a newer result. This report keeps the earlier numbers.'),
    ),
    'report_edit.html': (
        'Page 1 is the short version. The details start on page 2.',
        (
            'Numbers',
            'The figures, the map and the tables come from the assessment and cannot be typed over. A number inside an edited text '
            'is not checked.',
        ),
        ('Automatic', 'Written from the numbers. An edited text is never changed.'),
        ('Older than the numbers', 'The text was written before the assessment got a newer result.'),
        ('Decision', 'Only what is typed or taken from the suggestion is printed.'),
        ('Tool names', 'A report reads better without them. The text is not changed.'),
        ('Print / PDF', 'In the print window, “Save as PDF” makes the file.'),
        ('Versions', 'Every save is a new version, under “Files”.'),
        NOT_TESTED,
    ),
    'plugin_renew.html': (
        'The visibility is calculated from the logs as they are now. Then the report is created.',
        ('Earlier report', 'It stays as it is. The new one is a line of its own in the list of reports.'),
    ),
    'plugin_start.html': (
        'The report is made from the data named under “Data it reads”. The data is not changed.',
        ('Not calculated', 'Nothing is calculated here. Without a map or an assessment there are no scores to read.'),
        ('Weak log', 'A log with a reviewed quality score at or below this number.'),
    ),
    'plugin_result.html': (
        'The report as it was made. Opening it does not make it again.',
        *STATES,
        VISIBILITY,
        ('Groups', 'How many ATT&CK groups use the technique.'),
        ('Published rules', 'Not rules of the rule set. Check the log each one needs.'),
        ('Outdated', 'Logs, rules or scores changed after the report was made. “Update” makes a new one.'),
        ('Links', 'A technique, a log or a rule opens the page where it can be changed.'),
        ('Print page 1', 'The figures, the priorities and the first logs to add.'),
        SCORE,
        WAYS,
        NOT_TESTED,
        SOURCE,
    ),
    'settings.html': (
        ('Appearance', 'Light or dark, for this browser. Reports and their matrices always print on white.'),
        (
            'Edition',
            'Lite or Full. Both use the same data folder, so a change of edition changes no data. The commands are under “Files”.',
        ),
        (
            'Reports',
            'The line “Made with Kashif” is off at first, so that a report carries only the name of the organisation.',
        ),
        (
            'Data',
            'ATT&CK and the published rules are part of the installation. The checksums show that no file was changed.',
        ),
        (
            'Published rules',
            'More sources are installed by the administrator on the machine itself. They cannot be uploaded here.',
        ),
        ('Plugins', 'A plugin reads parts of the data and writes a report. The reports are on the page “Reports”.'),
        (
            'Plugins from somebody else',
            'The administrator puts them into the plugin folder. Each one needs an approval, and a new one when '
            'its files change.',
        ),
    ),
    'trash.html': (
        ('Restore', 'Puts the item back where it was, with the scores that were deleted with it.'),
        (
            'Delete',
            'Deletes permanently, after one more question. Old versions stay in the history of the data folder, where an '
            'administrator can read them.',
        ),
        ('Runs', 'A run has no old versions. After “Delete” its files are gone.'),
    ),
    'runs.html': (
        'A run is one calculation of DeTT&CT. Its folder has the input files as they were used, the commands and all results.',
        ('Compare', 'Two finished runs of the same kind, ticked in the first column.'),
        ('Status', 'Only a finished run can be compared or used for a report.'),
    ),
    'runs_compare.html': (
        'A is the first ticked run, B the second. Only techniques that are not the same in both are listed.',
        ('Line at the left', 'It marks a row that is different.'),
    ),
    'run_assessment.html': (
        'The numbers of the result of an assessment, with every file and command behind them.',
        ('Commands', 'They can be repeated by hand and give the same numbers.'),
        ('Average', 'The visibility divided by 4 and the score divided by 5. DeTT&CT itself gives no percentage.'),
        NOT_TESTED,
    ),
    'run_generic.html': ('The input files, the output of DeTT&CT and the files it made.',),
    'run_wait.html': (
        'It takes from a few seconds to a few minutes.',
        LEFT,
    ),
    'file_view.html': (
        'The file as it is saved. It cannot be changed here.',
        (
            'One score a day',
            'The DeTT&CT Editor allows one score for each day, so the download has the last one. This page shows all of them.',
        ),
    ),
    'techniques.html': (
        'A score file has the visibility and the score of each technique, with the reason or the rule behind them.',
        ('Assessments', 'An assessment makes and fills its own file.'),
        ('New from log sources', 'The visibility comes from the logs, the scores are empty.'),
        VISIBILITY,
        SCORE,
    ),
    'tech_editor.html': (
        'All scores of one file. A threat shows only its techniques.',
        VISIBILITY,
        ('Automatic', 'The visibility from the logs. Another value needs a reason, and both stay visible.'),
        SCORE,
        ('Based on', 'The rules or use cases behind a score, one on a line.'),
        ('Saving', 'Every change is a new entry in the history of the file. Nothing is saved when a check fails.'),
        (
            'DeTT&CT Editor',
            'It allows one score for each day, so the download has the last one. It opens only files that are chosen on this '
            'computer.',
        ),
        (
            'View and download',
            'An old version can be read with its full history, or downloaded with one score for each day.',
        ),
    ),
    'tech_return.html': ('The scores that change when the uploaded file is saved. Nothing is saved before “Save”.',),
    'expert_export.html': (
        'A layer is a file with techniques and their scores, in format 4.5. ATT&CK Navigator and other tools can draw it.',
        ('Search text', 'The search text of a rule is never part of a layer.'),
    ),
    'item_action.html': (
        ('Used by', 'What uses the item now.'),
        ('Delete', 'The item goes to “Deleted items”, with the scores saved for it. “Restore” brings both back.'),
        ('Rename', 'Links from runs, reports and bookmarks open the new name.'),
        ('Duplicate', 'After that the two change on their own.'),
    ),
    'ds_list.html': (
        'All sets of log sources. A set says which logs are collected, on which machines.',
        ('Logs', 'Different kinds of logs, for example Process Creation.'),
        ('Not reviewed', 'Logs that still have their starting quality.'),
        ('Machine group', 'Machines that send the same logs.'),
    ),
    'ds_new.html': (
        'Three steps: the machines, the products on them, and the logs of these products.',
        (
            'Machine group',
            'Machines that send the same logs. A group can be split later, for example “branch-workstations”.',
        ),
        (
            'Products',
            'A ticked product ticks its logs, on the groups it runs on. The lists are from ATT&CK 18.1. A log only arrives when it is '
            'switched on at the source.',
        ),
        ('Untick a log', 'It is then not in the set, also when another product gives it.'),
        ('Other products', 'There is no list of their logs, so nothing is ticked. Choose the product, then its logs.'),
        ('3 Logs', 'The full list. A log ticked by hand starts on all machine groups.'),
        (
            'Starting quality',
            'Every log starts as “Not reviewed” with this score. It says how far a log can be trusted, and does not change which '
            'techniques are visible.',
        ),
        (
            'Save and calculate',
            'Saves the set and starts the calculation of the map. It goes on when the page is closed.',
        ),
        (
            'Names',
            'ATT&CK data components and four data sources of DeTT&CT. The set is saved as a DeTT&CT file, where a machine group is a '
            '“system” (applicable_to).',
        ),
    ),
    'rules.html': (
        'The detection rules of one rule set, the techniques they name, and the ways they cover.',
        (
            'Rule set',
            'A named list of rules, for example one for each customer. An assessment uses one rule set. The page opens the set that the map uses.',
        ),
        ('Waiting for the owner', words.WAITING.means),
        ('Records only', words.RECORDS.means),
        ('Rule without logs', words.CANNOT.means + ' It comes from the last calculated map of the log sources.'),
        SCORE,
        WAYS,
        (
            'Ways not reviewed',
            'A rule and a technique without an answer. They are not part of the count, and a change of the rule brings them back when its '
            'name, groups or search is new.',
        ),
        ('Copy exclusions', 'A new set can take over the ways that are not applicable from another set.'),
        (
            'Scores set by hand',
            'A score that is set by hand in an assessment stays with its rule set and its log sources. Another set has its own scores. '
            'When the first set is chosen again, its scores are back. “Duplicate” copies a set with its rules and its scores.',
        ),
        (
            'Owner questions',
            'The Excel file has the questions for the owners of the rules. The same file comes back with their answers.',
        ),
        ('Two sets in one', 'Download one set as Excel, open the other set and upload the file there.'),
        (
            'Sample',
            'Rules marked “sample” are invented and fill in the sample assessment only. “Remove” on the map removes them.',
        ),
        ('Versions', 'Every save keeps the version before. A deleted rule stays in the older versions.'),
        NOT_TESTED,
    ),
    'review.html': (
        'One rule and one technique at a time: which ways does the rule find?',
        WAYS,
        (
            'Yes and No',
            'Yes: the rule finds one of the steps of the way. When it is not sure, No is the safe answer: a gap is shown, never a cover '
            'that is not there.',
        ),
        (
            'Not applicable',
            'The way cannot happen in this environment, for example a cloud way without a cloud. It is not counted.',
        ),
        (
            'Duplicate',
            'The list describes some attacks twice. Two ways that are the same count as one. Different: a rule could find one and miss the other.',
        ),
        (
            'Not my rule',
            'The question goes to Rules, “Waiting for the owner”. Until the owner answers, the rule covers nothing there.',
        ),
        ('Hint', 'Words that the rule and a step have in common. A hint, not an answer.'),
        ('Similar names', 'Rules with similar names are asked about together. They can be separated.'),
        ('Other rule', 'This rule misses the way, and another rule finds it. The way is covered by that rule.'),
        ('Saving', 'Every way needs an answer before the page can be saved.'),
        ('Shared', 'The step also belongs to another way. Finding it does not prove this way.'),
        (
            'Source of the ways',
            'MITRE (CTID, Summiting the Pyramid), written with the help of a language model. Some ways overlap, and some may be missing. '
            'The count is a guide, not a measurement.',
        ),
        ('Keys', 'Y yes, N no, U not my rule, J next, K previous, Enter saves.'),
        ('1 to 9', 'These keys go to a way.'),
    ),
    'review_quick.html': (
        'Techniques with one known way each: yes or no is enough.',
        WAYS,
        (
            'Yes and No',
            'Yes: the rule finds one of the steps of the way. When it is not sure, No is the safe answer: a gap is shown, never a cover '
            'that is not there.',
        ),
        (
            'Not applicable',
            'The way cannot happen in this environment, for example a cloud way without a cloud. It is not counted.',
        ),
        (
            'Duplicate',
            'The list describes some attacks twice. Two ways that are the same count as one. Different: a rule could find one and miss the other.',
        ),
        (
            'Not my rule',
            'The question goes to Rules, “Waiting for the owner”. Until the owner answers, the rule covers nothing there.',
        ),
        ('Without an answer', 'The question stays open.'),
        ('Shared', 'The step also belongs to another way. Finding it does not prove this way.'),
        (
            'Source of the ways',
            'MITRE (CTID, Summiting the Pyramid), written with the help of a language model. Some ways overlap, and some may be missing. '
            'The count is a guide, not a measurement.',
        ),
        ('Keys', 'Y yes, N no, U not my rule, J next, K previous, Enter saves.'),
    ),
    'wz_detection.html': (
        'The scores of the rules for each technique of the threat, one technique at a time.',
        ('With a score', 'Techniques with a score, from a rule or by hand.'),
        (
            'Scores from rules',
            'The score of the highest rule that runs on every machine group where the technique can happen is filled in. '
            'It is saved with “Save and calculate”.',
        ),
        (
            'Rule on some machines',
            'A rule that runs on some machine groups only does not count for one score for all machines. The groups '
            'can have a score each.',
        ),
        (
            'Machine groups without a rule',
            'DeTT&CT leaves a missing score out of its average, so a gap would not show. One score for all '
            'machines shows it.',
        ),
        VISIBILITY,
        (
            'All machines together',
            'The one number of DeTT&CT for all machine groups. It can be lower than on the best group.',
        ),
        ('Change visibility', 'By hand, with a reason. It is reset when the automatic score changes.'),
        SCORE,
        ('Note', 'It is kept in the history of the scores.'),
        WAYS,
        (
            'Complete',
            'The score comes from the rules and the ways are reviewed. Hidden techniques are saved with the others.',
        ),
        (
            'Saving',
            'All scores are saved together. Answers about ways are saved one technique at a time. Every earlier score stays in the '
            'history; the download has one for each day.',
        ),
        ('Keys', '0 to 5 set the score, J next, K previous. In a question: Y yes, N no, U not my rule.'),
        (
            'File',
            'The scores are in a DeTT&CT technique file. A visibility by hand has “auto_generated: false”, and “Based on” is its “location”.',
        ),
        NOT_TESTED,
        SOURCE,
    ),
}
