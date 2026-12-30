# The data a plugin can read

Version 1.0, experimental. How a plugin is written: [PLUGIN_INTERFACE.md](PLUGIN_INTERFACE.md).

Kashif writes one JSON file for each part that the plugin asked for in its manifest: `in/data/<part>.json`. A plugin gets nothing else: it has no access to
Kashif's own code and does not need your data folder.

Three promises:

- Every score is DeTT&CT's, or one that Kashif shows already, and stands under its own name. Kashif makes no score for a plugin.
- A field may be added in a later 1.x version. **Ignore what you do not know.**
- A part that is **absent** was not given to the plugin. An **empty list** means that there is none.

When the plugin has a parameter of the type `environment`, all parts are only about the pair the person chose: one set of log sources and one rule set.

Every file has `"data": "1.0"` at the top. The examples are invented and shortened.

## log_sources

```json
{"data": "1.0", "sets": [{
  "name": "lab-logs", "version": "3f2a91c",
  "machine_groups": [{"name": "workstations", "platforms": ["Windows"]}],
  "logs": [{
    "log": "Process Creation", "group": "workstations", "products": ["WinEventLog:Sysmon"],
    "registered": "2026-12-01", "connected": "2026-12-01", "comment": "", "collected": true,
    "quality": {
      "device_completeness": {"score": 4, "reviewed": true},
      "data_field_completeness": {"score": 3, "reviewed": true},
      "timeliness": {"score": 5, "reviewed": true},
      "consistency": {"score": 3, "reviewed": true},
      "retention": {"score": 2, "reviewed": true}
    }
  }]
}]}
```

- `logs` has one entry for each log source on each machine group. A log source that is for all machine groups is written out for each of them.
- `group` is `all` only when the set names no machine groups.
- `collected` is false when all five scores are 0: the log is in the list and gives nothing.
- `reviewed` is false while nobody looked at the quality. Today all five have the same value. Later they can differ, so read each one.
- `version` changes when the set is saved.

## rules

```json
{"data": "1.0", "sets": [{
  "name": "lab-rules", "version": "77c0b1e",
  "rules": [{
    "tool": "SIEM", "name": "PowerShell in-memory", "techniques": ["T1059.001"], "score": 3,
    "machine_groups": ["all"], "note": ""
  }]
}]}
```

- `score` is the person's own score for the rule: -1 (none), 0 (it only records) to 5.
- `machine_groups` is `["all"]` or names.
- A rule has the key `search_text` only when the plugin also has the part `rules.search_text`.

## rules.search_text

The search of each rule. This is the detection logic of a team, so it is a permission of its own. Without it the text is nowhere in the data.

```json
{"data": "1.0", "sets": [{
  "name": "lab-rules",
  "rules": [{"tool": "SIEM", "name": "PowerShell in-memory", "search_text": "an invented search"}]
}]}
```

Only rules that have a search text are listed.

## ways

The known ways of a technique, for the techniques somebody reviewed.

```json
{"data": "1.0", "sets": [{
  "name": "lab-rules",
  "techniques": [{
    "id": "T1059.001", "counted": 4, "covered": 1, "on_some_machines": 0, "not_counted": 0,
    "ways": [{
      "way": "PowerShell in-memory execution", "own": false, "choice": "rule",
      "rules": ["SIEM: PowerShell in-memory"], "covered": true, "machine_groups": []
    }]
  }]
}]}
```

- `counted` and `covered` are the two numbers Kashif shows ("1 of 4"). `on_some_machines` counts ways that a rule covers on some machine groups only.
- `choice` is `rule`, `none`, or the reason why the way is not counted.
- `own` is true for a way that the person added.
- `machine_groups` names the groups when a rule reaches only some.
- A technique that is not listed was not reviewed.

## scores

One entry in `pairs` for each set of log sources with a rule set that has scores.

```json
{"data": "1.0", "pairs": [{
  "log_sources": "lab-logs", "rules": "lab-rules",
  "made": {"from": "assessment", "at": "2026-12-28T03:12:00+03:00",
           "log_sources_changed_since": false, "rules_changed_since": false},
  "machine_groups": ["workstations", "servers"],
  "techniques": [{
    "id": "T1059.001", "visibility": 3,
    "groups": [
      {"group": "workstations",
       "visibility": {"score": 3, "by_hand": false},
       "detection": {"saved": true, "score": 4, "by_hand": true},
       "from_rules": {"score": 3, "rules": [["SIEM", "PowerShell in-memory"]]},
       "logs": {"known": true, "needed": ["Command Execution", "Module Load", "Process Creation"],
                "collected": ["Command Execution", "Process Creation"]}},
      {"group": "servers",
       "visibility": {"score": 0, "by_hand": false},
       "detection": {"saved": false},
       "from_rules": null,
       "logs": {"known": true, "needed": ["Command Execution", "Module Load", "Process Creation"], "collected": []}}
    ]
  }],
  "cannot_happen": 214,
  "counts": {"techniques": 477, "well": 20, "little": 380, "dark": 77, "some": 0, "watch": 4},
  "cannot_fire": [{"rule": ["SIEM", "PowerShell in-memory"], "technique": "T1059.001", "machine_groups": ["servers"]}]
}]}
```

- `made.from` is `assessment` (the technique file of the pair, when a person saved scores in it, or when there is no map) or `map` (the newest map:
  visibility from the logs alone, and no saved detection score).
- `log_sources_changed_since`: the log sources are not the ones the scores were made from. `rules_changed_since`: the rule set changed after somebody saved
  detection scores.
- `visibility` of the technique is DeTT&CT's score for all machine groups together. `visibility` and `detection` of a group are DeTT&CT's for that group, from
  its own file. A visibility score of `null` means that DeTT&CT gave none for this group: read it as "no log shows it", like 0.
- `detection.saved` is false when nobody saved a detection score. Then there is no score, not a score of 0.
- `from_rules` is the score step 3 of an assessment would fill in: the highest score among the rules that reach this group. It is the person's own number.
  Do not call it a detection score, and do not call it DeTT&CT's. `null`: no rule reaches this group.
- `logs` is DeTT&CT's own list for this technique and group. `known` is false when the run that made the scores was deleted; then the two lists are absent.
- Only techniques that can happen on at least one machine group are listed, each with exactly those groups. `cannot_happen` counts the others.
- `counts` are Kashif's own counts for this pair, the same as on the Map: `well` (visibility 3 or 4 on the best machine group), `little` (1 or 2), `dark`, `some` (seen on some machine groups only), `watch` (rules watch) and a few more.
- `cannot_fire` lists the rules that cannot start on at least one machine group, because no log for the technique is collected there. It is the same list as
  on the Map, on the page Rules and in the result of an assessment.

## reference.attack

```json
{"data": "1.0", "version": "18.1", "tactics": ["Reconnaissance", "Execution"],
 "techniques": [{
   "id": "T1059.001", "name": "PowerShell", "tactics": ["Execution"], "platforms": ["Windows"],
   "parent": "T1059", "sub_techniques": [], "groups": 2, "group_names": ["Invented Bear", "Invented Fox"]
}]}
```

`groups` is the number of ATT&CK groups that use the technique.

## reference.sigma

The published rules of the sources that are chosen on the "Published rules" page.

```json
{"data": "1.0", "sources": [{
  "id": "sigma", "name": "Sigma",
  "rules": [{"id": "00000000-0000-0000-0000-000000000001", "title": "An invented rule", "techniques": ["T1059.001"],
             "platforms": ["Windows"], "logs": "windows / process_creation", "level": "high", "status": "test"}]
}]}
```

There is no rule text. `logs`, `level` and `status` are the words of the source.

## Names for later

`threats`, `assessments`, `reports`, `reference.sigma.full` and `sigma_mine` are kept free. A manifest that asks for one of them is refused today.

## Size

For 10 machine groups, 200 rules and about 600 techniques all parts together are about 3 MB of JSON. Building them took 0.8 seconds on a laptop with 4 cores.
