# The results file of an assessment

Every finished assessment run has `output/assessment.json`. The results page, the report and the comparison of two runs read it.
It holds DeTT&CT's scores as they are in the layers of the same run, and what Kashif worked out beside them.

`schema` is the version of this layout, now **2**. A program that reads the file should check it. When a field changes its meaning
or goes away, the number goes up; a new field alone does not change it. Files without `schema` are from before the number existed;
Kashif still opens them, and says so on the results page (see the end).

## Top level

| Field | Content |
|---|---|
| `schema` | version of this layout |
| `totals` | the numbers at the top of the results page, see below |
| `techniques` | one entry per Enterprise technique of the threat, see below |
| `outside` | techniques of the threat that are not in ATT&CK Enterprise: `id`, `name`, `domain`, `groups`; never counted |
| `per_tactic` | one entry per tactic: `tactic`, `n` (techniques), `vis` and `det` (average in percent). A technique with several tactics is in each of them |
| `groups` | the threat's groups: `name`, `source`, `techniques`, `enabled` |
| `machine_groups` | names of the machine groups (DeTT&CT: systems) of the log-source file |
| `no_logs` | the machine groups without any log source; no number says anything about them |
| `missing_sources` | the log sources that are missing most often: `[name, number of techniques]` |
| `threat`, `datasource_name`, `technique_name` | what the run was made from |
| `ways` | only when a rule set with reviewed ways was used: `reviewed`, `covered`, `some`, `applicable`, `not_counted`, `full`, `partly` (techniques) |

## `totals`

| Field | Content |
|---|---|
| `techniques` | Enterprise techniques of the threat, each once |
| `counted` | those the averages are made of: without the techniques that can only happen on machines nobody registered |
| `visibility_pct`, `detection_pct` | Kashif's average of DeTT&CT's scores, in percent of the maximum (4 and 5); a detection of -1 counts as 0; `null` = nothing to count |
| `no_visibility` | counted techniques with visibility 0 |
| `no_detection` | counted techniques with detection -1 or 0 and no rule on some machines either |
| `some_machines` | counted techniques with detection -1 or 0 that have a rule for some machine groups only |
| `visible_not_detected` | those of `no_detection` with visibility above 0 |
| `overrides` | visibility scores set by hand |
| `groups`, `max_groups`, `outside` | number of groups; the most groups that share a technique; number of techniques in `outside` |

## `techniques`

| Field | Content |
|---|---|
| `id`, `name`, `groups` | the technique, and how many groups of the threat use it |
| `tactic`, `tactic_order`, `tactics` | its first tactic in the order of the ATT&CK matrix with its place, and all its tactics |
| `visibility`, `detection` | **the scores in DeTT&CT's visibility and detection layer of this run.** With one score per machine group that is DeTT&CT's rounded average. Not in the layer = 0 and -1 |
| `visibility_groups`, `detection_groups` | the scores that number is made of: `[{"groups": [names], "score": n}]`; `score` is `null` for a group DeTT&CT has no score for. Empty when there is one score for all |
| `auto`, `override`, `override_reason` | the automatic visibility, whether somebody changed it by hand, and why |
| `score_from` | where the detection score came from: `rules` (filled in from the highest-scored rule), `hand`, or empty (no score and no rule) |
| `basis`, `det_comment` | the rules or use cases the score is based on, and the comment |
| `unanswered` | only when the ways of the technique were answered for other rules: the rules of the technique that the user did not answer for yet (or that changed since), so their ways are not in the count |
| `limited` | only when rules of the technique miss some of the machine groups it can happen on and are therefore not in the score: `rules`, `groups`, `all` (several rules together reach every group the technique can happen on) |
| `no_machines`, `platforms` | only when the technique is not counted: its ATT&CK platforms, none of which a registered machine group has |
| `available`, `missing` | log sources of the technique that are there, and that are not |
| `in_file` | is the technique in the technique file |
| `ways` | only when its ways were reviewed, see below |

### `ways` of a technique

`covered`, `some` (left out when 0), `applicable` (the counted ways), `not_counted`, `text` (one sentence) and `list`: per way `way`, `own`,
`choice` (`rule`, `none`, `na`, `other`), `rules`, and where they apply `repeats`, `machines` (the only groups it can happen on),
`state` and `at`.

`state` says why a way with a rule is not covered: `part` = the rules reach the groups in `at` only, `elsewhere` = they run only on
groups where the way cannot happen, `logged` = every rule has score 0, which gives no alert. Without `state` the way is covered.

## Files without a number

They were made by Kashif 1.0 and by the development versions before this number. Two things in them differ: with several machine groups
`visibility` and `detection` are the **highest** score, where DeTT&CT takes the average, and a technique is in one line of `per_tactic` only.
Kashif shows their numbers as they are, says on the results page that they are from an earlier version, and offers to make them again.
