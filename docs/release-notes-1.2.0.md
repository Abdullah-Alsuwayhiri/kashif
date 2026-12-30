# Kashif 1.2.0

A new design, short texts, and two new reports. The data and the scores stay as they are, and saved links still open.

**Still on 1.0.0?** It can show the results of another assessment. Update, and check old results: [how to check](known-issue-1.0.0.md).

## New

- **Map**: every ATT&CK technique as one square. Black is not visible, blue is visible, and a bar is a rule.
- **One set of words, one number**: a label such as *Visible, no rule* has the same number on the Map, in a result and in every report.
- **Outdated**: a page says when its numbers are older than the logs or the rules.
- **New log sources** starts with the machines and the products, or with an **Excel template** that names the usual source of each log.
- **Environment report**: priorities, logs to add, and every technique, without a threat.
- **Data check**: rules, scores and logs that do not fit together.
- **Threat report**: page 1 has the figures and the next steps.
- **Not my rule**: questions for the owner of a rule go out as Excel and come back with the answers.
- **Plugins** that write reports. Experimental: [how it works](PLUGINS.md).
- **? Explain this page** on every page. Light, dark, and phone.

## Different for users of 1.1.0

No score changes. This was tested with invented data of 1.1.0: both versions calculated the same scores from it. Some figures count something else:

| Figure | 1.1.0 | 1.2.0 |
|---|---|---|
| Techniques the logs show | One number: visibility 1 or more | Two: **Visible** (3 or 4) and **Weak visibility** (1 or 2) |
| Several machine groups | The one number of DeTT&CT for all groups | The **best machine group**. The number for all groups is in the table of a result (opened line) and in the appendix of a report |
| **With a rule** | A score for all machine groups together | A rule with a score of 1 or more and its log, on at least one group |
| **Techniques** of all of ATT&CK | Parent techniques first, for example 172 | With sub-techniques, for example 472 |
| Percentages | 471 of 472 was 100% | 99.8% |
| **Logs to add** | Also techniques with a low score on some groups | Only techniques that are not visible |

The averages (visibility, score) and the count of the ways are the same.

- The pages have new places: [table in the changelog](CHANGELOG.md).
- **U** in the questions now means *Not my rule*. To take an answer back: **Undo**.
- After the update, press **Calculate** on the Map once if it says *Not calculated*. Old assessments and reports keep their results.

## Update

Make a backup first: [how to back up](faq.md#backup). Then, in the folder of `docker-compose.yml`:

```bash
curl -fsSLO https://github.com/abdullah-alsuwayhiri/kashif/releases/download/v1.2.0/docker-compose.yml
docker compose up -d
```

Full edition: `docker compose --profile full up -d`. If the `.env` file has a line `KASHIF_VERSION`, remove it.

**Back to 1.1.0**: it was tested, and 1.1.0 opens and changes data that 1.2.0 has used, with the same scores. It does not show the Environment reports and the data checks; they stay in the data folder.

## Known limits

- It uses **MITRE ATT&CK 18.1** (Enterprise). A later version of ATT&CK is not read. ICS and Mobile techniques are named, not counted.
- No user accounts. Keep it on one machine, or behind a login of your own.
- No rule is tested. A score says what was entered about a rule.
- The ways are a guide, not a measurement. The list is from MITRE and was written with the help of a language model.
- DeTT&CT's one number for all machine groups is a rounded average. It can be 0 although one group sees the technique a little.
- Plugins that write reports are experimental. Their interface may change.
