# The interface for plugins that write a report, version 1.0

**This interface is experimental.** It and the data it hands over ([PLUGIN_DATA.md](PLUGIN_DATA.md)) may change in any release until a plugin that brings data in works on
them, and plugins of two authors use them. The [changelog](CHANGELOG.md) says what changed. After that, nothing written in these two documents is removed or
gets another meaning without 12 months of notice. Only these two documents are promised; everything else in Kashif may change at any time.

For rule sources, the other kind of plugin, and for how to install one, see [PLUGINS.md](PLUGINS.md).

## The idea

A plugin is a folder with two files: `manifest.json` and `main.py`. When a person presses "Make the report", Kashif

1. makes an empty work folder and writes what the person chose and the approved parts of the data into it, as JSON;
2. starts `main.py` in a process of its own, with limits;
3. reads the one file the plugin leaves, checks every field, **writes the scores into it**, and keeps the result.

A plugin never writes a score. In a column for visibility it says *which technique* the cell is about, and Kashif puts the number there. So a report cannot show a
number that Kashif does not have.

## Start

Copy `examples/plugins/hello-report`, change it, and try it without Kashif running:

```
cd app
python -m kashif.plugin_check ../examples/plugins/hello-report
python -m kashif.plugin_check ../examples/plugins/hello-report --answer answer.json
```

It prints `passed`, or the sentences the page would show. It uses invented data, which you can read in `app/kashif/plugin_sdk/sample/`.

## manifest.json

```json
{
  "id": "hello-report",
  "name": "Hello report",
  "version": "1.0.0",
  "author": "Your name",
  "licence": "MIT",
  "about": "One line that says what a person gets.",
  "needs": {"interface": "1.0", "data": "1.0", "experimental": true},
  "kind": "report",
  "reads": ["rules", "scores"],
  "proposes": [],
  "takes": [],
  "params": [{"name": "environment", "type": "environment", "label": "Log sources and rule set"}],
  "limits": {"seconds": 10}
}
```

- `id`: lower-case letters, digits and `-`, the same as the name of the folder.
- `needs.experimental` has to be `true`: it says that you read the first paragraph of this page.
- `reads`: names of parts from [PLUGIN_DATA.md](PLUGIN_DATA.md). The person approves them one by one, so a part may be missing. Ask for what you use and nothing more.
- `proposes` and `takes`: empty lists. See "Planned, not built".
- `limits.seconds`: 1 to 300; 30 when you leave it out. It is the only key you may leave out.
- An unknown key is an error, so that a typing mistake does not go unseen.

What a person can choose (`params`):

| `type` | More keys | The plugin gets |
|---|---|---|
| `environment` | none; at most one | `{"log_sources": name, "rules": name}`. The data then holds only this pair. |
| `choice` | `choices`: pairs `[value, words]`; `default` | the value |
| `number` | `min`, `max`, `default`: whole numbers | a whole number |
| `flag` | `default`: true or false | true or false |
| `text` | `default` | one line, at most 200 characters |

Each also has `name` (lower-case letters, digits, `_`) and `label` (what the page says). Columns with scores need an `environment`.

## What the plugin finds

It starts in its work folder:

```
in/request.json          {"interface": "1.0", "data": "1.0", "params": {...}}
in/data/<part>.json      one file for each approved part
in/files/                empty, kept for later
out/                     the only place where it may write
```

The answer goes into `out/response.json`. `kashif_plugin`, a small helper that Kashif puts on the path, does the reading and writing; `hello-report` shows it.
You do not have to use it.

The plugin has Python 3.12 with its standard library and nothing else. The folder of the plugin is on the path, so `main.py` can import its own files.

| Limit | |
|---|---|
| Time | `limits.seconds` |
| Memory | 512 MB |
| One file, also what it prints | 5 MB |
| At the same time | two plugins; a third one waits up to a minute |

It is stopped at once when it opens a connection, starts a program, writes outside `out/`, or reads in Kashif's data folder. [SECURITY.md](SECURITY.md) says what that
protects from, and what not.

## The answer

```json
{
  "interface": "1.0",
  "title": "What my rules name",
  "sections": [{"id": "all", "title": "All of them", "blocks": [], "new_page": false, "closed": false}],
  "proposals": [],
  "downloads": [{"name": "all-rules", "format": "csv", "table": "t1"}]
}
```

Or, when it cannot help: `{"error": "One sentence for the person."}`

`new_page`: on paper this section starts on a new page. It may be left out. When a section has it, the page also offers to print only what stands before it.

`closed`: only the title of the section is shown, and it opens with a click, on the page and in the file. Closed, only its title is printed. It may be left out.

| Block | Fields |
|---|---|
| `text` | `text`. An empty line starts a new paragraph. |
| `note` | `level` (`info` or `warning`), `text`, and, if you want, `opens` and `action` |
| `list` | `items`: a list of texts |
| `figure` | `label`, and `count_rows_of`: the ID of a table, whose rows Kashif counts. Or `label`, `value` (a whole number) and `source`: a sentence that says what you counted, or an empty text. Percent is refused. |
| `table` | `id`, `columns`, `rows`, and, if you want, `title`, `show` and `print_rows` |

Every text is plain text. HTML and Markdown are shown as they are written. A technique ID in a text becomes a link on the page.

`opens`: the ID of a section of this answer. The note gets a link that opens it.

`action`: Kashif draws a button in the note that does what the note asks for. It needs a parameter of the type `environment`. `calculate`: calculate
again and make the report again. `scores`: open the saved scores of the pair. `review`: open the first log that nobody reviewed.

`title` of a table stands over it in bold.

`show`: `open` (the default); `closed`: it opens with a click; `download`: only the CSV file.

`print_rows`: how many rows go on paper and into the file, all when it is left out. Kashif says under the table how many are left out.

A column is `{"key": "t", "title": "Technique", "kind": "technique"}`. A row is an object with one value for each key; a key that is missing or `null` is an empty cell.

| `kind` | The plugin writes | Kashif shows | It needs |
|---|---|---|---|
| `technique` | `"T1059.001"` | ID, name, link | |
| `visibility` | a technique ID | DeTT&CT's visibility. With two to four machine groups the page has one column for each of them, with the name of the group as title; with more groups they stand in one cell when they differ | `scores` |
| `detection` | a technique ID | the saved detection score | `scores` |
| `rule_score` | a technique ID | the score of the best rule, with its name | `scores` |
| `ways` | a technique ID | for example "2 of 5 ways" | `ways` |
| `attack_groups` | a technique ID | how many ATT&CK groups use it | `reference.attack` |
| `sigma_count` | a technique ID | how many published rules name it, with a link | `reference.sigma` |
| `quality` | `{"log": name, "group": name}`, or a list of them | the five quality scores, "?" for one nobody reviewed; for a list, by machine group | `log_sources` |
| `log_source` | `{"log": name}` | the name, with a link when it is collected | `log_sources` |
| `rule` | `{"tool": name, "name": name}` | the name, with a link | `rules` |
| `look` | one of `{"rule": ...}`, `{"log_source": ...}`, `{"technique": ...}`, `{"scores": technique ID}` | a link to the page where a person corrects it, for example “Look at the rule” | |
| `machine_groups` | a name or a list of names | the names | `log_sources` |
| `text` | a text, or `{"text": short, "more": long}` | the text; the long one opens in the row | |
| `tag` | `[level, words]` or a list of them; level `ok`, `info`, `warning` or `bad` | a small label | |
| `count` | a whole number from 0, or `[[group, number], ...]` | the number, or one for each machine group | |

Limits: 200 blocks, 5,000 rows and 20 columns in a table, 2,000 characters in a cell, 20,000 in a text, 500 items in a list, 20 downloads. A technique without
scores in the data cannot stand in a score column: it cannot happen on these machines.

## When something goes wrong

Kashif goes on in every case, and nothing is kept. The page says what happened, and shows the last 2,000 characters the plugin printed. The log of Kashif gets
the ID of the plugin, the word on the left and the seconds, never what it printed.

| | |
|---|---|
| `bad_manifest`, `wrong_version` | The folder is left out; Settings says why. |
| `off`, `not_approved`, `changed` | It may not run: turned off, not approved, or its files changed since the approval. |
| `busy` | Two others were working for a whole minute. |
| `timeout`, `too_much` | Over a limit. |
| `blocked` | It tried something that is not allowed. |
| `crashed` | It ended with an error. |
| `bad_response` | The answer does not fit this page. The first three reasons are named. |
| `said_no` | Its own `error` sentence. |

## Planned, not built

These names are taken, so that they can get their meaning later without breaking a plugin. Today they are refused with "This comes in a later version of Kashif."

- **Files for a plugin** (`takes`, `in/files/`): a person uploads a file, Kashif reads it with its own careful readers, and the plugin gets the content.
- **Proposals** (`proposes`, `proposals`): a plugin suggests a change, for example to log sources. Kashif checks it and shows it, and a person saves it or not.
- **Kinds** `import` (brings data in) and `source` (a collection of rules).
- **Parts of the data**: `threats`, `assessments`, `reports`, `reference.sigma.full`, `sigma_mine`.

What no plugin will do: react when something is saved, add to Kashif's own pages, keep something between two runs, or work longer than five minutes.
