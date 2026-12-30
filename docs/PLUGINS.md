# Plugins (for the administrator)

A plugin adds something to Kashif without a change in Kashif's code. There are two ways, and they are not equally safe:

| | A plugin that writes a report | A rule source |
|---|---|---|
| What it does | Reads parts of your data and writes a report, which stands on the page Reports | Adds your own collection of detection rules |
| What it is | A folder with `manifest.json` and `main.py` | A Python module |
| Where it runs | In a process of its own, with limits | **Inside Kashif, with full access to Kashif and its data** |
| Who decides | You approve each one in Settings, and each part of the data | Whoever sets `KASHIF_PLUGINS` |
| To write one | [PLUGIN_INTERFACE.md](PLUGIN_INTERFACE.md) | "Write a rule source" below |

**Read this first.** Both are program code. Only the administrator of the machine can install one, by putting files on that machine. **Kashif has no page to upload a
plugin, on purpose.** Install only code you have read or trust. The limits around a report plugin stop mistakes. They do not stop a plugin that was written to do
harm: [SECURITY.md](SECURITY.md) shows how one gets out.

## Install a plugin that writes a report

1. Put its folder into a folder on the machine, for example `report-plugins/hello-report` next to `docker-compose.yml`.
2. Make a file `docker-compose.override.yml` beside it. Docker Compose reads it by itself. When you build from source, add it to `COMPOSE_FILE`.

   ```yaml
   services:
     kashif:
       volumes:
         - ./report-plugins:/srv/plugins:ro
   ```

   Kashif looks in `/srv/plugins`. For another place, set `KASHIF_PLUGIN_DIR`. Mount it read-only (`:ro`).
3. `docker compose up -d`. Then open **More → Settings → Plugins**, and press **Turn on** under "From somebody else".
4. Read what the plugin asks for, tick what it may read, and press **Approve plugin**.

A new plugin in the folder needs no restart: press **Reload plugin folder**. When any file of an approved plugin changes, its approval ends, and Settings says what is new.
To turn one off, end its approval or take its folder away. The reports it made stay.

If you already mount a folder with rule sources at `/srv/plugins`, both can live there: Kashif looks only at folders with a `manifest.json` for reports, and names
any other folder as left out.

The plugins that come with Kashif are on from the start. You can turn each one off in Settings.

## Install a rule source

1. Put the file in a folder on the machine, for example `plugins/acme_rules.py` next to `docker-compose.yml`.
2. Make a file `docker-compose.override.yml` beside it (Docker Compose reads it by itself; when you build from source with
   `COMPOSE_FILE=docker-compose.build.yml`, add it there: `docker-compose.build.yml:docker-compose.override.yml`):

   ```yaml
   services:
     kashif:
       environment:
         KASHIF_PLUGINS: acme_rules            # module names, comma-separated
         PYTHONPATH: /srv/app:/srv/plugins
       volumes:
         - ./plugins:/srv/plugins:ro
   ```
3. `docker compose up -d`. The source is listed in Settings under "Published rules", and can be ticked on the page
   **Published rules**.

To remove it, take it out of `KASHIF_PLUGINS` and start again. Rules you marked from it stay in your rule sets, as
rules of your own.

## Write a rule source

```python
KASHIF_INTERFACE = 1  # the version of the plugin interface this file was written for


def rules(core):
    """Called once, when the rules are needed first. core = Kashif's read-only reference data folder."""
    return [
        {
            'id': '0f6f3c0e-3f0c-4c0b-9b0a-3f1d2a7c1e01',  # must never change: it ties a marked row to the rule
            'title': 'Office program starts a shell',
            'techniques': ['T1204.002', 'T1059.001'],  # ATT&CK 18.1 IDs; others are ignored
            'platforms': ['Windows'],  # ATT&CK platform names; [] = "platform not stated", then never hidden
            'logs': 'Process creation',
            'level': 'high',  # as your collection words it, or
            'type': '',  # a type instead of a level (Splunk: TTP, Anomaly, Hunting)
            'description': 'Word, Excel or Outlook starts cmd or PowerShell.',
        }
    ]


def register(kashif):
    kashif.add(
        kashif.RuleSource(
            id='acme',
            name='Acme',
            ref='Acme',  # one word; the note of a marked rule becomes "Acme <id>"
            licence='Own rules',
            commit='2026-12',  # the version of your rules
            url='https://git.example.internal/rules',
            rules=rules,
            mark=' (Acme)',  # put behind the title, so the same title in two sources stays two rules
        )
    )
```

IDs are UUIDs; for another form give `id_pattern` (a regular expression).

| Kind | What it is | Used by |
|---|---|---|
| `kashif.RuleSource` | a collection of detection rules | Published rules |
| `kashif.Drafter` | a function that drafts report text | report page |
| `kashif.Query` | a query text for a product and what its result columns mean | **nothing yet**: accepted and kept for a later version |

## When a rule source has an error

Each one is loaded on its own. One that has an error, uses a name that is taken, or was written for another
`KASHIF_INTERFACE` is left out; Settings and the page **Published rules** name it and say why; everything else keeps working. The
same holds when its rules cannot be read later. Kashif cannot protect itself from a plugin that never returns.
