# Plugins (for the administrator)

A plugin is a Python module that adds something to Kashif without a change in Kashif's code, for example your own
collection of detection rules.

**Read this first.** A plugin is program code with full access to Kashif and its data. Only the administrator of the
machine can install one, by putting a file on that machine. **Kashif has no page to upload a plugin, on purpose.** Install
only code you have read or trust.

## Install one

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
3. `docker compose up -d`. The source is listed in Settings → Rule sources and plugins, and can be ticked on the page with
   rule suggestions.

To remove a plugin, take it out of `KASHIF_PLUGINS` and start again. Rules you marked from it stay in your rule sets, as
rules of your own.

## Write one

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
| `kashif.RuleSource` | a collection of detection rules | rule suggestions |
| `kashif.Drafter` | a function that drafts report text | report page |
| `kashif.Query` | a query text for a product and what its result columns mean | **nothing yet**: accepted and kept for a later version |

## When something goes wrong

Each plugin is loaded on its own. One that has an error, uses a name that is taken, or was written for another
`KASHIF_INTERFACE` is left out; Settings and the page with rule suggestions name it and say why; everything else keeps working. The
same holds when its rules cannot be read later. Kashif cannot protect itself from a plugin that never returns.
