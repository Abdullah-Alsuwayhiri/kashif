# Known issue in Kashif 1.0.0: an assessment can show another assessment's results

Status: confirmed on the published 1.0.0 image. Fixed in 1.1.0. Old results are not corrected by an
update: check them as described here.

## What goes wrong

Kashif keeps the output of each DeTT&CT command and uses it again when the same command runs on the same files. In
1.0.0 it can file an output under the wrong command, and a later assessment then gets files of an **earlier** one:

- a **second threat on the same log sources** can show the first threat's techniques and numbers;
- the same threat on **other log sources** can show the first log sources as "available" or "missing";
- a **coverage** run can stop with an error.

In the first two cases there is **no error message**: the run is marked as done. Reports, layers and exports made from
such a run have the same wrong content. The first assessment in a new installation is not affected.

DeTT&CT itself is not at fault, and your own files (log sources, scores, rules, threats) are not changed.

## Was a past assessment affected?

[`check_old_runs.py`](../scripts/check_old_runs.py) reads the run records and changes nothing. It works in 1.0.0 and after an update. In the folder of
your `docker-compose.yml`:

```bash
curl -fsSLO https://raw.githubusercontent.com/abdullah-alsuwayhiri/kashif/v1.1.0/scripts/check_old_runs.py
docker compose exec -T kashif python - < check_old_runs.py
```

It lists every run that took in files of an earlier run ("MAKE AGAIN"). A listed run *can* still be right, because the
old file sometimes has the same content; the script cannot tell, so treat all listed runs as unreliable.

By hand: open the run's `commands.json`. A step with `reused_from` whose `files` list has any file other than the name
after `-of` in its `command` is the sign. A file ending in `_1.json` in the run's `output/` folder is a sign too, but
**its absence proves nothing**.

A quick look also helps: does the results page list the techniques of the threat you chose?

## What to do

If you update, start with step 2. If you stay on 1.0.0, start with step 1.

1. Stop the reuse. This removes only saved copies that Kashif can make again; your data and past runs stay:

   ```bash
   docker compose exec kashif sh -c 'rm -rf /data/cache/outputs && touch /data/cache/outputs'
   ```

   The empty file in the place of the folder keeps 1.0.0 from saving outputs again. Every run then takes its full time.
2. Make every listed assessment and coverage run again.
3. Replace reports and exports that were made from a listed run.

## How this was checked

The published image (digest `sha256:119b5873…30aa4b`), one set of log sources, threats A, B, C, then A again:

| | A | B | C | A again |
|---|---|---|---|---|
| 1.0.0 | right | **wrong** (A's techniques) | **wrong** (A's techniques) | right, but with files of an earlier run |
| 1.0.0 after step 1, same data folder | right | right | right | right |

The fault depends on timing, so another machine can show it in other runs. The Lite image was tested; the Full edition
uses the same app image.

## Cause, for developers

Six DeTT&CT commands run at the same time in one `output/` folder. `engine/runs.py` (`_execute`) took "what is new in
the folder" as the files of a command, so a command could be credited with a neighbour's file, and saved it in the cache
under its own key. In a later run the old file came back first; DeTT&CT then found the name taken and wrote `NAME_1`
(DeTT&CT 2.0.0 and 2.2.0: `file_output.py`, `write_file` and `get_non_existing_filename`). The fix gives every command
a private working folder. Test: `app/tests/test_parallel_steps.py`.
