# Kashif 1.2.1

One fault corrected that gave a wrong result: machine groups in a file of rules.

## The fault

In an Excel or CSV file of rules, the cell *machine groups* was cut at spaces. "linux servers" became "linux" and "servers", without a warning. The rule then counted for the wrong machines. It was in
every version since 1.0.0. Rules that were entered in the form, and files whose group names have no space, are not affected.

## Now

- **Template for rules**: every machine group of your log sources has its own column. Pick *yes*.
- A name that no log source has: Kashif asks which groups it means, before anything is saved.
- Old files still work. Separate several groups with a comma, a semicolon, "|" or a new line, not with a space.
- A log-source file without machine groups gets one clear sentence, no "Traceback".

## Check your saved rules

Kashif changes no saved rule by itself.

1. Open **Rules**. If a rule has a machine group that is not in any log sources, a line says how many. Click the number, and correct the groups with **Edit**, or upload the file again.
2. **What Kashif cannot find:** a cut name whose every word is a real group. If you have the groups "linux", "servers" and "linux servers", a rule for "linux servers" was saved for "linux" and "servers", and
   both are real. If your groups have such names, compare those rules with your file, or upload the file again.
3. Then calculate the Map and the assessments again.

## Update

Make a backup first: [how to back up](faq.md#backup). Then, in the folder of `docker-compose.yml`:

```bash
curl -fsSLO https://github.com/abdullah-alsuwayhiri/kashif/releases/download/v1.2.1/docker-compose.yml
docker compose up -d
```

Full edition: `docker compose --profile full up -d`. If the `.env` file has a line `KASHIF_VERSION`, remove it.
