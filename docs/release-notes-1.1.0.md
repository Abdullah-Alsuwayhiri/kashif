# Kashif 1.1.0

## If you use 1.0.0, read this first

**Kashif 1.0.0 has a serious fault: an assessment can show the results of another one, without an error message.**

It can happen when you make a second assessment. For example, a second threat on the same log sources can show the techniques and
the numbers of the first threat. Reports and exports made from it are wrong too. The first assessment in a new installation is not
affected. Your own files (log sources, rules, threats) are not changed by the fault.

It is fixed in this version. Old results are not corrected by the update, so please:

1. Update (see below).
2. Find the results that may be wrong. [How to check and what to do](known-issue-1.0.0.md) explains it, with a small script that only reads.
3. Run those assessments again, and replace the reports made from them.

## Also wrong in 1.0.0, and fixed

- With several machine groups, Kashif showed the highest score. It now shows the score that DeTT&CT gives.
- A score could go back to an older one in the DeTT&CT Editor, when a technique had two scores on the same day.
- A visibility score that you typed could get lost or be ignored.
- Two people who saved at the same moment could lose one of the two changes.

## What is new

- **What do your rules really catch?** One attack can be done in several ways. Kashif asks you, one question at a time, which ways each
  rule catches. You see "2 of 6 ways" beside the score, and the open ways are your gaps.
- **Read a threat report.** Kashif finds the ATT&CK techniques in a PDF, text or HTML report, and in STIX, Attack Flow, MISP and Navigator files.
- **Start from your products.** Tick "Windows Security log" or "Sysmon", and the log sources are ticked for you.
- **Rule sets.** Keep more than one list of rules, for example one for each site.
- **Edit the scores in the DeTT&CT Editor** and bring them back.
- **Splunk's public rules**, beside Sigma's, as ideas for your gaps.
- **A clearer report**: a summary on page 1, a simple table, and the details for the technical team at the end.
- **Help on the page**: a small guide opens the first time, and every score has a **?**.
- **Newer data**: ATT&CK 18.1, DeTT&CT 2.2.0 and ATT&CK Navigator 5.3.2.

Everything that changed is in the [changelog](CHANGELOG.md).

## Update from 1.0.0

Your data stays in the same place. Make a backup first: [how to back up](faq.md#backup). Then, in the folder of your `docker-compose.yml`,
download the new file and start again:

```bash
curl -fsSLO https://github.com/abdullah-alsuwayhiri/kashif/releases/download/v1.1.0/docker-compose.yml
docker compose up -d
```

If you use the Full edition, write `docker compose --profile full up -d`. If your `.env` file has a line `KASHIF_VERSION`, remove it.

After the update, old results keep their old numbers. When you run an assessment again, the numbers can differ: the faults above are fixed, and
ATT&CK is newer. For example, the group FIN7 had 52 techniques in 1.0.0 and has 67 now.

## Known limits

- Kashif has no user accounts. Keep it on your own machine or behind a login of your own.
- The count of ways is a guide, not a measurement. The list of ways is MITRE's and was written with the help of a language model.
- To go back to 1.0.0 you need the backup you made before the update.
