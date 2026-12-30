# FAQ

**Does Kashif send any data out of my machine?**
No. There is no telemetry, no update check and no call to an online service while it runs. ATT&CK and the other
reference sets are inside the image. The only network traffic is between the Kashif containers.

**Do I need internet to install it?**
Only to pull the images once. For an isolated network, make an offline bundle on a connected machine and copy
it over: see [offline-install.md](offline-install.md).

**Lite or Full?**
Start with Lite: it has everything needed for assessments and reports, in one container. Full adds a PDF made
on the server and the official ATT&CK Navigator and DeTT&CT Editor for people who already use them. Both use
the same data, so you can switch at any time.

**Is the result the same as running DeTT&CT myself?**
Yes. Kashif runs the official DeTT&CT 2.2.0 command line, unchanged, and the test suite compares its outputs
with outputs made by hand with the DeTT&CT command line from the same inputs. Every run keeps its inputs and the
exact commands (More → Runs → a run → Files), so you can repeat it outside Kashif.

**Can I use my existing DeTT&CT files?**
Yes. Upload a data-source file under Log sources, a group file as a threat, or a technique file under
More → Score files. Files Kashif writes open in the DeTT&CT Editor and command line.

**What do visibility and score mean?**
*Visibility* (0 to 4): could the collected logs show the technique? DeTT&CT counts how many of the logs that the technique needs are collected. The
quality of the logs is not part of that number. *Score* (0 to 5, or none): how good is the rule for it? A person gives it. An assessment takes the score
of the highest rule of the technique, and it can be changed there. The **?** beside a score explains every value.

**What does "Not visible" mean?**
No collected log shows the technique, on any machine group. It does not mean that somebody was attacked, and a technique that is visible is not
a technique that is stopped. All words are in the [user guide](user-guide.md#words).

**The logs changed. Why does the map not change?**
Opening a page never starts a calculation. The map keeps its numbers and says *Outdated* until **Update** is pressed.

**Why does a technique have a number for each machine group?**
Because one number for all of them can hide a gap. DeTT&CT's average leaves out a group without a log. The pages show each group instead: "workstations 4, servers: no logs".

**Where do the percentages come from?**
They are Kashif's. DeTT&CT gives every technique a score and no percentage. Kashif takes the average of those scores
as a share of the maximum (visibility 4, score 5; no score counts as 0). A technique with several rules
has the score of the highest one, because an average would go down when you add a rule.
100% means all of them and 0% means none. When one is missing it is 99.8%, or "more than 99%".

**There are several machine groups. Which visibility counts?**
The one of the best machine group: on the Map, in a result and in a report. *All machines together* is DeTT&CT's one number, the rounded average of the groups that have a
score. It stands in the opened line of a technique in a result and in the appendix of a report, and the averages use it.

**Why is a technique "not counted"?**
It can only happen on platforms for which you have no machine group, for example macOS. If you do have such machines,
add the group to your log sources.

**Why are some techniques "outside Enterprise ATT&CK"?**
Some groups and campaigns in ATT&CK also use techniques of ATT&CK for ICS or Mobile. Kashif shows their official
names but lists them apart and does not count them in Enterprise averages or matrices.

**Where did the "ways" number come from, and why is my technique not in it?**
It comes from the answers to the questions about the ways: which of MITRE's known ways does a rule find? A technique without an answer is not in the count.
The count never changes a score.

**Does Kashif write or deploy detection rules?**
No. It shows rules that Sigma and Splunk publish for a gap, as suggestions to read. Nothing is applied without you.

**Which ATT&CK version?**
ATT&CK 18.1, pinned, because DeTT&CT 2.2.0 is built for it. A newer version will come with a newer DeTT&CT.

<a id="backup"></a>
**Where is my data and how do I back it up?**
In the folder you gave in `KASHIF_DATA`, or in a Docker volume (its name is normally `kashif_kashif-data`). It is a git repository: every save is a
version. This makes a backup for both, on Linux and Windows. Run it in the folder of your `docker-compose.yml` while Kashif is running and
nobody is saving:

```bash
docker compose exec -T kashif tar czf /tmp/kashif-data.tgz -C /data .
docker compose cp kashif:/tmp/kashif-data.tgz .
```

You now have the file `kashif-data.tgz`. Look inside with `tar tzf kashif-data.tgz`: it must list your files. *An older version of this page had a
command that could make an empty backup. Please make a new one.*

**How do I put a backup back?**
This **deletes** what is in Kashif now and puts the backup in its place:

```bash
docker compose cp kashif-data.tgz kashif:/tmp/kashif-data.tgz
docker compose exec -T kashif sh -c "find /data -mindepth 1 -delete; tar xzf /tmp/kashif-data.tgz -C /data"
docker compose restart
```

To go back to an older version, put the `docker-compose.yml` of that version back, run `docker compose up -d`, and then restore the backup you made before the update.

**How do I upgrade?**
The version is written in `docker-compose.yml`. Make a backup, download the file of the new version into the same folder and run
`docker compose up -d` (Full: `docker compose --profile full up -d`). If your `.env` has a line `KASHIF_VERSION`, remove it. Your data stays in
the same volume or folder. The README has the command.

**Can several people use it?**
Not with separate accounts yet. Kashif has no login, so if you expose it on a network put it behind your
reverse proxy with single sign-on (see the README).

**Can I remove the sample data?**
Yes: **Map → Remove**. It removes exactly what the sample added, nothing with the same name that you
made yourself.
