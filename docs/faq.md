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
exact commands (Runs → a run → Files), so you can repeat it outside Kashif.

**Can I use my existing DeTT&CT files?**
Yes. Upload a data-source file under Log sources, a group file as a threat, or a technique file under
Expert tools. Files Kashif writes open in the DeTT&CT Editor and command line.

**What do visibility and detection mean?**
*Visibility*: could your logs show the technique if it happened? It comes from which log sources you have. The
data quality you give them is not part of that number: DeTT&CT only looks at whether a source is there (a quality
above 0). *Detection*: would one of your rules raise an alert for it? It is filled in from the highest-scored of your
rules for the technique, and you can change it. Both use DeTT&CT's scales (visibility 0–4, detection −1 to 5); the score guide on each
screen explains every value.

**Where do the percentages come from?**
They are Kashif's. DeTT&CT gives every technique a score and no percentage. Kashif takes the average of those scores
as a share of the maximum (visibility 4, detection 5; a detection of −1 counts as 0). A technique with several rules
has the score of the highest one, because an average would go down when you add a rule.

**I have several machine groups. Which score is shown?**
DeTT&CT's: the rounded average of the groups that have a score. The score of each group stands beside it, for example
"2 (workstations 3, servers 1)". A group without any log source is named, because no number says anything about it.

**Why is a technique "not counted"?**
It can only happen on platforms for which you have no machine group, for example macOS. If you do have such machines,
add the group to your log sources.

**Why are some techniques "outside Enterprise ATT&CK"?**
Some groups and campaigns in ATT&CK also use techniques of ATT&CK for ICS or Mobile. Kashif shows their official
names but lists them apart and does not count them in Enterprise averages or matrices.

**Does Kashif write or deploy detection rules?**
No. It shows SigmaHQ rules that cover a gap as suggestions to read. Nothing is applied without you.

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

To go back to 1.0.0, put the `docker-compose.yml` of 1.0.0 back, run `docker compose up -d`, and then restore the backup you made before the update.

**How do I upgrade?**
The version is written in `docker-compose.yml`. Make a backup, download the file of the new version into the same folder and run
`docker compose up -d` (Full: `docker compose --profile full up -d`). If your `.env` has a line `KASHIF_VERSION`, remove it. Your data stays in
the same volume or folder. The README has the command.

**Can several people use it?**
Not with separate accounts yet. Kashif has no login, so if you expose it on a network put it behind your
reverse proxy with single sign-on (see the README).

**Can I remove the sample data?**
Yes: Home → "Remove sample data". It removes exactly what the sample added, nothing with the same name that you
made yourself.
