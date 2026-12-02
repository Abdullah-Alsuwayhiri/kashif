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
Yes. Kashif runs the official DeTT&CT 2.0.0 command line, unchanged, and the test suite compares its outputs
with outputs made by hand with the DeTT&CT command line from the same inputs. Every run keeps its inputs and the
exact commands (Runs → a run → Files), so you can repeat it outside Kashif.

**Can I use my existing DeTT&CT files?**
Yes. Upload a data-source file under Log sources, a group file as a threat, or a technique file under
Expert tools. Files Kashif writes open in the DeTT&CT Editor and command line.

**What do visibility and detection mean?**
*Visibility*: could your logs show the technique if it happened? It comes from which log sources you have and
their quality. *Detection*: would one of your rules raise an alert for it? It comes from the scores you give, or
from your rules list. Both use DeTT&CT's scales (visibility 0–4, detection −1 to 5); the score guide on each
screen explains every value.

**Why are some techniques "outside Enterprise ATT&CK"?**
Some groups and campaigns in ATT&CK also use techniques of ATT&CK for ICS or Mobile. Kashif shows their official
names but lists them apart and does not count them in Enterprise averages or matrices.

**Does Kashif write or deploy detection rules?**
No. It shows SigmaHQ rules that cover a gap as suggestions to read. Nothing is applied without you.

**Which ATT&CK version?**
ATT&CK 16.1, pinned, because DeTT&CT 2.0.0 is built for it. A newer version will come with a newer DeTT&CT.

**Where is my data and how do I back it up?**
In the data folder (`KASHIF_DATA`, or the `kashif-data` Docker volume). It is a git repository: every save is a
version. Back it up like any folder, for example
`docker run --rm -v kashif-data:/d -v "$PWD":/b alpine tar czf /b/kashif-data.tgz -C /d .`.

**How do I upgrade?**
`docker compose pull && docker compose up -d`. Your data folder is not touched by an upgrade.

**Can several people use it?**
Not with separate accounts yet. Kashif has no login, so if you expose it on a network put it behind your
reverse proxy with single sign-on (see the README).

**Can I remove the sample data?**
Yes: Home → "Remove sample data". It removes exactly what the sample added, nothing with the same name that you
made yourself.
