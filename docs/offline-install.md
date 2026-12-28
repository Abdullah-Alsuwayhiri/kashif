# Offline install (isolated networks)

Kashif needs no internet while it runs: ATT&CK 18.1 and the other reference data are built into the images.
For a machine with no internet access at all, make an **offline bundle** on a connected machine and copy it over.

## 1. Make the bundle (connected machine)

Needs Docker and a copy of this repository (or just `scripts/offline_bundle.sh`, `docker-compose.yml`,
`docs/offline-install.md`, `LICENSE` and `NOTICE`).

```bash
bash scripts/offline_bundle.sh lite          # or: full
```

This pulls the published images of the current version and writes, under `dist/`:

| File | Contents |
|---|---|
| `kashif-<version>-offline-lite.tar.gz` | the app image (about 600 MB unpacked) |
| `kashif-<version>-offline-full.tar.gz` | the app, PDF, ATT&CK Navigator and DeTT&CT Editor images |
| `….tar.gz.sha256` | checksum of the archive |

Inside the archive: `images.tar.gz`, `docker-compose.yml`, `.env` (image names, version, edition), `install.sh`,
`SHA256SUMS`, this guide, `LICENSE` and `NOTICE`.

To bundle images you built yourself (`docker-compose.build.yml`), build them first: the script uses local
images when they exist and only pulls missing ones.

## 2. Copy and check

Copy the archive and its `.sha256` file to the isolated machine (approved media, your transfer process), then:

```bash
sha256sum -c kashif-<version>-offline-lite.tar.gz.sha256
tar -xzf kashif-<version>-offline-lite.tar.gz && cd kashif-<version>-offline-lite
```

## 3. Install and start

Needs Docker with Compose v2 on the isolated machine.

```bash
./install.sh        # checks the files, loads the images, starts Kashif
```

Open http://127.0.0.1:8000/. Settings → Reference data shows ATT&CK 18.1 and every checksum as verified.

Configuration is the same as for a normal install: edit `.env` (for example `KASHIF_BIND` to reach Kashif from
other machines, or `KASHIF_DATA` to keep the data in a folder) and run `docker compose up -d` again.

## Upgrade

Make a bundle of the new version, copy it, run its `install.sh`. The Docker volume with your data, or your
`KASHIF_DATA` folder is kept; back it up first (see the [FAQ](faq.md#backup)).
