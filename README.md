# WoW All-in-One :: Chromie# v2

Chromie# v2 is a workbench-local World of Warcraft 3.3.5a private-server runtime.

**Version 1 is retired as a failed architecture.** V1 treated the runtime as something that could be reconstructed or rehydrated on demand. V2 reverses that assumption: the canonical workbench is persistent authority.

## Canonical root

```text
/mnt/data/workspace/wow-private-server
```

Heavy/runtime state stays local beneath the workbench:

```text
runtime/
  mariadb/
  server/
  wine/
  client/
state/
  mariadb/
  wine-prefix/
  x11/
  chromie-state.json
logs/
backups/
config/
  chromie.json
  authority.json
```

No v2 code downloads, reconstructs, extracts, or silently substitutes these assets. Missing local authority is a hard gate failure.

## Control-plane contract

Chromie# owns the launch path and binds only to `127.0.0.1:5290`.

Primary API:

- `GET /api/v1/health`
- `GET /api/v1/status`
- `POST /api/v1/authority/verify`
- `POST /api/v1/server/start`
- `POST /api/v1/server/stop`
- `POST /api/v1/client/preflight`
- `POST /api/v1/client/launch`

`/client/launch` is the only supported client launch path. It reuses one healthy existing session, rejects duplicates, verifies the authenticated X11 display and MIT-MAGIC-COOKIE-1, validates the sealed qemu32 Wine 11.18 launcher, validates the sealed ChromieCraft build-12340 Wow.exe, verifies the local realm, and only then starts the client.

## First local setup

This repository intentionally does not ship the WoW client, Wine distribution, MariaDB distribution, Trinity/AzerothCore binaries, database state, or credentials.

```bash
cd /mnt/data/workspace/wow-private-server
./scripts/chromie init-layout
cp config/authority.template.json config/authority.json
# Put already-authorized local assets under runtime/ and DB state under state/.
./scripts/chromie seal-authority
./scripts/chromie verify
./scripts/chromie serve
```

Once sealed, any byte drift fails preflight until the operator explicitly reseals.

## V2 guarantees

1. Canonical-root identity is explicit.
2. Runtime assets are local, persistent, and never rehydrated automatically.
3. Chromie# is the control-plane authority.
4. API binds loopback-only.
5. Live probes, not stale state files, determine readiness.
6. :88 is preferred only when it is actually authenticated.
7. MIT-MAGIC-COOKIE-1 is checked before client launch.
8. The qemu32 Wine launcher must be sealed and report Wine 11.18.
9. Wow.exe must be sealed and contain build-12340/3.3.5a evidence.
10. One healthy WoW session is reused; duplicates are rejected.
11. Local realm ports 3306, 3724, and 8085 must be live before launch.
12. Secrets are not committed or emitted in ordinary diagnostics.

See `docs/V2_ARCHITECTURE.md` and `docs/MIGRATION_FROM_V1.md`.
