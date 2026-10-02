# Chromie# v2 architecture

## Architectural correction

V1 treated the workbench as recoverable state and allowed the runtime to disappear between executions. That made a historical archive or successful transfer look too much like live process authority.

V2 uses the opposite model:

> The workbench itself is persistent authority. Recovery is an explicit maintenance operation outside the normal launch path.

There is no automatic rehydration path in v2.

## Authority layers

1. **Canonical root authority**
   - Exact root: `/mnt/data/workspace/wow-private-server`.
   - `config/chromie.json` must name that same root.
   - Paths in the authority manifest are root-confined.
2. **Byte authority**
   - `config/authority.json` seals local executables by SHA-256.
   - Wine, Wow.exe, mariadbd, authserver, and worldserver must match their seals.
3. **Runtime authority**
   - Live ports/processes determine realm readiness.
   - Live X11 authentication determines display readiness.
   - Live process/window count determines client state.
   - `state/chromie-state.json` is bookkeeping, never proof.
4. **Control-plane authority**
   - Chromie# binds only `127.0.0.1:5290`.
   - Client launch is exposed only through `POST /api/v1/client/launch`.
   - No direct Wow.exe launch helper is provided.

## Workbench-local layout

```text
wow-private-server/
  backend/chromie_backend/
  scripts/chromie
  config/
    chromie.json
    authority.template.json
    authority.json            # LOCAL, gitignored
    mariadb.cnf               # LOCAL
    authserver.conf            # LOCAL
    worldserver.conf           # LOCAL
  runtime/                    # LOCAL executable assets
    mariadb/
    server/
    wine/
    client/
  state/                      # LOCAL mutable state
    mariadb/
    wine-prefix/
    x11/
    chromie-state.json
  logs/
  backups/
```

## Launch state machine

```text
canonical root
  -> authority sealed
  -> server bytes/config/DB state verified
  -> 3306 + 3724 + 8085 live
  -> Wine 11.18 seal/version verified
  -> Wow.exe seal + 3.3.5/build-12340 evidence verified
  -> realmlist points to 127.0.0.1
  -> authenticated X11 display selected
       prefer :88 only if it passes
       require MIT-MAGIC-COOKIE-1
       require xdpyinfo success
  -> existing session probe
       exactly 1 process + 1 window => reuse
       duplicates/inconsistency => fail
       none => launch through Chromie#
  -> exactly 1 Wow.exe + 1 visible World of Warcraft window
  -> client_session = running
```

## Failure discipline

Every missing local runtime component is terminal for that operation. V2 does not download a substitute, switch Wine versions, unpack an archived runtime, select an unauthenticated display, create an X server to mask a missing session, use a different WoW client, or bypass Chromie#.
