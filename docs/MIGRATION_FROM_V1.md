# V1 -> V2 migration

V1 is considered failed and should not be promoted.

## Discarded v1 behavior

- automatic runtime rehydration during ordinary startup,
- treating archive/transfer presence as live-runtime proof,
- assuming `:88` exists because it was historically canonical,
- direct Wow.exe launch paths,
- stale state files as evidence of a running client,
- silent runtime or display substitution.

## Retained data

Only already-authorized local files and persistent state are retained as data. They move into the v2 workbench layout and are sealed in place.

## Migration procedure

1. Place the v2 checkout at `/mnt/data/workspace/wow-private-server`.
2. Run `sh scripts/chromie init-layout`.
3. Move the authorized MariaDB, server, Wine, and ChromieCraft files into `runtime/`.
4. Keep the real MariaDB datadir under `state/mariadb/`.
5. Keep the Wine prefix under `state/wine-prefix/`.
6. Put deployment configs under `config/`.
7. Copy `config/authority.template.json` to local `config/authority.json`.
8. Adjust paths only to match the actual local layout.
9. Run `sh scripts/chromie seal-authority`.
10. Run `sh scripts/chromie verify`.
11. Start the API with `sh scripts/chromie serve`.
12. Use `POST /api/v1/client/launch` to launch World of Warcraft.

This migration is one-way at the architecture level. There is no compatibility switch that re-enables v1 rehydration.
