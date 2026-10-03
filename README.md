# WoW All-in-One :: Chromie# v2

Chromie# v2 is a workbench-local World of Warcraft 3.3.5a private-server runtime.

Version 1 is retired as a failed architecture. The first v2 rewrite removed automatic rehydration but still assumed a permanently extracted runtime tree. The filesystem-image revision removes that remaining duplication: runtime authority is stored as sealed local SquashFS layers and mounted on demand.

## Canonical root

```text
/mnt/data/workspace/wow-private-server
```

The canonical root owns control software, immutable images, mutable state, and mount points:

```text
images/
  workbench-base.squashfs
  qemu32-wine1118.squashfs
  qemu32-noble-i386-graphics.squashfs
mount/
  layers/
    base/
    qemu32/
    graphics/
  runtime/                         # writable OverlayFS view
state/
  runtime-overlay/
    upper/
    work/
  wine-prefix/
  x11/
  chromie-state.json
config/
  chromie.json
  authority.json
logs/
backups/
```

At runtime Chromie# mounts the three immutable images read-only, then presents them through OverlayFS in this precedence order:

```text
graphics : qemu32 : base
```

The persistent OverlayFS upper layer is stored under `state/runtime-overlay/upper`. Runtime writes therefore survive without modifying the sealed images.

No normal startup path downloads, reconstructs, extracts, or silently substitutes a runtime.

## Image provenance

The image set is built from already-validated authorities:

- Base Workbench TAR: SHA-256 `af52b4bd079439f3c99253a9c22ce2377f2055c1c08ae68abc22dc165499aa05`
- qemu32 Wine 11.18 runtime TAR.ZST: SHA-256 `123407bd54f8d66cfcac0c687936a4a472d8a19ba8921f9d3fef9ff396e7cb8d`
- Noble i386 graphics overlay TAR.ZST: SHA-256 `4782683ddcc0e86413041cc2ba79f319a577b061d9bd496f0b812dd5a369efca`
- ChromieCraft `Wow.exe`: SHA-256 `aa63a5750d60ef16746c686b3d5e26876d98953eab08b1c026cd0faf78e88cb8`

The base image builder verifies every numbered archive volume and the complete logical TAR while streaming directly into `mksquashfs -tar`. It does not create a second 25 GB TAR.

Each builder also emits a local `*.provenance.json` record that binds the configured trusted source SHA-256 to the resulting image SHA-256. Chromie# requires that provenance record before an image can be sealed or mounted. Generated image, checksum, and provenance files remain workbench-local and are not committed to Git.

## Control-plane contract

Chromie# binds only to `127.0.0.1:5290`.

Primary API:

- `GET /api/v1/health`
- `GET /api/v1/status`
- `GET /api/v1/image/status`
- `POST /api/v1/image/seal`
- `POST /api/v1/image/mount`
- `POST /api/v1/image/unmount`
- `POST /api/v1/authority/verify`
- `POST /api/v1/server/start`
- `POST /api/v1/server/stop`
- `POST /api/v1/client/preflight`
- `POST /api/v1/client/launch`

`/client/launch` remains the supported client launch path. It mounts/verifies the image stack, requires the mounted Workbench to report MySQL/authserver/worldserver as managed and ready on ports 3306/3724/8085, authenticates X11, initializes the external qemu32 Wine prefix when needed, reuses one healthy WoW session, rejects duplicate/inconsistent sessions, and launches the sealed build-12340 client through qemu32 Wine 11.18.

Mount reuse is accepted only when each SquashFS mount resolves back to its configured image and the OverlayFS lower/upper/work topology exactly matches authority. Critical executables and graphics libraries are declared immutable and may not be shadowed from the persistent upper layer. Image unmount is refused while any required realm listener or WoW process remains live.

## One-time image construction

The repository intentionally does not ship proprietary/runtime payloads. Build the images only from the approved local recovery sources:

```bash
cd /mnt/data/workspace/wow-private-server
./scripts/chromie init-layout
cp config/authority.template.json config/authority.json

python3 scripts/build_runtime_image.py \
  /path/to/wow-chromiecraft-workbench-binary-20260930.parts.json \
  --parts-dir /path/to/verified/parts \
  --output images/workbench-base.squashfs

python3 scripts/build_overlay_image.py \
  /path/to/qemu32-wine1118-runtime.tar.zst \
  --mode qemu32 \
  --expected-sha256 123407bd54f8d66cfcac0c687936a4a472d8a19ba8921f9d3fef9ff396e7cb8d \
  --output images/qemu32-wine1118.squashfs

python3 scripts/build_overlay_image.py \
  /path/to/qemu32-noble-i386-graphics-overlay.tar.zst \
  --mode graphics \
  --expected-sha256 4782683ddcc0e86413041cc2ba79f319a577b061d9bd496f0b812dd5a369efca \
  --output images/qemu32-noble-i386-graphics.squashfs

./scripts/chromie image-seal
./scripts/chromie image-mount
./scripts/chromie seal-authority
./scripts/chromie verify
./scripts/chromie serve
```

Image creation requires `mksquashfs` with TAR import support. Runtime mounting requires Linux SquashFS + OverlayFS support and `CAP_SYS_ADMIN`. Missing mount capability is a hard failure, not a cue to extract the runtime.

## V2 guarantees

1. The heavy Workbench is stored as local filesystem images, not a repeatedly extracted tree.
2. Base, qemu32, and graphics correction layers each have independent SHA-256 authority.
3. Writable runtime changes live outside the immutable images.
4. Image mounting is part of the Chromie# control plane.
5. No extraction fallback exists in normal startup.
6. API authority remains loopback-only.
7. Live ports/processes/windows, not stale state, determine readiness.
8. `:88` is preferred only when it is actually authenticated.
9. MIT-MAGIC-COOKIE-1 is checked before client launch.
10. qemu32 Wine must report 11.18 and the Noble i386 graphics surface must be present.
11. Wow.exe must remain build 12340 / 3.3.5a authority.
12. Exactly one healthy WoW process/window is reused; duplicates are rejected.
13. Image provenance must match both trusted source authority and image authority before sealing.
14. Reused mounts must prove their actual SquashFS backing files and exact OverlayFS topology.
15. Realm readiness requires managed Workbench status, not merely open ports.
16. Runtime images cannot be unmounted while realm listeners or WoW processes are live.

See `docs/V2_ARCHITECTURE.md` and `docs/MIGRATION_FROM_V1.md`.
