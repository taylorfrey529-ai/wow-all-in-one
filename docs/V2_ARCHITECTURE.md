# Chromie# v2 filesystem-image architecture

## Correction

V1 treated the Workbench as recoverable state. The first v2 correction made the Workbench local, but still assumed the heavy runtime would remain extracted.

The filesystem-image revision makes the storage model explicit:

> Runtime bytes are immutable local filesystem images. Mutable runtime state is an OverlayFS upper layer. Mounting is a verified Chromie# operation, not recovery.

No normal launch path rehydrates or extracts the runtime.

## Authority layers

### 1. Canonical-root authority

The operator/control root is exactly:

```text
/mnt/data/workspace/wow-private-server
```

All image, mount, state, config, and log paths are root-confined.

### 2. Filesystem-image authority

Three immutable SquashFS layers are sealed independently:

1. `workbench-base.squashfs`
   - source logical TAR SHA-256: `af52b4bd079439f3c99253a9c22ce2377f2055c1c08ae68abc22dc165499aa05`
2. `qemu32-wine1118.squashfs`
   - source TAR.ZST SHA-256: `123407bd54f8d66cfcac0c687936a4a472d8a19ba8921f9d3fef9ff396e7cb8d`
3. `qemu32-noble-i386-graphics.squashfs`
   - source TAR.ZST SHA-256: `4782683ddcc0e86413041cc2ba79f319a577b061d9bd496f0b812dd5a369efca`

Every image receives its own image SHA-256 in local `config/authority.json`.

Each layer also has a workbench-local provenance record. The builder records the already-trusted source SHA-256, the resulting SquashFS SHA-256, source/image byte counts, layer kind, and source name. Chromie# requires provenance to agree with both configured source authority and the image being sealed. This is a local chain-of-custody record, not a remote signature.

### 3. Layer precedence

Each image is mounted read-only. OverlayFS presents:

```text
graphics : qemu32 : base
```

from highest to lowest precedence.

The qemu32 layer contributes exactly the paths promoted by the validated qemu32 installer:

- `runtime/qemu-i386-static`
- `runtime/qemu-wine32-bin`
- `runtime/wine-11.18-staging-x86-qemu`
- `runtime/wine32-qemu-rootfs`

The graphics layer overlays its rootfs-relative `usr/` payload at:

```text
runtime/wine32-qemu-rootfs/
```

This reproduces the passing qemu32 + graphics topology without modifying the base image.

### 4. Writable authority

```text
state/runtime-overlay/upper
state/runtime-overlay/work
state/wine-prefix
state/x11
```

are ordinary persistent local directories.

Workbench writes that target the mounted tree land in `state/runtime-overlay/upper`. The Wine prefix is deliberately external and separately persistent.

### 5. Critical-file authority

After the images are mounted, Chromie# also seals/validates critical files through the merged view:

- qemu32 Wine launcher,
- build-12340 `Wow.exe`,
- Workbench `server.sh`.

This catches an upper-layer override of a critical executable even when the immutable image hashes still pass. The filesystem-image policy additionally refuses to mount when the persistent upper layer already contains declared immutable executable or graphics-library paths.

## Image construction

### Base image

`scripts/build_runtime_image.py` consumes the numbered TAR volumes in manifest order.

For every volume it requires:

- one unambiguous local file,
- exact manifest size,
- exact per-part SHA-256.

It streams verified bytes directly to `mksquashfs -tar`, simultaneously computing the whole logical TAR SHA-256 and byte count. A temporary image is promoted only if the complete logical size/hash match the manifest.

No second 25 GB TAR is created.

### qemu32 / graphics images

`scripts/build_overlay_image.py` verifies each source archive SHA-256 before extraction into a temporary staging directory. Only the approved qemu32 promotion paths are copied into the qemu32 image. The graphics archive is rooted underneath `runtime/wine32-qemu-rootfs`.

Partial images are never promoted. Image, checksum sidecar, and provenance record are prepared before promotion; a failed promotion rolls back newly promoted artifacts. Source archive parts are preserved by default and optional cleanup happens only after full source and image verification.

## Mount state machine

```text
canonical root
  -> authority.json describes all three layers
  -> every image exists and matches image SHA-256
  -> CAP_SYS_ADMIN available
  -> base SquashFS mounted read-only
  -> qemu32 SquashFS mounted read-only
  -> graphics SquashFS mounted read-only
  -> each SquashFS mount proves its configured image backing file
  -> persistent OverlayFS mounted graphics:qemu32:base
  -> exact lowerdir/upperdir/workdir topology verified
  -> immutable upper-layer shadow check passes
  -> critical merged files match authority
  -> server preflight
  -> 3306 + 3724 + 8085 live
  -> Workbench server.sh status reports mysql/authserver/worldserver managed + ready
  -> qemu32 Wine 11.18 + graphics surface verified
  -> Wow.exe build 12340 / 3.3.5 verified
  -> authenticated X11 selected
  -> existing WoW process/window reconciled
  -> launch through Chromie# only if none exists
```

## Mount capability is a gate

Filesystem images are not silently unpacked when mounting is unavailable. The runtime must provide:

- SquashFS filesystem support,
- OverlayFS filesystem support,
- `mount` and `umount`,
- `CAP_SYS_ADMIN`.

If these are unavailable, Chromie# reports `MOUNT_CAPABILITY_MISSING` (or the precise mount failure) and stops.

## Failure discipline

V2 filesystem-image mode does not:

- reconstruct the 25 GB TAR during normal startup,
- extract images as a fallback,
- download a replacement runtime,
- switch Wine versions,
- omit the validated graphics correction,
- select an unauthenticated X11 display,
- create a substitute X server,
- launch Wow.exe outside Chromie#,
- treat historical proof as current mount/process proof.


## Unmount discipline

Filesystem images are not detached merely because an operator requests unmount. Chromie# first checks the realm listeners and the WoW process set. If any required realm listener or WoW process is live, unmount fails with `RUNTIME_IMAGE_BUSY`. The realm/client must be stopped through their normal control paths first.

## Trust boundary

The source archive SHA-256 values are the external authorities inherited from prior validated builds. Image provenance is generated locally by the approved builder and checked on every seal/verify path. It protects against accidental substitution and untracked image drift within the workbench; it is not a cryptographic signature from an external signer.
