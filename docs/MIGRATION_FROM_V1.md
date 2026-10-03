# V1 / extracted-v2 -> filesystem-image v2

The previous architectures are historical only.

## What changes

Discard:

- automatic runtime rehydration,
- ordinary startup extraction,
- a permanently duplicated 25 GB extracted runtime as storage authority,
- direct Wow.exe launch paths,
- hardcoded display assumptions,
- stale state as runtime proof.

Retain as approved migration sources:

- the verified 341-part Workbench TAR authority,
- the validated qemu32 Wine 11.18 Actions artifact,
- the validated Noble i386 graphics Actions artifact,
- mutable runtime/database state that the operator explicitly chooses to preserve.

## One-time conversion

### 1. Initialize the new control root

```bash
cd /mnt/data/workspace/wow-private-server
./scripts/chromie init-layout
cp config/authority.template.json config/authority.json
```

### 2. Build the base image directly from numbered volumes

```bash
python3 scripts/build_runtime_image.py \
  /path/to/wow-chromiecraft-workbench-binary-20260930.parts.json \
  --parts-dir /path/to/parts \
  --output images/workbench-base.squashfs
```

Do not use `--consume-parts` until the completed image and its durable backup have been independently verified.

Pass criteria:

- every part size/hash matches,
- logical byte count = `25,028,782,080`,
- logical TAR SHA-256 = `af52b4bd079439f3c99253a9c22ce2377f2055c1c08ae68abc22dc165499aa05`,
- image SHA sidecar is emitted.

### 3. Build qemu32 correction image

```bash
python3 scripts/build_overlay_image.py \
  /path/to/qemu32-wine1118-runtime.tar.zst \
  --mode qemu32 \
  --expected-sha256 123407bd54f8d66cfcac0c687936a4a472d8a19ba8921f9d3fef9ff396e7cb8d \
  --output images/qemu32-wine1118.squashfs
```

### 4. Build graphics correction image

```bash
python3 scripts/build_overlay_image.py \
  /path/to/qemu32-noble-i386-graphics-overlay.tar.zst \
  --mode graphics \
  --expected-sha256 4782683ddcc0e86413041cc2ba79f319a577b061d9bd496f0b812dd5a369efca \
  --output images/qemu32-noble-i386-graphics.squashfs
```

### 5. Seal and mount the images

```bash
./scripts/chromie image-seal
./scripts/chromie image-mount
```

The mount runtime must provide SquashFS, OverlayFS, `mount`, `umount`, and `CAP_SYS_ADMIN`.

### 6. Seal critical merged files

```bash
./scripts/chromie seal-authority
./scripts/chromie verify
```

### 7. Start Chromie#

```bash
./scripts/chromie serve
```

Use `POST /api/v1/server/start` and `POST /api/v1/client/launch`. Do not call Wow.exe directly.

## Mutability model

The immutable images are never modified after sealing.

Writes through the merged Workbench go to:

```text
state/runtime-overlay/upper
```

The qemu32 Wine prefix lives at:

```text
state/wine-prefix
```

These state paths are the persistence surface to back up between image revisions.

## Rollback

Image replacement is explicit:

1. stop the client and realm,
2. unmount the image stack,
3. place a new image under a new filename or retain the previous image,
4. update local `authority.json`,
5. reseal image hashes,
6. mount and re-run strict verification.

Never overwrite a known-good image silently.
