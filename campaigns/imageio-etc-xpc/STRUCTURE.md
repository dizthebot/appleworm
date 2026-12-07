# ImageIO ETC XPC Parser Campaign

## Surface

`com.apple.ImageIOXPCService` → `ETCReadPlugin::decodeETCtoRGBX` → `nv::DecompressETC_EAC`.

This is an out-of-process XPC parser surface. The attacker supplies a KTX
file and the XPC plugin state that describes how ImageIO should decode it.
The bug is a trusted-length OOB read: the decoder trusts an attacker-controlled
`lengths[0]` value and reads that many bytes from the KTX source data without
clamping it to `fileSize - offsets[0]`.

## Disasm Anchor

Live dyld shared cache, macOS 27.0.1 (26A434):

- `ETCReadPlugin::decodeImageImp@0x18e0d2b20` reads `width`, `height`, `rowBytes`
  from the XPC plugin base blob at offsets `0x6c`, `0x70`, `0x74`.
- `ETCReadPlugin::decodeETCtoRGBX@0x18e0d298c` reads `levelIdx` from blob
  offset `0x18`, then `offsets[idx]` at `0x20 + 8*idx` and `lengths[idx]` at
  `0x120 + 8*idx`.
- Inner decoder `@0x18e08f6e4` checks `lengths[idx] >= blocksX*blocksY*bytesPerBlock`
  (`cmp x4, x11; b.lt err`) but does **not** clamp against the actual source
  buffer size.
- The BC sibling (`BCReadPlugin::decodeDXTCtoRGBX`) received a
  `min(len, fileSize - offsets[idx])` clamp in 25G72; ETC did not.

**Trusted field:** `lengths[0]` at byte offset `0x120` of the XPC plugin imp blob.

## Seed Shape

Each seed is a 32-byte little-endian record:

| Offset | Size | Field           | Purpose                                   |
|--------|------|-----------------|-------------------------------------------|
| 0x00   | 4    | width           | image width in base blob                  |
| 0x04   | 4    | height          | image height in base blob                 |
| 0x08   | 4    | fmt             | glInternalFormat in etc blob (0x9270-0x9279) |
| 0x0c   | 4    | itype           | 1 = IOSurface dest, 3 = buffer dest       |
| 0x10   | 4    | rowBytes        | output row bytes; 0 means width*4         |
| 0x14   | 4    | reserved        | padding                                   |
| 0x18   | 8    | off0            | source offset in imp blob                 |
| 0x20   | 8    | len0            | **trusted length** in imp blob (offset 0x120) |

The KTX source bytes are fixed to a valid 64x64 COMPRESSED_RGB8_ETC2 texture.
The harness keeps all other XPC plugin bytes exactly as returned by the server
during state capture; only the fields above are substituted.

## Mutation Strategy

Structure-preserving: only the documented fields are mutated. All other bytes
in the XPC base/etc/imp blobs and the KTX file are copied verbatim from the
captured template.

Boundary-length bias for `len0`:
- 0, 1
- expected decode size: `blocksX * blocksY * bytesPerBlock`
- exact source boundary: `fileSize - off0`
- one byte past boundary
- large power-of-two values
- 0xffffffff

Width/height/rowBytes are also varied around values that produce an oversized
read when paired with an undersized source buffer.

## Oracle

A finding is a crash of `com.apple.ImageIOXPCService` observed via:
- the victim PID no longer exists after the trigger, and
- a fresh `ImageIOXPCService-*.ips` crash report appears.

The harness raises `SIGSEGV` when the victim dies so AFL records the event.
The real artifact is the out-of-process IPS crash, satisfying the distinct-victim
boundary requirement.

## Tiers

- `stage`: compile harness, copy template KTX, generate seeds.
- `smoke`: run the harness on every seed once; valid seeds should finish quickly
  and only the boundary-length seeds should kill the victim.
- `micro`: run AFL briefly and require at least one crash reproduction.
- `sustained`: launch only after stage+smoke+micro pass.
