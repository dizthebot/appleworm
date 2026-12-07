# CoreText Font AFL Campaign

Managed AFL++/Frida campaign for Apple font parsing through CoreGraphics and CoreText. The lane replaces the retired ImageIO default without weakening the retirement gate: saturated campaigns stay retired, and this campaign supplies a fresh active parser driver.

## Steering

Target path: `CGDataProviderCreateWithURL` -> `CGFontCreateWithDataProvider` -> `CGFontCopyTableForTag` -> `CTFontCreateWithGraphicsFont` -> `CTFontCopyAvailableTables` / `CTFontCopyTable`.

The harness opens real font files and asks Apple frameworks to parse SFNT/OpenType containers and selected tables. AFL++/Frida provides binary edge coverage for shipped framework code. The campaign remains structure-preserving: seeds are valid host Apple fonts, mutations should bias table directory counts, offsets, lengths, checksums, glyph counts, cmap subtables, variation tables, color glyph tables, and shaping/layout tables.

## Seed Structure

The seed generator copies small `.ttf`, `.otf`, `.ttc`, and `.otc` files from `/System/Library/Fonts`, `/System/Library/Fonts/Supplemental`, and `/Library/Fonts` into the scratch campaign seed directory. These are runtime seeds only; the repository stores the generator and contract, not Apple font binaries.

Mutations should preserve enough SFNT structure to reach table parsing:

- SFNT/TTC magic and table directory shape.
- Table records: tag, checksum, offset, length.
- Required tables such as `head`, `hhea`, `maxp`, `cmap`, `name`, `OS/2`, `post`.
- Parser-heavy tables such as `glyf`, `loca`, `CFF `, `GPOS`, `GSUB`, `kern`, `COLR`, `CPAL`, `fvar`, `gvar`, `avar`, `STAT`, `mort`, `morx`, `sbix`.

## Tiers

- `stage`: copy tracked assets, regenerate host font seeds, compile the harness, preserve existing `out/` unless cleanup policy forces archival.
- `smoke`: run the harness once over every generated seed.
- `micro`: run AFL++/Frida briefly and require execution plus edge movement before sustained launchd fuzzing.
- `sustained`: run only after stage, smoke, and micro prove a mapped Apple parser leaf is executing.

## Model Policy

- Planning: heavy profile reviews CoreText/CoreGraphics font parser disassembly, selected table formats, and mutation hypotheses.
- Monitoring: light profile summarizes `fuzzer_stats`, crash/hang routing, and whether the live corpus still reaches mapped parser leaves.
- Refresh: heavy profile fires when novelty stalls, a new Apple font/CoreText CVE lands, a dyld build changes parser symbols, or the campaign approaches its stop-or-rotate rule.

## Decision Challenge

Challenge target-table choice, seed family priority, mutation field priority, stop/rotate/no-novelty conclusions, and dead-campaign verdicts. Require disassembly or symbol context, fuzzer coverage evidence, seed grammar rationale, and failed-hypothesis notes before accepting strategy changes. Do not accept fuzzing time alone as proof that CoreText font parsing is exhausted.
