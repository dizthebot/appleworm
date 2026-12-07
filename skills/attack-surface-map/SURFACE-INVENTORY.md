# macOS/iOS attack-surface inventory — APPLEWORM coverage gap

Date: 2026-08-05; payout-gap campaigns added 2026-10-11
Purpose: Structural fix for the surface-discovery blind spot that caused CVE-2026-28931 (NFS) to be missed; expanded to close Apple payout-coverage gaps across LPE, TCC/privacy, sandbox escape, auth bypass, MDM/profile, 0-click, lock screen, Apple Pay/Wallet, MIE/integrity/SIP, keychain/FileVault/SEP, network clients, filesystems, device-served USB, XPC daemons, media/codecs, and more.
Status: Living document. Update when a surface is covered, folded, or a new category is discovered.

## How to read this inventory

- **Covered** — APPLEWORM has an active skill, hunt directory, and concrete rows in `data/reachable_parsers.tsv`.
- **Partial** — APPLEWORM has touched the area but not systematically (one-off hunt, no active loop, or only one bug class checked).
- **Missing** — no skill, no hunt directory, no TSV row.
- **Priority** — S (0-click kernel / high-value), A (kernel or privileged info leak / sandbox escape), B (network attacker or local privesc), C (nuisance / tier-D), D (policy-dead or known wall).

The rule from `skills/known-walls/SKILL.md` applies: a `dead` verdict must list the exact bug class attempted, the classes NOT attempted, the build, and why a different class cannot live. A surface marked **Partial** here is therefore still a live target for the missing classes.

---

## 1. Kernel-resident parsers and drivers

### 1.1 Network filesystem clients — MISSING
Priority: A/S
Why missed: No skill, no hunt, no TSV row. Requires building a hostile/impersonating server.
Concrete surfaces:

| Boundary | Victim | Parser | Trigger | Artifact |
|---|---|---|---|---|
| NFSv2/v3/v4 mount + I/O | kernel_task | `bsd/nfs/` reply parsers (`nfsm_subs.h`, `nfs_subs.c`, `nfs_socket.c`, `nfs_vnops.c`) | Hostile/impersonating NFS server; `mount_nfs` from sandboxed app | Kernel panic IPS with NFS symbol on faulting thread |
| SMB mount + I/O | kernel_task | `smbfs` kext reply parsers | Hostile SMB server; `mount_smbfs` or Finder Connect to Server | Kernel panic IPS with smbfs symbol |
| AFP mount + I/O | kernel_task | `afpfs` kext (if still present) | Hostile AFP server | Kernel panic IPS |
| WebDAV mount + I/O | kernel_task | `webdav_fs` kext | Hostile WebDAV server | Kernel panic IPS |
| iSCSI / third-party network block | kernel_task | Any loaded iSCSI kext | Hostile iSCSI target | Kernel panic IPS |

Action: load `memory-snapshot/project_nfs_client_underflow_cve_2026_28931.md`. Build hostile NFS server. Extend `skills/filesystem-kext/SKILL.md` to cover network filesystem reply parsers, or create `skills/network-filesystem-client/SKILL.md`.

### 1.2 Local filesystem kexts — PARTIAL
Priority: A
Coverage: `filesystem-kext` skill exists and covers `cd9660`, `hfs`, `msdosfs`, `udf`, `webdav`, `afpfs`, `smb` for on-disk images.
Gap: The skill exists but the active TSV only has DiskImages2 AEA/DMG (`diskimagesiod`). No active rows for `cd9660`, `msdosfs`, `udf`, etc. Recent miss: CVE-2026-64698 in `cd9660`.

Concrete surfaces to add:

| Boundary | Victim | Parser | Trigger | Artifact |
|---|---|---|---|---|
| ISO-9660 mount | kernel_task | `com.apple.filesystems.cd9660` | Open `.iso`, insert CD, `hdiutil attach` | Kernel panic IPS with `cd9660` |
| UDF mount | kernel_task | `com.apple.filesystems.udf` | Open `.iso`/UDF image, insert optical media | Kernel panic IPS with `udf` |
| MS-DOS/FAT mount | kernel_task | `com.apple.filesystems.msdosfs` | Mount FAT-formatted USB/removable image | Kernel panic IPS with `msdosfs` |
| HFS+ mount | kernel_task | `com.apple.filesystems.hfs` | Mount HFS+ image or legacy disk | Kernel panic IPS with `hfs` |
| HFS+ post-mount metadata | kernel_task | `com.apple.filesystems.hfs` (`_hfs_vnop_getxattr`/`_hfs_getxattr_internal`, `_hfs_vnop_listxattr`, `_hfs_readdirattr_internal`, `_hfs_vnop_readlink`) | `hdiutil attach` a crafted HFS+ image as uid=501, then `xattr -p` / `xattr -l` / `readlink` / `ls -l` on a file in it | Kernel panic IPS with `hfs` |
| ExFAT mount (legacy kext fallback) | kernel_task | `com.apple.filesystems.exfat` if loaded | Mount ExFAT image; verify not FSKit appex | Kernel panic IPS with ExFAT kext |
| APFS mount / container metadata | kernel_task | `com.apple.filesystems.apfs` (container superblock, space-manager B-tree, volume-manager callbacks) | Mount or attach a crafted APFS container/image; trigger `fsck_apfs` or volume-grow paths | Kernel panic IPS with `apfs`; CVE-2026-84523 anchor |

Action: add TSV rows for each. Build structure-preserving mutators for volume descriptors / directory records / FAT boot sectors / APFS node records.

### 1.3 IOKit drivers and user clients — PARTIAL
Priority: A/S
Coverage: `iokit-userclient-reach`, `device-served-parser`, `hardware-accelerator-kext`, `cynthion-usb`. Submitted `AppleUSBFTDI handleRxPacket`.
Gap: Most IOKit driver classes are not systematically inventoried.

Missing driver classes:

| Class | Examples | Boundary | Artifact |
|---|---|---|---|
| Audio drivers | `AppleHDA`, `IOAudioFamily`, `coreaudiod` kernel paths | Sandbox app → audio HAL / driver selector | Kernel panic / info leak |
| GPU drivers | `IOGPUFamily`, `AGX`, `AppleM3`, DCP | App → IOServiceOpen selector; Metal command buffers | Kernel panic / memory corruption |
| HID drivers | `IOHIDFamily`, `AppleMultitouchDriver` | USB/BT HID descriptor; `IOHIDLib` user client | Kernel panic |
| Storage drivers | `AppleAPFSContainer`, `AppleAHCIPort`, `AppleNVMe` | Mount / disk I/O; SMART commands | Kernel panic |
| Sensor / PMU | `AppleSmartBatteryManager`, `AppleSPU` | Local app with entitlements; SMC / SPSS selectors | Info leak / kernel panic |
| Thunderbolt / PCIe | `AppleThunderboltNHI`, `IOPCIFamily` | Hotplug, DMA descriptor parsing | Kernel panic |
| Camera / ISP | `AppleH16CameraInterface`, `H11ANE` | User client / DEXT; camera stream metadata | Kernel panic |
| Secure Enclave / SEP | `AppleSEPManager`, `AppleSEPKeyStore` | User client selectors | Info leak / key extraction |
| Bluetooth / Wi-Fi firmware | `IO80211Family`, `IOUserBluetoothSerialDriver` | Frame injection / descriptor parsing | Kernel panic |

Action: build an IOKit surface enumerator (`ioreg -l` + kext bundle list) and rank by entitlements required. Re-use `iokit-userclient-reach` methodology.

### 1.4 Kernel network stack — MISSING
Priority: A
No skill, no hunt.
Surfaces:

| Boundary | Victim | Parser | Trigger | Artifact |
|---|---|---|---|---|
| Socket options / sockops | kernel_task | `bsd/netinet*`, `bsd/net*`, XNU socket layer | Local app sets crafted sockopt | Kernel panic |
| TCP/IP options parsing | kernel_task | TCP/IP stack | Network attacker sends crafted options | Remote kernel panic (rare on modern Mac) |
| Packet filter / NKE / content filter | kernel_task | `nke`, `necp`, `pf` | Local app with network-extension entitlement | Kernel panic / policy bypass |
| IPv6 extension headers | kernel_task | IPv6 stack | Network attacker | Remote kernel panic |
| mDNS/Bonjour beyond daemon | kernel_task | `dlil`, `ifnet` multicast path | Local network mDNS | Kernel panic |

Action: start with local sockopts and `necp` / content-filter paths that a local app can reach.

---

## 2. Network daemons and clients

### 2.1 Pre-auth network daemons — PARTIAL
Priority: A/B
Coverage: `network-daemon-parser` (fixed-record parsers), `auth-bypass` (auth state machines), `rapportd`, `airplay_*`, `wireless-proximity-chain`.
Gap: Many daemons are known by name but not audited with the auth-state-machine methodology.

Missing / under-audited daemons:

| Daemon | Protocol | Boundary | Methodology |
|---|---|---|---|
| `mDNSResponder` | DNS-SD / mDNS | Local network | Fixed-record audit (partial); auth/session state not applicable |
| `configd` | network config | Local network / XPC | Fixed-record parser audit |
| `racoon` / ` IPSec` | IKE | Local network / VPN | Auth-state-machine audit |
| `wirelessd` | Wi-Fi management | Local process / XPC | Record parser + state machine |
| `screensharingd` / `AppleVNCServer` / `ARDAgent` | RFB / VNC / SRP | Network / local | Auth-state-machine audit (already flagged in known-walls) |
| Screen Sharing / ARD file-copy helpers | legacy VNC / Remote Management file copy | Post-auth network | Credential-class vs helper-authority differential; native-auth UID baseline vs legacy helper UID/GID/effect |
| `sshd` | SSH | Network | Pre-auth parser audit |
| `ftpd` / FTP client | FTP | Network | Network client parser |
| `telnetd` / `rlogind` (if present) | Telnet/rlogin | Network | Legacy parser audit |
| `ntpd` / `timed` | NTP | Network | Timestamp / extension parser |
| `captiveportald` | Captive portal | Network + local | HTTP / TLS / policy parser |

Action: run `appleworm-mem recall` for each. If no wall record exists, schedule auth-state-machine + fixed-record audit per `skills/auth-bypass/SKILL.md`.

### 2.2 Apple ID / iCloud / continuity network clients — PARTIAL
Priority: A
Coverage: `rapportd`, `cdpd` (submitted).
Gap: Many IDS/APS/ continuity clients are not audited.

Missing surfaces:

| Boundary | Victim | Parser | Trigger | Artifact |
|---|---|---|---|---|
| `apsd` (Apple Push Service) | `apsd` | APS protocol frames | Man-in-the-middle or fake server | Crash / info leak |
| `cloudd` / `CloudKit` | `cloudd` | CK record / asset parsers | Malicious iCloud server or injected record | Sandbox escape / info leak |
| `ids`, `IDSFoundation` | `identityservicesd` | IDS message parsers | Nearby-device / network frame | Pre-auth crash |
| `fmfd` / `Find My` | `fmfd` | Find My payload parsers | Malicious peer / server | Location / key leak |
| `accountsd` plugins | `accountsd` | Per-account-type auth plugins | Malicious account config | Auth bypass / data leak |
| `keychain-syncing` / `secd` | `securityd` / `secd` | Keychain sync protocol | Malicious peer / server | Key leak / corruption |

Action: these are high-skill, high-reward. Schedule only after NFS/filesystem-kext rows are active.

### 2.3 Mail / Calendar / Contacts network sync — MISSING
Priority: B/A
No skill, no hunt.
Surfaces:

| App / Daemon | Protocol | Parser | Trigger |
|---|---|---|---|
| Mail.app | IMAP/POP/Exchange MIME/S/MIME | MailMessage framework, MIME parser | Malicious mail server / message |
| Calendar.app | CalDAV / iTIP / ICS | CalendarStore / EventKit sync | Malicious calendar server / invite |
| Contacts.app | CardDAV | AddressBook sync | Malicious contacts server / vCard |
| Reminders.app | CalDAV / proprietary | Reminders sync | Malicious server |
| Notes.app | IMAP / CloudKit | Notes sync | Malicious server |

Action: build malicious server harnesses (e.g., local IMAP/CalDAV server) and target the client sync paths. Start with Mail MIME parser (historically productive).

### 2.4 Safari / WebKit network parsers — PARTIAL
Priority: A/S
Coverage: `webkit-source-hunt`.
Gap: Not in active TSV; WebKit is a separate universe.
Surfaces: HTTP/2 framing, WebSocket, resource loader, media streaming (HLS), WebRTC, PDF in WebKit, extension parsing, service workers, etc.
Action: decide if APPLEWORM wants a dedicated WebKit lane; if yes, add TSV rows and a skill.

---

## 3. File-format and document parsers (0-click)

### 3.1 Already covered — do not duplicate
QuickLook / Spotlight / BlastDoor surfaces in `reachable_parsers.tsv`. Keep diffing and hunting siblings.

### 3.2 Under-covered 0-click parsers — PARTIAL
Priority: A/B
These formats are parsed by QuickLook or Spotlight but have no active TSV row or skill:

| Format | Parser location | Boundary | Note |
|---|---|---|---|
| PDF (non-Lockdown path) | PDFKit / CoreGraphics | QuickLook, Spotlight, Mail | `privileged-sink-gap` covers Lockdown bypass; memory-safety not actively hunted |
| EPUB / iBooks | `BookKit`, `CoreMedia` | Books app, QuickLook | Complex container |
| PostScript | `PS.mdimporter` (`/System/Library/Spotlight/PS.mdimporter`) | Spotlight auto-index | **CVE-2026-43774 was missed here.** Now queued with skill `spotlight-importer-infoleak`; TSV row added. Use as regression template for sibling importers. |
| Rich Text (RTF/RTFD) | `UIFoundation` / TextEdit | QuickLook, Spotlight | Historically productive on Windows; macOS side less audited |
| Pages/Numbers/Keynote | iWork frameworks | QuickLook, Spotlight | Package formats |
| Markdown / TextBundle | `TextKit` / QuickLook text | QuickLook | Lower priority |
| Archive formats (zip, tar, gz, bz2, xz) | `libarchive`, `AppleArchive`, `BOMArchiveHelper` | QuickLook, Spotlight, Archive Utility | Historically productive |
| SQLite databases | `libsqlite3` | Spotlight, apps | Query-plan / blob parsing |
| Property lists (binary/XML) | `CoreFoundation` | Everywhere | Type-confusion class |
| ASN.1 / DER / CMS | `libSecurity`, `CoreCrypto` | Mail S/MIME, profiles, codesign | Crypto parser bugs |

Action: add high-value rows (PDF, RTF, archives, iWork) to TSV. PostScript is now covered — audit sibling importers per `skills/spotlight-importer-infoleak/SKILL.md`. Keep `known-walls` exclusion for exotic codecs (WebP/ICC/DICOM/morx) unless a new signal appears.

---

## 4. System services and XPC daemons

### 4.1 App-Sandbox reachable daemons — COVERED / WALLED
Priority: D (per `known-walls`)
The unconditional mach-lookup allowlist was audited NEG on 25F80. Do not re-grind cold. Re-diff on build bumps only.

### 4.2 Privileged daemons reachable via entitlements — PARTIAL
Priority: A/B
Coverage: `privileged-sink-gap`, `xpc-entitlement-audit`, `cdpd`, `rapportd`.
Gap: Many daemons accept XPC from entitled processes but have not been audited for missing checks.

Methodology: load `skills/privileged-sink-gap/SKILL.md`. For each daemon, find a sink reachable through an ungated sibling.

Missing daemon classes:

| Daemon class | Examples | Why audit |
|---|---|---|
| Location services | `locationd` | Entitlement-gated but may have default-YES paths |
| Biometrics / SEP | `biometrickitd`, `AppleSEPManager` | Privileged data / key material |
| TCC database / privacy | `tccd`, `privacyd` | Policy enforcement bypass |
| Mobile asset / software update | `mobileassetd`, `softwareupdated` | Asset parsing + install escalation |
| Diagnostics / crash reporter | `dumpd`, `DiagnosticExtensions` | Log parsing, privilege escalation |
| Backup | `backupd`, `mobiled` | Backup manifest parsing, sandbox escape |
| Keychain / Security | `securityd`, `secd` | Crypto / key material |
| Accounts / CloudKit | `accountsd`, `cloudd` | Account data, cross-user leaks |
| Media / Photos | `photolibraryd`, `mediaserverd` | Photo library data, TCC bypass |

Action: build a daemon inventory from `launchctl list` + `application.sb` allowlist, then rank by entitlement requirement and data sensitivity.

### 4.3 System configuration / MDM / profiles — MISSING
Priority: B/A
No skill, no hunt.

| Boundary | Victim | Parser | Trigger |
|---|---|---|---|
| Configuration profiles | `mdmclient`, `ProfileManager` | MobileConfig / plist / SCEP / PKCS#12 | Malicious profile |
| MDM commands | `mdmclient` | MDM protocol XML | Malicious MDM server / MITM |
| Software Update catalog | `softwareupdated` | SU catalog / distribution XML | Malicious update server |
| XPC profile installation | `MCXCompositor` | Profile payload parsing | Local app with entitlements |

Action: build malicious profile / MDM server harness. Start with local profile installation.

---

## 5. Hardware and bus interfaces

### 5.1 USB / Thunderbolt — PARTIAL
Priority: A/S
Coverage: `device-served-parser`, `cynthion-usb`. Submitted `AppleUSBFTDI handleRxPacket`.
Gap: Many USB device classes and DEXTs unaudited.

Missing surfaces:

| Device class | Parser | Boundary |
|---|---|---|
| USB Mass Storage | `USBMassStorageClass`, `IOUSBMassStorageClass` | Malicious USB storage SCSI/UFI commands |
| USB CDC / NCM / ECM | `AppleUSBCDC`, `AppleUSBNCM` | Malicious USB network device descriptors |
| USB Audio / Video | `USBAudio`, `IOUSBVideo` | Malicious USB audio/video class descriptors |
| USB HID (beyond FTDI) | `IOUSBHIDDriver` | Malicious HID report descriptor |
| USB-C / PD / Thunderbolt | `AppleThunderboltNHI`, `IOPCIFamily` | Hotplug, PD message parsing |
| DEXTs from App Store | Third-party driver extensions | Malicious device |

Action: extend `device-served-parser` skill with a USB-class checklist.

### 5.2 Bluetooth / NFC / Wireless — PARTIAL
Priority: A/S
Coverage: `wireless-proximity-chain`, `bt_audit`, NFC audit (folded).
Gap: Firmware-dropped frames make reach hard; keep probing on build bumps.

### 5.3 Smart cards / secure elements — MISSING
Priority: B
No skill, no hunt.

| Boundary | Victim | Parser |
|---|---|---|
| CCID / SmartCardServices | `SecurityAgent`, `CryptoTokenKit` | APDU parsing |
| SEP / Secure Enclave | `AppleSEPManager` user client | SEP commands |
| ApplePay / PassKit | `passd`, `nfcd` | Payment pass / NFC payment protocols |

---

## 6. Application-level surfaces

### 6.0 Model I/O / 3D importer state — PARTIAL
Priority: B/A
Coverage: `usd-mesh-bounds`, `modelio-gltf-state`.
Gap: USD mesh tessellation has deep prior coverage; glTF accessor-index and animation-state poisoning needs systematic sibling sweeps.

| Format | Victim / consumer | Parser | Trigger | Artifact |
|---|---|---|---|---|
| `.gltf` / `.glb` | `usdcat`, Model I/O host app, QuickLook, Spotlight `mdworker` | `libusd_ms.dylib` glTF importer | Malicious accessor/sampler/bufferView index in a structurally-valid asset | Apple victim IPS/log/readback showing OOB read or poisoned animation/cache state |

Action: load `skills/modelio-gltf-state/SKILL.md`; mutate one accessor/count/index relation at a time and keep the sample parseable.

### 6.0b Safari / WebKit proxy privacy — PARTIAL
Priority: B
Coverage: `webkit-proxy-privacy-leak`, `webkit-source-hunt`.
Gap: Public DNS prefetch/WebAuthn/WebTransport leaks are known; sibling page-triggered network mechanisms need coverage.

| Feature family | Victim / policy | Attacker input | Trigger | Artifact |
|---|---|---|---|---|
| DNS speculation / preconnect / preload | Safari Private Relay or WKWebView proxy config | unique per-run hostnames in link hints | Load controlled web page | authoritative DNS + proxy/server logs |
| Credential / identity fetches | WebKit + OS credential service | WebAuthn/passkey related-origin hostnames | `navigator.credentials.*` page flow | direct HTTPS request log vs proxied baseline |
| QUIC / nonstandard transports | WebKit Network process / Network.framework | WebTransport/WebRTC/STUN/HTTP3 URL or host | JS transport constructor | destination server logs showing direct or proxied egress |

Action: load `skills/webkit-proxy-privacy-leak/SKILL.md`; do not package the public Mysk trio as novel, but use them as regression tests and hunt siblings.

### 6.1 First-party app bundle bugs — PARTIAL
Priority: A/B
Coverage: `app-bundle-sandbox-escape`. Recent miss: CVE-2026-64738 in Maps.
Gap: Each Apple app is a surface; most are unaudited.

High-value first-party apps:

| App | Why audit |
|---|---|
| Mail | Network client + attachment parsing + extension handling |
| Messages / FaceTime | BlastDoor already covered; app-level URL handlers / intents not |
| Calendar / Contacts | Network sync + URL handlers |
| Maps | Already missed one; URL schemes / extension handling |
| Photos | Photo library access, import parsing, extension handling |
| Safari | WebKit + extension + download handling |
| Notes / Reminders | Sync + share extensions |
| Books / Podcasts / Music | Media + document parsing |
| Finder | File operations, quarantine, extension handling |
| System Settings / System Preferences | Profile / entitlement handling |

Action: per `skills/app-bundle-sandbox-escape/SKILL.md`, audit each app for URL schemes, extension points, entitlement gaps, and sandbox-policy bugs.

### 6.2 Extension points — PARTIAL
Priority: B/A
Coverage: QuickLook, Spotlight, today widgets (legacy).
Gap: Many extension types are not audited.

| Extension type | Host | Attacker input |
|---|---|---|
| Share extensions | Any app | Shared content |
| Action extensions | Any app | Selected content |
| Document providers | File dialog | Cloud / network file |
| Custom keyboards | System | Keystrokes (requires full access) |
| Notification content / service extensions | Notification system | Push payload |
| Siri intents | Siri / Shortcuts | Spoken / structured intent |
| Call directory / blocking extensions | Phone app | Caller ID database |
| Content blockers | Safari | Block-list rules |

---

## 7. Boot, firmware, and recovery

### 7.1 Boot loader / EFI / recovery — PARTIAL
Priority: A/S
Coverage: `appleworm-firmware-leads`, `firmware-static-leads`, `dfu` tools.
Gap: Requires hardware access and SRD; high barrier.

Surfaces:

| Boundary | Parser | Trigger |
|---|---|---|
| iBoot / SecureROM | Boot image, APTicket, SHSH | DFU / recovery mode |
| EFI firmware | EFI executables, NVRAM variables | Boot from malicious device |
| RecoveryOS update | restore protocol | Malicious update server |
| SEP firmware | SEP boot / messages | SEP exploit chain |

Action: keep as background; re-engage when firmware dumps or new tools appear.

---

## 10. Payout-gap surfaces now covered by static-audit campaigns

Status as of 2026-10-11: APPLEWORM added `runner/static-audit-skill-runner.mjs`, a single generic runner for all static-audit campaigns, plus 53 payout-gap campaigns under `config/campaigns/`. Campaigns no longer hardcode an Apple build; the runner derives the current host build from `sw_vers -buildVersion`, and `runner/build-change-detector.mjs` records build transitions and can re-run campaigns automatically. These surfaces map directly to Apple's bounty schedule.

| Campaign | Skill | Payout category | Status |
|---|---|---|---|
| `accessibility-voiceover-audit` | `skills/sandbox-tcc-bypass/SKILL.md` | Accessibility / VoiceOver TCC bypass | Partial (target list queued) |
| `activation-lock-bypass-audit` | `skills/hardening-bypass-hunter/SKILL.md` | Activation Lock bypass | Partial (target list queued) |
| `apfs-filesystem-audit` | `skills/filesystem-kext/SKILL.md` | APFS filesystem parser | Partial (target list queued) |
| `apple-cloud-services-audit` | `skills/network-daemon-parser/SKILL.md` | Apple cloud / web services | Partial (target list queued) |
| `apple-intelligence-agentic-audit` | `skills/apple-intelligence-agentic/SKILL.md` | Apple Intelligence agentic bypass | Partial (target list queued) |
| `apple-neural-engine-ane-audit` | `skills/hardware-accelerator-kext/SKILL.md` | ANE / CoreML model parser | Partial (target list queued) |
| `apple-pay-wallet-audit` | `skills/auth-bypass/SKILL.md` | Payment / Secure Element | Partial (target list queued) |
| `auth-bypass-audit` | `skills/auth-bypass/SKILL.md` | Authorization / auth bypass | Partial (target list queued) |
| `backup-time-machine-audit` | `skills/privileged-sink-gap/SKILL.md` | Backup / Time Machine | Partial (target list queued) |
| `carplay-vehicle-audit` | `skills/wireless-proximity-chain/SKILL.md` | CarPlay / Digital Car Key | Partial (target list queued) |
| `coretext-font-parser-audit` | `skills/font-parser-table-index/SKILL.md` | Font parser memory safety | Partial (target list queued) |
| `device-availability-dos-audit` | `skills/zero-click-scout/SKILL.md` | Device availability / persistent DoS | Partial (target list queued) |
| `driverkit-dext-audit` | `skills/device-served-parser/SKILL.md` | DriverKit / DEXT parser | Partial (target list queued) |
| `endpoint-security-system-extensions-audit` | `skills/privileged-sink-gap/SKILL.md` | EndpointSecurity / system extensions | Partial (target list queued) |
| `filesystem-kext-audit` | `skills/filesystem-kext/SKILL.md` | Local filesystem kext parsers | Partial (target list queued) |
| `filevault-bypass-audit` | `skills/hardening-bypass-hunter/SKILL.md` | FileVault bypass | Partial (target list queued) |
| `findmy-location-privacy-audit` | `skills/wireless-proximity-chain/SKILL.md` | Find My / location privacy | Partial (target list queued) |
| `firewall-content-filter-audit` | `skills/network-daemon-parser/SKILL.md` | Firewall / content filter bypass | Partial (target list queued) |
| `first-party-apps-audit` | `skills/app-bundle-sandbox-escape/SKILL.md` | First-party app sandbox/TCC bypass | Partial (target list queued) |
| `gatekeeper-complete-bypass-audit` | `skills/gatekeeper-complete-bypass/SKILL.md` | Gatekeeper complete bypass | Partial (target list queued) |
| `homekit-iot-audit` | `skills/network-daemon-parser/SKILL.md` | HomeKit / IoT | Partial (target list queued) |
| `icloud-identity-services-audit` | `skills/wireless-proximity-chain/SKILL.md` | iCloud / Apple Account takeover | Partial (target list queued) |
| `imessage-blastdoor-audit` | `skills/zero-click-scout/SKILL.md` | iMessage / BlastDoor 0-click | Partial (target list queued) |
| `kernel-network-stack-audit` | `skills/network-daemon-parser/SKILL.md` | Kernel network stack parser | Partial (target list queued) |
| `keychain-password-extraction-audit` | `skills/auth-bypass/SKILL.md` | Keychain / password extraction | Partial (target list queued) |
| `lockscreen-bypass-audit` | `skills/privileged-sink-gap/SKILL.md` | Lock screen / physical access | Partial (target list queued) |
| `loginwindow-auth-bypass-audit` | `skills/auth-bypass/SKILL.md` | Login window / unlock bypass | Partial (target list queued) |
| `lpe-setuid-root-audit` | `skills/auth-bypass/SKILL.md` | Local privilege escalation | Partial (target list queued) |
| `mail-sync-client-audit` | `skills/network-daemon-parser/SKILL.md` | Mail / Calendar / Contacts sync | Partial (target list queued) |
| `mdm-profile-bypass-audit` | `skills/privileged-sink-gap/SKILL.md` | MDM / profile bypass | Partial (target list queued) |
| `mie-integrity-bypass-audit` | `skills/hardening-bypass-hunter/SKILL.md` | MIE / SPTM / TXM / PAC bypass | Partial (target list queued) |
| `network-extensions-vpn-audit` | `skills/network-daemon-parser/SKILL.md` | NetworkExtension / VPN | Partial (target list queued) |
| `network-filesystem-client-audit` | `skills/network-filesystem-client/SKILL.md` | Network filesystem clients | Partial (target list queued) |
| `one-click-network-attack-audit` | `skills/network-daemon-parser/SKILL.md` | One-click network attack | Partial (target list queued) |
| `printing-cups-audit` | `skills/auth-bypass/SKILL.md` | Printing / CUPS | Partial (target list queued) |
| `private-cloud-compute-audit` | `skills/pcc-service-safety/SKILL.md` | Private Cloud Compute | Partial (target list queued) |
| `quicklook-preview-memory-safety-audit` | `skills/zero-click-scout/SKILL.md` | QuickLook preview memory safety | Partial (target list queued) |
| `safari-webextension-audit` | `skills/webkit-source-hunt/SKILL.md` | Safari WebExtension | Partial (target list queued) |
| `sandbox-escape-audit` | `skills/sandbox-tcc-bypass/SKILL.md` | Sandbox escape | Partial (target list queued) |
| `screen-sharing-remote-management-audit` | `skills/auth-bypass/SKILL.md` | Screen Sharing / Remote Management | Partial (target list queued) |
| `sep-secure-enclave-bypass-audit` | `skills/hardening-bypass-hunter/SKILL.md` | SEP / Secure Enclave bypass | Partial (target list queued) |
| `sip-bypass-audit` | `skills/hardening-bypass-hunter/SKILL.md` | SIP / rootless bypass | Partial (target list queued) |
| `software-chip-level-attack-audit` | `skills/hardening-bypass-hunter/SKILL.md` | Software-reachable chip-level attack | Partial (target list queued) |
| `speculative-execution-sidechannel-audit` | `skills/hardening-bypass-hunter/SKILL.md` | Speculative-execution / microarchitectural side channel | Partial (target list queued) |
| `spotlight-importer-memory-safety-audit` | `skills/spotlight-importer-infoleak/SKILL.md` | Spotlight importer memory safety | Partial (target list queued) |
| `tcc-privacy-bypass-audit` | `skills/sandbox-tcc-bypass/SKILL.md` | TCC / privacy bypass | Partial (target list queued) |
| `trusted-cloud-compute-audit` | `skills/pcc-service-safety/SKILL.md` | Trusted cloud compute / iCloud ADP / Private Relay | Partial (target list queued) |
| `usb-device-served-parser-audit` | `skills/device-served-parser/SKILL.md` | USB device-served parser | Partial (target list queued) |
| `video-toolbox-media-parser-audit` | `skills/video-codec/SKILL.md` | Media codec parser | Partial (target list queued) |
| `webkit-browser-attack-audit` | `skills/webkit-source-hunt/SKILL.md` | WebKit browser attack | Partial (target list queued) |
| `wireless-proximity-audit` | `skills/wireless-proximity-chain/SKILL.md` | Wireless proximity → AP | Partial (target list queued) |
| `xpc-privileged-daemon-audit` | `skills/privileged-sink-gap/SKILL.md` | Privileged XPC daemon bypass | Partial (target list queued) |
| `zero-click-expansion-audit` | `skills/zero-click-scout/SKILL.md` | 0-click RCE | Partial (target list queued) |

Remaining out-of-scope or hardware-dependent categories: bespoke web/cloud RCE/domain takeover that requires external Apple server recon (the `apple-cloud-services-audit` campaign covers the on-device client angle only), watchOS/tvOS/visionOS-specific surfaces that require dedicated device labs, and physical fault-injection or chip-probing attacks that cannot be triggered from software. Software-reachable chip-level attacks and speculative-execution side channels are now covered by dedicated campaigns, but are lower priority than memory-corruption and auth-bypass leads.

Action: run each campaign with `node runner/static-audit-skill-runner.mjs --campaign config/campaigns/<id>.yaml`; then load the referenced skill and drive each emitted lead to a Gate-0 artifact. Run `node runner/build-change-detector.mjs --rerun` after each host software update to re-target campaigns at the new build. Update `data/focus.json` to include these frames so hunter rotation gives them airtime.

---

## 8. Prioritized backlog — what to add now

1. **Run the nine payout-gap static-audit campaigns and add their leads to the hunter queue.**

2. **Add to `data/reachable_parsers.tsv` this week:**
   - NFS client reply parser (kernel)
   - SMB client reply parser (kernel)
   - `cd9660` mount parser
   - `msdosfs` mount parser
   - Mail IMAP/MIME client parser
   - Safari / WebKit resource loader (optional separate lane)

2. **Create skills for missing categories:**
   - `skills/network-filesystem-client/SKILL.md` (NFS/SMB/AFP/WebDAV hostile-server methodology)
   - Update `skills/filesystem-kext/SKILL.md` to explicitly include network filesystem clients
   - `skills/mail-calendar-sync-client/SKILL.md`

3. **Build `scripts/discover-surfaces.py`:**
   - Enumerate loaded kexts (`kextstat`), XPC services (`launchctl list`), QuickLook generators, Spotlight importers, on-disk bundles, network daemons.
   - Cross-reference against `data/reachable_parsers.tsv` and `memory-snapshot/project_*` files.
   - Output a ranked list of unmapped surfaces with reachability hints.

4. **Update `skills/attack-surface-map/SKILL.md`:**
   - Add network filesystem clients, network daemon clients, and first-party app bundles as explicit categories.
   - Reference this inventory.

5. **Update `skills/known-walls/SKILL.md`:**
   - Add the NFS miss as evidence that surface-map gaps cause misses.
   - Require a surface-coverage review before any `dead` verdict on filesystem or network-client components.

---

## 9. Exclusions — do NOT add these

From `skills/known-walls/SKILL.md`:

- Exotic codecs (WebP/ICC/DICOM/morx) on 25F80 — proven dead.
- AirPlay :7000 pre-auth — proven dead.
- SFAnalytics — data-vault gated.
- `trustd` AIA `caIssuers` — proven dead.
- MDQuery privacy reads / file metadata — policy-dead.
- App-Sandbox MIG/XPC allowlist — audited NEG 25F80; re-diff only.

Any new surface proposal must be checked against `known-walls` first.
