package learning

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// A pivot is a documented by-design behavior that changes what a chain needs: a delivery channel that lets a
// weaker attacker position trigger a hop (disk image, preview, attachment), a capability conversion (a
// file write becomes code execution through a login item), or the leak+write combination. The catalog is the
// single source; EVERY entry is UNVERIFIED. It never asserts that a pivot works on a build: only the
// verification ledger (pivot_verifications.jsonl, build-matched) can promote one.

const (
	PivotKindDelivery    = "delivery"
	PivotKindCapability  = "capability"
	PivotKindCombination = "combination"
)

// PivotStatus is the status of one pivot on one build.
type PivotStatus string

const (
	PivotUnverified PivotStatus = "unverified"
	PivotProven     PivotStatus = "proven"
	PivotRefuted    PivotStatus = "refuted"
	PivotBlocked    PivotStatus = "blocked"
)

// PivotVerdicts are the verdicts a verification record may carry.
func PivotVerdicts() []PivotStatus { return []PivotStatus{PivotProven, PivotRefuted, PivotBlocked} }

// PivotPrecondition is what has to happen before a capability pivot fires.
type PivotPrecondition string

const (
	PreconditionNone            PivotPrecondition = "none"
	PreconditionUserLogin       PivotPrecondition = "user-login"
	PreconditionUserInteraction PivotPrecondition = "user-interaction"
	PreconditionReboot          PivotPrecondition = "reboot"
)

// PivotComboLeakWrite is the catalog id of the combination pivot the composer already implements.
const PivotComboLeakWrite = "combination-leak-plus-write-same-domain"

// Pivot is one catalog entry.
type Pivot struct {
	ID        string      `json:"id"`
	Kind      string      `json:"kind"`
	Status    PivotStatus `json:"status"` // always PivotUnverified in the catalog
	Mechanism string      `json:"mechanism"`
	// delivery: an attacker at From can cause a hop that requires To (or less) and arrives through Delivery.
	Delivery Delivery `json:"delivery,omitempty"`
	From     Position `json:"from,omitempty"`
	To       Position `json:"to,omitempty"`
	// capability/combination: FromCapability held at At becomes ToCapability.
	FromCapability Capability        `json:"from_capability,omitempty"`
	ToCapability   Capability        `json:"to_capability,omitempty"`
	At             Position          `json:"at,omitempty"`
	Precondition   PivotPrecondition `json:"precondition,omitempty"`
	Interaction    Interaction       `json:"interaction"`
	DefaultConfig  DefaultConfig     `json:"default_config"`
	UserVisible    UserVisible       `json:"user_visible"`
	// Verify is the concrete runtime check that would promote the pivot.
	Verify string `json:"verify"`
}

func delivery(id string, d Delivery, from, to Position, i Interaction, v UserVisible, mech, verify string) Pivot {
	return Pivot{ID: id, Kind: PivotKindDelivery, Status: PivotUnverified, Mechanism: mech, Delivery: d, From: from, To: to,
		Interaction: i, DefaultConfig: ConfigDefault, UserVisible: v, Verify: verify}
}

// PivotCatalog is the seed catalog: widely documented by-design behaviors only, every one UNVERIFIED.
func PivotCatalog() []Pivot {
	return []Pivot{
		delivery("delivery-disk-image-remote", DeliveryDiskImage, PositionRemoteNetwork, PositionUID501, InteractionOneClick, VisibleNotification,
			"a downloaded disk image is mounted by the user from Finder or Safari",
			"on the SIP-on target, download a benign dmg through the browser, open it, and confirm the consumer process under test ingests it (log line or dtrace probe naming the process) with no extra prompt"),
		delivery("delivery-file-open-handler-remote", DeliveryFileOpenHandler, PositionRemoteNetwork, PositionUID501, InteractionOneClick, VisibleNotification,
			"a downloaded document opens in its registered handler on double click",
			"download a benign file of the lead's type through the browser, open it, and confirm the handler named by the lead parses it (unified log line from that process)"),
		delivery("delivery-quicklook-remote", DeliveryQuickLook, PositionRemoteNetwork, PositionUID501, InteractionPreview, VisibleSilent,
			"Finder and Mail generate previews and thumbnails of received files without opening them",
			"place a benign file of the lead's type where a received file lands, select it in Finder, and confirm the QuickLook consumer process parses it (unified log line or dtrace probe from that process)"),
		delivery("delivery-spotlight-import-sandbox", DeliverySpotlightImport, PositionAppSandbox, PositionUID501, InteractionNone, VisibleSilent,
			"mdworker imports files written to indexed locations without user action",
			"from an App-Sandboxed test app write a benign file of the lead's type into its own container and into the user-readable locations the sandbox allows, then confirm mdworker opens it (fs_usage or log line naming the path)"),
		delivery("delivery-messages-attachment-remote", DeliveryMessagesAttach, PositionRemoteNetwork, PositionUID501, InteractionNone, VisibleNotification,
			"Messages downloads and previews attachments on receipt",
			"send a benign attachment of the lead's type from a second account to the SIP-on target's Messages and confirm the consumer process parses it without user input (unified log line)"),
		delivery("delivery-mail-attachment-remote", DeliveryMailAttach, PositionRemoteNetwork, PositionUID501, InteractionPreview, VisibleSilent,
			"Mail renders attachment previews inline",
			"deliver a benign attachment of the lead's type to the target's Mail account and confirm the preview consumer parses it when the message is selected (unified log line)"),
		delivery("delivery-airdrop-adjacent", DeliveryAirDrop, PositionAdjacentWireless, PositionUID501, InteractionOneClick, VisibleApprovalPrompt,
			"AirDrop hands a file to the receiver after the receiver accepts",
			"send a benign file over AirDrop between two lab devices, accept it, and confirm the lead's consumer process parses the received file; record whether the default receiving setting allows it"),
		delivery("delivery-web-content-remote", DeliveryWebContent, PositionRemoteNetwork, PositionUID501, InteractionOneClick, VisibleSilent,
			"a visited page can trigger downloads and resource loads that reach system consumers",
			"serve a benign resource of the lead's type from a local web server, visit it in Safari, and confirm the consumer process under test ingests it (unified log line)"),
		delivery("delivery-url-scheme-remote", DeliveryURLScheme, PositionRemoteNetwork, PositionUID501, InteractionOneClick, VisibleApprovalPrompt,
			"a web page can open a registered URL scheme after the user confirms",
			"open the lead's URL scheme from a page in Safari and record the prompt text and whether the handler process ingests the payload after confirmation"),
		delivery("delivery-network-mount-adjacent", DeliveryNetworkMount, PositionAdjacentWireless, PositionUID501, InteractionMultiStep, VisibleApprovalPrompt,
			"a user connects to a network share served by the attacker",
			"mount a lab share that serves a benign file of the lead's type, open it, and confirm the consumer process parses it (unified log line); record each user step"),
		delivery("delivery-removable-media-physical", DeliveryRemovableMedia, PositionPhysicalUSB, PositionUID501, InteractionPhysical, VisibleNotification,
			"removable media auto-mounts and is indexed on insertion",
			"insert a lab volume carrying a benign file of the lead's type and confirm the consumer process ingests it without further input (unified log line)"),
		delivery("delivery-xpc-mach-sandbox", DeliveryXPCMach, PositionAppSandbox, PositionUID501, InteractionNone, VisibleSilent,
			"the App Sandbox profile decides which mach services a sandboxed process may look up",
			"from an App-Sandboxed test app, bootstrap_look_up the lead's service name and send one benign message; record the sandbox verdict (sandbox_check result and the service's reply)"),
		delivery("delivery-iokit-userclient-sandbox", DeliveryIOKitUserClient, PositionAppSandbox, PositionUID501, InteractionNone, VisibleSilent,
			"the App Sandbox profile decides which IOKit user clients a sandboxed process may open",
			"from an App-Sandboxed test app, IOServiceOpen the lead's user client and record the result code plus the sandbox verdict (sandbox_check result)"),
		delivery("delivery-syscall-sandbox", DeliverySyscall, PositionAppSandbox, PositionUID501, InteractionNone, VisibleSilent,
			"the App Sandbox profile decides which syscalls a sandboxed process may issue",
			"from an App-Sandboxed test app, issue the lead's syscall with benign arguments and record the errno plus the sandbox verdict"),
		{ID: "capability-launchagent-file-write-uid501", Kind: PivotKindCapability, Status: PivotUnverified,
			Mechanism:      "a file written to the user's LaunchAgents directory runs at the next login (the user sees a Background Items notification)",
			FromCapability: CapabilityFileWrite, ToCapability: CapabilityCodeExec, At: PositionUID501, Precondition: PreconditionUserLogin,
			Interaction: InteractionNone, DefaultConfig: ConfigDefault, UserVisible: VisibleNotification,
			Verify: "with the lead's file-write primitive only, write a benign LaunchAgent plist, log out and in on the SIP-on target, and confirm the agent ran (marker file with the agent's pid and uid) and capture the notification shown"},
		{ID: "capability-launchdaemon-file-write-root", Kind: PivotKindCapability, Status: PivotUnverified,
			Mechanism:      "a file written to the system LaunchDaemons directory runs as root at the next boot",
			FromCapability: CapabilityFileWrite, ToCapability: CapabilityCodeExec, At: PositionRoot, Precondition: PreconditionReboot,
			Interaction: InteractionNone, DefaultConfig: ConfigDefault, UserVisible: VisibleNotification,
			Verify: "with the lead's root file-write primitive only, write a benign LaunchDaemon plist, reboot the SIP-on target, and confirm it ran as uid 0 (marker file) and capture the notification shown"},
		{ID: "capability-shell-profile-file-write-uid501", Kind: PivotKindCapability, Status: PivotUnverified,
			Mechanism:      "a shell startup file runs the next time the user opens a terminal",
			FromCapability: CapabilityFileWrite, ToCapability: CapabilityCodeExec, At: PositionUID501, Precondition: PreconditionUserInteraction,
			Interaction: InteractionOneClick, DefaultConfig: ConfigDefault, UserVisible: VisibleSilent,
			Verify: "with the lead's file-write primitive only, append a benign marker command to the shell startup file, open Terminal on the SIP-on target, and confirm the marker ran"},
		{ID: PivotComboLeakWrite, Kind: PivotKindCombination, Status: PivotUnverified,
			Mechanism:      "an information leak and a write primitive in one domain pair into arbitrary read/write",
			FromCapability: CapabilityMemRead, ToCapability: CapabilityMemWrite, At: PositionKernel, Precondition: PreconditionNone,
			Interaction: InteractionNone, DefaultConfig: ConfigDefault, UserVisible: VisibleSilent,
			Verify: "run the leak and the write against ONE victim instance: use the leaked value as the write target and read the written value back (both artifacts from the same run)"},
	}
}

// PivotByID looks one entry up.
func PivotByID(id string) (Pivot, bool) {
	for _, p := range PivotCatalog() {
		if p.ID == id {
			return p, true
		}
	}
	return Pivot{}, false
}

// PivotVerification is one row of data/learning/pivot_verifications.jsonl.
type PivotVerification struct {
	Unix     int64  `json:"unix"`
	ID       string `json:"id"`
	Build    string `json:"build"`
	Verdict  string `json:"verdict"`
	Artifact string `json:"artifact"`
}

func pivotVerificationFile() string { return dataPath("pivot_verifications.jsonl") }

// RecordPivotVerification validates and appends one record. The build is REQUIRED: a verification only
// ever counts on the build it names.
func RecordPivotVerification(r PivotVerification) error {
	r.ID, r.Build, r.Verdict, r.Artifact = strings.TrimSpace(r.ID), strings.TrimSpace(r.Build), strings.ToLower(strings.TrimSpace(r.Verdict)), strings.TrimSpace(r.Artifact)
	if _, ok := PivotByID(r.ID); !ok {
		return fmt.Errorf("unknown pivot id %q (see `pivot list`)", r.ID)
	}
	if r.Build == "" {
		return fmt.Errorf("-build is required: a verification only counts on the build it names")
	}
	okV := false
	for _, v := range PivotVerdicts() {
		okV = okV || string(v) == r.Verdict
	}
	if !okV {
		return fmt.Errorf("invalid verdict %q (want proven|refuted|blocked)", r.Verdict)
	}
	if r.Artifact == "" {
		return fmt.Errorf("-artifact is required (the log, IPS or capture the verdict rests on)")
	}
	if r.Unix == 0 {
		r.Unix = time.Now().Unix()
	}
	b, _ := json.Marshal(r)
	path := pivotVerificationFile()
	return withStoreFileLock(path+".lock", func() error {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = f.Write(append(b, '\n'))
		return err
	})
}

// ReadPivotVerifications reads the ledger in file order; unreadable lines are skipped.
func ReadPivotVerifications() []PivotVerification {
	f, err := os.Open(pivotVerificationFile())
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []PivotVerification
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var r PivotVerification
		if json.Unmarshal(sc.Bytes(), &r) == nil && r.ID != "" {
			out = append(out, r)
		}
	}
	return out
}

// PivotStatuses resolves every catalog pivot on ONE build: the latest record naming that exact build wins;
// no record (or only records for other builds) is unverified.
func PivotStatuses(recs []PivotVerification, build string) map[string]PivotStatus {
	out := map[string]PivotStatus{}
	for _, p := range PivotCatalog() {
		out[p.ID] = PivotUnverified
	}
	for _, r := range recs {
		if !strings.EqualFold(strings.TrimSpace(r.Build), strings.TrimSpace(build)) || build == "" {
			continue
		}
		out[r.ID] = PivotStatus(r.Verdict)
	}
	return out
}

// pivotHistory counts the observed (successes, trials) over distinct (id, build) verdicts: proven is a
// success, refuted a failure, blocked is no trial.
func pivotHistory(recs []PivotVerification) (k, n int) {
	last := map[string]string{}
	for _, r := range recs {
		last[r.ID+"@"+strings.ToLower(r.Build)] = r.Verdict
	}
	for _, v := range last {
		switch PivotStatus(v) {
		case PivotProven:
			k++
			n++
		case PivotRefuted:
			n++
		}
	}
	return
}

// NewChainContext builds the red-team context for one target build from the verification ledger.
func NewChainContext(build string) ChainContext {
	recs := ReadPivotVerifications()
	k, n := pivotHistory(recs)
	return ChainContext{TargetBuild: build, Pivots: PivotStatuses(recs, build), PivotP: chainHopRate(ChainHopPivot, k, n)}
}

func (c ChainContext) pivotStatus(id string) PivotStatus {
	if st, ok := c.Pivots[id]; ok && st != "" {
		return st
	}
	return PivotUnverified
}

func (c ChainContext) pivotP() float64 {
	if c.PivotP > 0 {
		return c.PivotP
	}
	return chainHopRate(ChainHopPivot, 0, 0)
}

func (c ChainContext) withStatus(id string, st PivotStatus) ChainContext {
	m := make(map[string]PivotStatus, len(c.Pivots)+1)
	for k, v := range c.Pivots {
		m[k] = v
	}
	m[id] = st
	c.Pivots = m
	return c
}

// PivotUse marks a chain node (a delivery-pivot variant) or hop that rests on a catalog pivot.
type PivotUse struct {
	ID     string      `json:"id"`
	Kind   string      `json:"kind"`
	Status PivotStatus `json:"status"`
	Verify string      `json:"verify,omitempty"`
	// BaseRequires is the row's own requires before the pivot lowered it.
	BaseRequires Position `json:"base_requires,omitempty"`
}

func pivotAction(id, verify string) string {
	return fmt.Sprintf("verify pivot %s on the target build: %s", id, verify)
}

// pivotVariants adds, for every live row with a typed delivery, one variant per catalog delivery pivot that
// lowers the row's effective requires to the pivot's From position. A refuted pivot yields none; an
// unverified one yields a variant that carries a pivot hop (Beta prior, needs verification).
func pivotVariants(live []ChainNode, ctx ChainContext) []ChainNode {
	var out []ChainNode
	for _, n := range live {
		if n.Delivery == "" || n.Delivery == DeliveryUnknown || positionIsEntry(n.Requires) {
			continue
		}
		for _, p := range PivotCatalog() {
			if p.Kind != PivotKindDelivery || p.Delivery != n.Delivery || !PositionSatisfies(p.To, n.Requires) || PositionSatisfies(p.From, n.Requires) {
				continue
			}
			st := ctx.pivotStatus(p.ID)
			if st == PivotRefuted {
				continue
			}
			v := n
			v.Identity = n.Identity + "~" + p.ID
			v.Requires = p.From
			v.RequiresCapability = ResolveRequiresCapability("", p.From)
			v.Interaction = WorstInteraction(n.Interaction, p.Interaction)
			v.DefaultConfig = WorstDefaultConfig(n.DefaultConfig, p.DefaultConfig)
			v.UserVisible = WorstUserVisible(n.UserVisible, p.UserVisible)
			v.Pivot = &PivotUse{ID: p.ID, Kind: p.Kind, Status: st, Verify: p.Verify, BaseRequires: n.Requires}
			out = append(out, v)
		}
	}
	return out
}

// capabilityPivotFor finds the non-refuted catalog capability pivot that bridges a loose hop (prev grants a
// capability the next link cannot use directly), preferring a proven one.
func (c ChainContext) capabilityPivotFor(prev, next ChainNode) *Pivot {
	var best *Pivot
	for _, p := range PivotCatalog() {
		if p.Kind != PivotKindCapability || p.FromCapability != prev.GrantCapability || p.ToCapability != next.RequiresCapability || !PositionSatisfies(prev.Grants, p.At) {
			continue
		}
		st := c.pivotStatus(p.ID)
		if st == PivotRefuted {
			continue
		}
		if best == nil || st == PivotProven {
			cp := p
			best = &cp
			if st == PivotProven {
				break
			}
		}
	}
	return best
}
