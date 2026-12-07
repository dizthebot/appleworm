#!/usr/bin/env python3
# Dedup recent APPLEWORM infra/error observations into distinct SIGNATURES ranked by
# count, so the overseer (the improvement LLM) gets the SPECIFIC top recurring
# errors to root-cause and fix structurally — not just an aggregate transient-infra %.
# Every error should lead back to the improvement LLM to be resolved; the aggregate
# "35% transient-infra" is not actionable, "55x tart clone utimes EPERM" is.
import sys, os, json, re, collections, subprocess, signal, hashlib

root = os.environ.get("APPLEWORM_ROOT") or os.getcwd()
learning = os.environ.get("APPLEWORM_LEARNING_DIR") or os.path.join(root, "data", "learning")
f = os.path.join(learning, "feedback.jsonl")
DEFAULT_TOP_N = 6
DEFAULT_FEEDBACK_ISSUES_TIMEOUT_SEC = 5
# A "recurring error" is a blocker that is STILL FIRING. The read window is a
# raw line count, so a class that was gated or fixed a day ago keeps dominating
# the top-N until it scrolls out, and the overseer then re-root-causes a dead
# blocker every pass. Rank a signature only when its NEWEST occurrence sits
# inside the recency window, measured against the ledger's own latest row rather
# than wall clock so replays and fixtures stay deterministic. 0 disables it.
DEFAULT_MAX_AGE_SEC = 12 * 3600


def recurring_max_age_sec():
    raw = os.environ.get("APPLEWORM_RECURRING_ERROR_MAX_AGE_SEC", "").strip()
    if not raw:
        return DEFAULT_MAX_AGE_SEC
    try:
        return int(float(raw))
    except ValueError:
        return DEFAULT_MAX_AGE_SEC


def feedback_issues_timeout_sec():
    raw = os.environ.get("APPLEWORM_TOP_RECURRING_FEEDBACK_ISSUES_TIMEOUT_SEC", "").strip()
    if not raw:
        return DEFAULT_FEEDBACK_ISSUES_TIMEOUT_SEC
    try:
        return max(0.01, float(raw))
    except ValueError:
        return DEFAULT_FEEDBACK_ISSUES_TIMEOUT_SEC


MAX_AGE_SEC = recurring_max_age_sec()


# A recurring signature is only worth re-root-causing while the blocker is STILL
# FIRING. The 12h recency window (MAX_AGE_SEC) catches blockers that scrolled out
# of time, but a lead the scheduler has ALREADY parked keeps firing timestamps
# inside that window while being non-actionable: yield-next/hunter admission defer
# it, so re-ranking it just makes the overseer re-root-cause a parked lead every
# pass (the necp-stats-arena-defunct and agx-saved-state-pac storms). pipeline-
# metrics.mjs already suppresses recurring-feedback alerts whose lead workspace is
# cooled-no-progress/cooldown (recurringFeedbackWorkspaceCooldown); mirror that
# here so both producers agree. This is a parked-lead demotion, never a kill: when
# the lead re-opens on a resource delta its workspace status leaves the cooled set
# and the signature re-ranks. A missing/active manifest keeps the signature
# visible (fail-open) so real still-firing blockers are never hidden.
COOLED_WORKSPACE_STATUSES = {"cooled-no-progress", "cooldown"}
LEAD_WORKSPACE_DIR_COMPONENT_MAX = 180


def lead_workspace_dir_component(key):
    safe = re.sub(r"[^a-z0-9_-]", "_", str(key or "").strip().lower()) or "unknown"
    if len(safe) <= LEAD_WORKSPACE_DIR_COMPONENT_MAX:
        return safe
    suffix = "--" + hashlib.sha256(str(key or "").strip().encode("utf-8")).hexdigest()[:16]
    prefix_max = max(8, LEAD_WORKSPACE_DIR_COMPONENT_MAX - len(suffix))
    prefix = re.sub(r"^[_-]+|[_-]+$", "", safe[:prefix_max]) or "lead"
    return prefix + suffix


def lead_workspace_candidates(lead):
    lead = str(lead or "").strip()
    if not lead:
        return []
    while lead.startswith("yield:yield:"):
        lead = lead[len("yield:"):]
    variants = [lead, lead[len("yield:"):] if lead.startswith("yield:") else "yield:" + lead]
    out = []
    for cand in variants:
        if cand and cand not in out:
            out.append(cand)
    return out


def lead_workspace_status(lead):
    for cand in lead_workspace_candidates(lead):
        mp = os.path.join(root, "work", "leads", lead_workspace_dir_component(cand), "manifest.json")
        try:
            with open(mp, encoding="utf-8", errors="replace") as fh:
                m = json.load(fh)
        except (OSError, ValueError):
            continue
        status = str(m.get("status") or "").strip().lower()
        if status:
            return status
    return ""


def leads_workspace_cooled(lds):
    lds = [ld for ld in lds if ld]
    if not lds:
        return False
    for ld in lds:
        if lead_workspace_status(ld) not in COOLED_WORKSPACE_STATUSES:
            return False
    return True


def signature_workspace_cooled(sig, sig_leads):
    # Suppress a signature only when EVERY contributing lead's canonical workspace
    # is parked. A missing manifest or any non-cooled status means at least one
    # lead is still live, so the blocker is still firing and stays visible.
    return leads_workspace_cooled(sig_leads.get(sig, ()))


def parse_args(argv):
    args = list(argv[1:])
    if any(arg in ("-h", "--help") for arg in args):
        print("usage: top-recurring-errors.py [--json] [N]\n\nRank recent unresolved feedback error signatures. N defaults to 6.")
        sys.exit(0)
    json_output = False
    if "--json" in args:
        json_output = True
        args.remove("--json")
    if not args:
        return DEFAULT_TOP_N, json_output
    if len(args) > 1:
        print("usage: top-recurring-errors.py [--json] [N]", file=sys.stderr)
        sys.exit(2)
    try:
        return int(args[0]), json_output
    except ValueError:
        print("usage: top-recurring-errors.py [--json] [N]", file=sys.stderr)
        sys.exit(2)

topn, json_output = parse_args(sys.argv)
try:
    lines = open(f, encoding="utf-8", errors="replace").read().splitlines()[-800:]
except OSError:
    sys.exit(0)

def exact_sip_on_recovery_builds():
    cfg = os.path.join(root, "config", "lab-resources.yaml")
    try:
        text = open(cfg, encoding="utf-8", errors="replace").read()
        ts = int(os.path.getmtime(cfg))
    except OSError:
        return {}
    m = re.search(r"(?im)^\s*sip_on_base:\s*([^\s#]+)", text)
    if not m:
        return {}
    base = m.group(1).strip()
    if "sipon" not in base.lower() and "sip-on" not in base.lower():
        return {}
    build = ""
    b = re.search(r"\b(2[0-9][A-Z][A-Z0-9]+)\b", base, re.I)
    if b:
        build = b.group(1).lower()
    if not build:
        return {}
    return {build: ts}

INFRA_OUTCOMES = {"error", "invalid", "run_error", "boot_timeout", "timeout", "infra_error"}
RECOVERY_OUTCOMES = {"completed_no_crash", "runnable", "crashed", "crashed_unverified"}
EXACT_SIP_ON_RECOVERY_BY_BUILD = exact_sip_on_recovery_builds()

def normalize_signature_part(txt):
    # Normalize volatile bits (addrs, hashes, paths, pids/counts), but keep the
    # typed producer/oracle for synthetic watchdog rows so unrelated producers
    # do not collapse into one bucket.
    sig = str(txt or "")[:400]
    sig = re.sub(r"0x[0-9a-fA-F]+", "0xH", sig)
    sig = re.sub(r"\b(?=[0-9a-fA-F]*\d)[0-9a-fA-F]{7,}\b", "H", sig)
    sig = re.sub(r"(^|[\s=:(\[\"'])/\S+", r"\1P", sig)
    sig = re.sub(r"\b\d+(?:\.\d+)?(?:ms|s|m|h|gb|%)?\b", "N", sig, flags=re.I)
    # Case-fold the free-text message tail so case variants of the same evidence
    # marker (e.g. GUI_PREFLIGHT_BEGIN vs gui_preflight_begin) collapse into one
    # dedup bucket instead of splitting the recurring-error count.
    return clip_signature(" ".join(sig.split()).lower(), 120)

def signature_hash(txt):
    h = 0x811c9dc5
    for ch in str(txt or ""):
        h ^= ord(ch)
        h = (h * 0x01000193) & 0xffffffff
    return f"{h:08x}"

def clip_signature(txt, n=120):
    val = " ".join(str(txt or "").split())
    if len(val) <= n:
        return val
    suffix = "#" + signature_hash(val)
    head = val[:max(1, n - len(suffix))].rstrip(" \t:;,_-")
    return head + suffix

def structured_feedback_token(value, fallback="unknown", max_len=72):
    raw = str(value or "").strip()
    if not raw:
        return fallback
    normalized = raw[:500]
    normalized = re.sub(r"0x[0-9a-fA-F]+", "0xH", normalized)
    normalized = re.sub(r"(^|[\s=:(\[\"'])/\S+", r"\1P", normalized)
    normalized = " ".join(normalized.split()).lower()
    slug = re.sub(r"[^a-z0-9._:+/-]+", "-", normalized)
    slug = re.sub(r"-+", "-", slug).strip("-")
    return clip_signature(slug or fallback, max_len)

def target_feedback_token(value, fallback="unknown-target", max_len=72):
    # A target is frequently a stable Apple IMAGE PATH (e.g. /usr/lib/dyld,
    # /System/.../Foundation.framework/Foundation). structured_feedback_token
    # collapses any absolute path to the single volatile-path placeholder "p",
    # which erases the one discriminator the overseer reads to root-cause a
    # recurring blocker ("target=p" for dyld, Foundation, multi-touch, appleraid
    # all alike). Reduce a path-valued target to its basename first so the image
    # name survives, then tokenize normally. Non-path targets (bundle ids, plain
    # names, prose) are passed through unchanged.
    raw = str(value or "").strip()
    if raw.startswith("/"):
        base = os.path.basename(raw.rstrip("/")) or raw
        raw = base
    return structured_feedback_token(raw, fallback, max_len)

def feedback_watchdog_signature(r, txt):
    m = re.search(r"\boriginal oracle=([^;]+)", txt, re.I)
    original_oracle = m.group(1) if m else ""
    action = structured_feedback_token(r.get("action_type") or "unknown-action", "unknown-action", 40)
    target = target_feedback_token(r.get("target") or r.get("boundary") or "", "unknown-target", 72)
    oracle = structured_feedback_token(original_oracle or r.get("oracle") or r.get("cheap_filter") or "", "unknown-oracle", 96)
    return clip_signature(f"feedback-watchdog:action={action}:target={target}:oracle={oracle}", 260)

def feedback_watchdog_row(r):
    return re.search(r"doctor feedback watchdog:\s*action crossed pairing-debt grace", feedback_text(r), re.I) is not None

def verify_vm_smoke_infra_row(r):
    txt = feedback_text(r)
    lead = lead_key(r).lower()
    if not lead.startswith("verify-vm:"):
        return False
    if str(r.get("failure_class") or "").lower() != "transient-infra":
        return False
    if str(r.get("outcome") or "").lower() not in INFRA_OUTCOMES:
        return False
    return (
        re.search(r"\bverify-vm\s+status=(run_error|boot_timeout|build_failed)\b", txt, re.I)
        and re.search(r"\bevidence=<nil>", txt, re.I)
    ) is not None

def feedback_issues_currently_clean():
    override = os.environ.get("APPLEWORM_TOP_RECURRING_FEEDBACK_ISSUES_CLEAN", "").strip().lower()
    if override in ("1", "true", "yes", "clean"):
        return True
    if override in ("0", "false", "no", "dirty"):
        return False
    mem = os.path.join(root, "bin", "appleworm-mem")
    if not os.path.exists(mem):
        return False
    proc = None
    try:
        proc = subprocess.Popen(
            [mem, "feedback", "issues", "-n", "1"],
            cwd=root,
            env=os.environ.copy(),
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        stdout, _ = proc.communicate(timeout=feedback_issues_timeout_sec())
    except subprocess.TimeoutExpired:
        if proc is not None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate()
        return False
    except Exception:
        if proc is not None and proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate()
        return False
    if proc.returncode != 0:
        return False
    first = stdout.splitlines()[0] if stdout.splitlines() else ""
    return "none active" in first.lower()

def verify_gate_missing_work_signature(r, txt):
    m = re.search(r"fork/exec\s+(work/\S+):\s+no such file or directory", txt, re.I)
    artifact = m.group(1) if m else ""
    lead = structured_feedback_token(lead_key(r), "unknown-lead", 84)
    artifact_token = structured_feedback_token(artifact, "unknown-artifact", 96)
    return clip_signature(f"method-blocker:verify-gate-missing-work-artifact:lead={lead}:artifact={artifact_token}", 240)

def verify_gate_vre_preflight_signature(r, txt):
    if not re.search(r"\b(pccvre|vrevm)\b", txt, re.I):
        return None
    if not re.search(r"\b(verify-gate exit|verify-gate rc|stopped before vm|cached release candidates)\b", txt, re.I):
        return None
    missing = []
    if re.search(r"\b(vre image=N|matching assets=0|cached release candidates=0|local asset=0)\b", txt, re.I):
        missing.append("asset")
    if re.search(r"\b(request constructor=N|callable constructors=0|constructor=0)\b", txt, re.I):
        missing.append("constructor")
    if re.search(r"\b(allow-research-guests policy unavailable|bootpolicy rawValue\s*[1-9])\b", txt, re.I):
        missing.append("bootpolicy")
    if re.search(r"\b(signature validation unavailable|signature validation .*failed|pccvre signature check=0)\b", txt, re.I):
        missing.append("signature-check")
    build = ""
    m = re.search(r"\b(2[0-9][A-Z][A-Z0-9]+)\b", txt, re.I)
    if m:
        build = m.group(1)
    lead = structured_feedback_token(lead_key(r), "unknown-lead", 84)
    return clip_signature(f"method-blocker:verify-gate-vre-preflight:lead={lead}:build={structured_feedback_token(build, 'unknown-build', 24)}:missing={'+'.join(missing) if missing else 'unknown'}", 220)

def verify_gate_managed_launch_signature(r, txt):
    low = str(txt or "").lower()
    lead = structured_feedback_token(lead_key(r), "unknown-lead", 84)
    if re.search(r"\bklsnoexecutableerr\b", txt, re.I):
        return f"method-blocker:launchservices-no-executable-before-app-main:lead={lead}"
    mentions = re.search(r"\b(verify-gate|wrapped|direct executable|signed|retained app|managed-host)\b", low)
    empty = re.search(r"\b(empty (wrapped )?(stdout|output|stdout/stderr)|(wrapped )?(stdout|output|stdout/stderr) empty|zero stdout|with no output|no stdout/stderr)\b", low)
    before = re.search(r"\b(absent result|result absent|result file absent|no result|absent app container|no app container|absent before observable|before (observable )?(app launch|launch|main|poc|target execution|user-code launch)|managed-host stop gate)\b", low)
    if mentions and empty and before:
        return f"method-blocker:verify-gate-empty-output-before-target:lead={lead}"
    return None

def shell_harness_command_signature(r, txt):
    if not re.search(r"\b(zsh|bash|sh|awk|print|printf|set -u|unbound variable|expanded)\b", str(txt), re.I):
        return None
    if re.search(r"\bawk\s+\$[0-9A-Za-z_]+\b|\bexpanded awk \$[0-9A-Za-z_]+\b|\bunbound variable:?\s*[A-Za-z_][A-Za-z0-9_]*\b", str(txt), re.I):
        return "method-blocker:shell-harness-quoting:awk-field-expanded-under-shell"
    if re.search(r"\b(?:zsh\s+)?print\b", str(txt), re.I) and re.search(r"\b(?:parsed option|bad option|unknown option|print separator)\b", str(txt), re.I):
        return "method-blocker:shell-harness-quoting:print-option-parsing"
    if re.search(r"\blog\b", str(txt), re.I) and re.search(r"\b(?:builtin|too many arguments|too few arguments|resolved log as builtin)\b", str(txt), re.I):
        return "method-blocker:shell-harness-observer-path:bare-log-builtin"
    return None

# Genuine companion/USB-hardware failure_subtypes: a paired iPhone/iPad or USB
# device is actually required and absent. Any other typed subtype
# (consumer-absent, device-absent, session-absent, producer-absent, ...) is a
# different blocker class (e.g. a static cross-version diff whose iOS runtime
# consumer/simulator is absent) and must NOT be swept into the companion
# signature by the prose heuristic. Per CLAUDE.md "Structured signals, not
# substring matching": trust the typed enum; only fall back to prose when the
# row carries no structured subtype (untyped/legacy rows).
COMPANION_HARDWARE_SUBTYPES = {"companion-absent", "hardware-absent"}

def hardware_blocker_feedback_signature(r, txt):
    lead = structured_feedback_token(lead_key(r), "unknown-lead", 84)
    subtype = str(r.get("failure_subtype") or "").strip().lower()
    if subtype and subtype not in COMPANION_HARDWARE_SUBTYPES:
        if re.search(r"\biomedia\b", txt, re.I) and re.search(r"\bremovable=no\b", txt, re.I) and re.search(r"\bejectable=no\b", txt, re.I):
            return f"hardware-blocker:external-volume-unavailable-iomedia:lead={lead}"
        return None
    if re.search(r"\bcoredevice\b", txt, re.I) and re.search(r"\b(unavailable|no usb device|no live companionlink|no live universalcontrol|no live ipad)\b", txt, re.I):
        return f"hardware-blocker:companion-unavailable-coredevice:lead={lead}"
    if re.search(r"\biomedia\b", txt, re.I) and re.search(r"\bremovable=no\b", txt, re.I) and re.search(r"\bejectable=no\b", txt, re.I):
        return f"hardware-blocker:external-volume-unavailable-iomedia:lead={lead}"
    return None

def verify_vm_clone_signature(txt):
    if (
        re.search(r"\b(?:verify-vm|tart|clone)\b", txt, re.I)
        and re.search(r"\b(?:clone failed|failed before guest|before guest|pre-guest|guest never booted)\b", txt, re.I)
        and re.search(r"\butimes(?:\(2\))?\b", txt, re.I)
        and re.search(r"\b(?:operation not permitted|eperm)\b", txt, re.I)
    ):
        return "method-blocker:verify-vm-clone-utimes-eperm"
    return None

def verify_vm_nil_evidence_row(r, txt):
    if not lead_key(r).lower().startswith("verify-vm:"):
        return False
    if not re.search(r"\bverify-vm\s+status=run_error\b", txt, re.I):
        return False
    if not re.search(r"\bevidence=<nil>", txt, re.I):
        return False
    return True

def verify_gate_sip_disabled_signature(r, txt):
    if not re.search(r"\b(sip disabled|system integrity protection status:\s*disabled)\b", txt, re.I):
        return None
    build = ""
    m = re.search(r"\b(2[0-9][A-Z][A-Z0-9]+)\b", txt, re.I)
    if m:
        build = m.group(1)
    lead = structured_feedback_token(lead_key(r), "unknown-lead", 84)
    return f"method-blocker:verify-gate-sip-disabled:lead={lead}:build={structured_feedback_token(build, 'unknown-build', 24)}"

def host_user_precondition_signature(r, txt):
    if not re.search(r"\b(id\s+testuser=no such user|orphaned uid|dscl inventory)\b", txt, re.I):
        return None
    return f"method-blocker:host-user-precondition:lead={structured_feedback_token(lead_key(r), 'unknown-lead', 84)}"

def feedback_text_fallback_signature(r, txt):
    # Per CLAUDE.md "Structured signals, not substring matching": when the row
    # carries a TYPED failure_subtype, the structural blocker identity is the
    # typed tuple (lead, failure_class, subtype, action, target).  Folding the
    # reworded prose message into the signature split ONE recurring blocker into
    # N distinct 1x signatures (a 14x producer-absent Printing staging blocker
    # read as 14 unrelated rows), so the overseer's root-cause instrument
    # reported "no recurring error" and no producer fix was ever prioritized.
    # Only untyped/legacy rows, which carry no structured discriminator, fall
    # back to the normalized free-text message.
    lead = structured_feedback_token(lead_key(r), "unknown-lead", 84)
    failure = structured_feedback_token(r.get("failure_class") or "unknown-failure", "unknown-failure", 40)
    outcome = structured_feedback_token(r.get("outcome") or "unknown-outcome", "unknown-outcome", 40)
    action = structured_feedback_token(r.get("action_type") or "", "unknown-action", 40)
    target = target_feedback_token(r.get("target") or r.get("boundary") or "", "unknown-target", 72)
    head = f"feedback-text:lead={lead}:failure={failure}:outcome={outcome}:action={action}:target={target}"
    subtype = str(r.get("failure_subtype") or "").strip()
    if subtype:
        return clip_signature(f"{head}:subtype={structured_feedback_token(subtype, 'unknown-subtype', 48)}", 280)
    return clip_signature(f"{head}:message={normalize_signature_part(txt)}", 280)

def feedback_error_signature(r, oc):
    txt = r.get("oracle_result") or oc or ""
    low = str(txt).lower()
    if "appleworm_quicklook_managed_host_blocked" in low:
        return "method-blocker:quicklook-managed-host-victim-launch-blocked"
    if (
        "sandbox initialization failed" in low
        and "path filter" in low
    ):
        if re.search(r"\b(qlmanage|quicklook|qlthumbnail|qlthumbnailgenerator)\b", low):
            return "method-blocker:quicklook-qlmanage-sandbox-init-path-filter"
        return "method-blocker:verify-gate-sandbox-init-path-filter"
    if re.search(r"fork/exec\s+work/\S+:\s+no such file or directory", str(txt), re.I):
        return verify_gate_missing_work_signature(r, str(txt))
    vre = verify_gate_vre_preflight_signature(r, str(txt))
    if vre:
        return vre
    managed_launch = verify_gate_managed_launch_signature(r, str(txt))
    if managed_launch:
        return managed_launch
    shell_harness = shell_harness_command_signature(r, str(txt))
    if shell_harness:
        return shell_harness
    hardware = hardware_blocker_feedback_signature(r, str(txt))
    if hardware:
        return hardware
    clone = verify_vm_clone_signature(str(txt))
    if clone:
        return clone
    sip_disabled = verify_gate_sip_disabled_signature(r, str(txt))
    if sip_disabled:
        return sip_disabled
    host_user = host_user_precondition_signature(r, str(txt))
    if host_user:
        return host_user
    if re.search(r"doctor feedback watchdog:\s*action crossed pairing-debt grace", txt, re.I):
        return feedback_watchdog_signature(r, str(txt))
    return feedback_text_fallback_signature(r, str(txt))

def lead_key(r):
    return (r.get("lead") or r.get("lead_key") or r.get("target") or "").strip()

def paired_feedback_record(r, actions_by_id):
    """Fill missing observation identity from its exact structured action row.

    Observation rows intentionally store results, not a duplicate of every
    action field. Recurring-error signatures still need the action type and
    target to be actionable, so join on the stable feedback id instead of
    emitting phantom unknown-action/unknown-target buckets or parsing prose.
    """
    if r.get("kind") != "observation":
        return r
    action = actions_by_id.get(str(r.get("id") or "").strip())
    if not action:
        return r
    observation_lead = lead_key(r)
    action_lead = lead_key(action)
    if observation_lead and action_lead and observation_lead != action_lead:
        return r
    merged = dict(r)
    for field in ("action_type", "target", "boundary"):
        if not str(merged.get(field) or "").strip() and str(action.get(field) or "").strip():
            merged[field] = action[field]
    return merged

# Synthetic smoke/CLI-exercise rows (e.g. `appleworm-mem feedback action -lead mylead
# -oracle t`) get reconciled by the stale-action watchdog as transient-infra and
# would otherwise dominate the top-N as phantom `unknown-target`/`foo:bar` errors
# the overseer can never root-cause. Drop them so the ranking reflects real infra.
SMOKE_LEADS = {"smoke", "testlead", "mylead", "l"}
SMOKE_TARGETS = {"test", "foo:bar", "foo", "bar", "baz"}
SMOKE_TOKENS = {"test", "t", "cf", "orc"}

def synthetic_smoke_row(r):
    lead = (r.get("lead") or "").strip().lower()
    if lead in SMOKE_LEADS:
        return True
    tgt = (r.get("target") or r.get("boundary") or "").strip().lower()
    if tgt in SMOKE_TARGETS:
        return True
    cf = (r.get("cheap_filter") or "").strip().lower()
    orc = (r.get("oracle") or "").strip().lower()
    # Watchdog rewrites `oracle` to a reconciler string, so recover the original
    # from the oracle_result tail ("original oracle=<x>") when present.
    m = re.search(r"\boriginal oracle=([^;]+)", str(r.get("oracle_result") or ""), re.I)
    orig = (m.group(1).strip().lower() if m else orc)
    if cf in SMOKE_TOKENS and orig in SMOKE_TOKENS:
        return True
    return False

# yield-plan execute emits a dedicated "lead ... does not derive a runnable
# <kind> intent" pre-target exit (exitYieldIntentNotRunnable=3 in
# cmd/appleworm-mem/yield_execute.go). It means the diff/triage never ran: the CVE row
# is structurally not diffable/triageable under this kind right now (wrong
# product, kernel-only input, caches unstaged, no diffable image), NOT a
# tool-contract invalid-command. The runner (runner/hunt-orchestrator.mjs, run.status
# === 3) and the yield-next reader (variantDiffFeedbackIsIntentNotRunnable /
# yieldNextFromInvalidCommandRepairs) BOTH already classify this class as
# structural no-progress and refuse to poison the CVE lead. This analytics
# producer was the one consumer left out of sync: stale pre-fix rows reached the
# ledger as failure_class=invalid-command/outcome=invalid (before the exit-3
# routing fix), and left in the ranking they re-root-caused an already-fixed class
# at the top of every overseer pass until they scrolled past the recency window.
# Mirror the sanctioned dual recognition: the typed failure_subtype for post-fix
# rows, then the exact tool sentinel in the oracle result / memory write for older
# misclassified rows. Keyed on our own tool's fixed sentinel, not free-text prose.
# Matches variantDiffIntentNotRunnableSentinel in cmd/appleworm-mem/yield_next.go.
INTENT_NOT_RUNNABLE_SENTINEL = "does not derive a runnable"

def intent_not_runnable_row(r):
    if str(r.get("failure_subtype") or "").strip().lower() == "intent-not-runnable":
        return True
    for key in ("oracle_result", "memory_write"):
        if INTENT_NOT_RUNNABLE_SENTINEL in str(r.get(key) or "").lower():
            return True
    return False

def feedback_text(r):
    return " ".join(str(r.get(k, "")) for k in (
        "oracle_result",
        "memory_write",
        "target",
        "input",
        "artifact",
    ))


def admission_only_repeat(r, txt):
    text = " ".join([
        str(r.get("next_action") or ""),
        str(r.get("outcome") or ""),
        str(txt or ""),
    ]).lower()
    return bool(re.search(
        r"\b(?:action rejected|admission[- ]only|already parked|remains parked|parked by prior|"
        r"cooled by prior|cooldown|lease rejected)\b",
        text,
    ))


def verify_vm_smoke_recovered(txt):
    return (
        re.search(r"\bverify-vm\b", txt, re.I)
        and (
            re.search(r"\bstatus=completed_no_crash\b|\bcompleted_no_crash\b", txt, re.I)
            or re.search(r"\bcompleted\b", txt, re.I)
        )
        and re.search(r"\bsip[_ -]?enabled\b|\bSIP enabled\b|\bcsrutil\b", txt, re.I)
        and re.search(r"\bno crash\b|\bcompleted_no_crash\b", txt, re.I)
    )

def recovery_observation(r):
    if r.get("kind") != "observation":
        return False
    if r.get("failure_class", "") == "none":
        return True
    if verify_vm_smoke_recovered(feedback_text(r)):
        return True
    return r.get("outcome", "") in RECOVERY_OUTCOMES

def artifact_backed_blocker_transition(r):
    """Return typed progress that moved a lead past an earlier infra blocker.

    A parsed observation is not a clean finding outcome, but when it names a
    different typed blocker and carries a material file it proves the earlier
    execution stage ran. Treating both stages as simultaneously recurring made
    resolved admission failures dominate the overseer queue. Placeholder paths
    and prose-only rows deliberately do not qualify.
    """
    if r.get("kind") != "observation" or str(r.get("outcome") or "").lower() != "parsed":
        return None
    subtype = str(r.get("failure_subtype") or "").strip().lower()
    artifact = str(r.get("artifact") or "").strip()
    if not subtype or not artifact or artifact.upper() in {"NONE", "N/A", "NULL"}:
        return None
    path = artifact if os.path.isabs(artifact) else os.path.join(root, artifact)
    if not os.path.isfile(path):
        return None
    return subtype

def recovery_signatures(r):
    txt = feedback_text(r)
    out = set()
    resolution_key = str(r.get("resolution_key") or "").strip()
    resolved_by = str(r.get("resolved_by") or "").strip()
    recurring_prefix = "recurring-feedback:"
    if resolved_by and resolution_key.startswith(recurring_prefix):
        signature = resolution_key[len(recurring_prefix):].strip()
        if signature:
            out.add(clip_signature(signature, 280))
    for sig in re.findall(r"\bmethod-blocker:[a-z0-9._:+/-]+", txt, re.I):
        # A colon commonly separates the typed signature from recovery prose
        # ("method-blocker:foo: recovered").  It is not part of the stored
        # signature, but the token grammar also legitimately uses colons
        # internally, so strip only trailing separators.
        out.add(clip_signature(sig.lower().rstrip(":"), 220))
    if (
        re.search(r"\butimes(?:\(2\))?\b", txt, re.I)
        and re.search(r"\b(?:verify-vm|tart|clone)\b", txt, re.I)
        and re.search(r"\b(?:green|fixed|post-?fix|control(?:-passed|\s+passed)?|completed|root-?cause|regression)\b", txt, re.I)
    ):
        out.add("method-blocker:verify-vm-clone-utimes-eperm")
    if (
        re.search(r"\bverify-vm\b", txt, re.I)
        and re.search(r"\bevidence=<nil>", txt, re.I)
        and re.search(r"\b(?:green|fixed|falls?\s+back|fallback|explicit evidence|optional fields?|contract|regression)\b", txt, re.I)
    ):
        out.add("method-blocker:verify-vm-feedback-nil-evidence")
    if verify_vm_smoke_recovered(txt):
        out.add("method-blocker:verify-vm-clone-utimes-eperm")
    return out

def sip_disabled_signature_build(sig):
    m = re.match(r"^method-blocker:verify-gate-sip-disabled:lead=[^:]+:build=([a-z0-9._:-]+)$", str(sig or ""), re.I)
    return m.group(1).lower() if m else ""

records = []
actions_by_id = {}
latest_observation_by_id = {}
latest_recovery_by_lead = {}
latest_recovery_by_signature = {}
latest_transition_by_lead = {}
for line in lines:
    try:
        r = json.loads(line)
    except ValueError:
        continue
    records.append(r)
    if r.get("kind") == "action" and str(r.get("id") or "").strip():
        actions_by_id[str(r.get("id")).strip()] = r
    if r.get("kind") == "observation" and str(r.get("id") or "").strip():
        # An observation may be appended again to correct provenance/artifact
        # identity. It is still one attempted action, so only its latest
        # observation participates in recurrence and recovery accounting.
        latest_observation_by_id[str(r.get("id")).strip()] = r

effective_records = [
    r for r in records
    if r.get("kind") != "observation"
    or not str(r.get("id") or "").strip()
    or latest_observation_by_id.get(str(r.get("id")).strip()) is r
]

for r in effective_records:
    transition_subtype = artifact_backed_blocker_transition(r)
    if transition_subtype:
        ld = lead_key(r)
        ts = int(r.get("unix") or 0)
        if ld and ts >= latest_transition_by_lead.get(ld, (0, ""))[0]:
            latest_transition_by_lead[ld] = (ts, transition_subtype)
    if recovery_observation(r):
        ts = int(r.get("unix") or 0)
        for sig in recovery_signatures(r):
            latest_recovery_by_signature[sig] = max(latest_recovery_by_signature.get(sig, 0), ts)
        ld = lead_key(r)
        if ld:
            latest_recovery_by_lead[ld] = max(latest_recovery_by_lead.get(ld, 0), ts)

counts = collections.Counter()
leads = collections.defaultdict(set)
latest_by_signature = {}
subtype_counts = collections.Counter()
subtype_leads = collections.defaultdict(set)
subtype_attempts = collections.Counter()
subtype_admission_repeats = collections.Counter()
latest_by_subtype = {}
# The ledger's own newest row is "now" for recency purposes: it tracks loop
# liveness rather than host clock, so a paused loop or a replayed fixture does
# not silently empty the ranking.
ledger_now = max((int(r.get("unix") or 0) for r in effective_records), default=0)
feedback_issues_clean = feedback_issues_currently_clean()
for r in effective_records:
    r = paired_feedback_record(r, actions_by_id)
    if r.get("kind") != "observation":
        continue
    if recovery_observation(r):
        continue
    if artifact_backed_blocker_transition(r):
        continue
    if synthetic_smoke_row(r):
        continue
    if intent_not_runnable_row(r):
        continue
    if feedback_issues_clean and feedback_watchdog_row(r):
        continue
    if feedback_issues_clean and verify_vm_smoke_infra_row(r):
        continue
    fc = r.get("failure_class", "")
    oc = r.get("outcome", "")
    if fc != "transient-infra" and oc not in INFRA_OUTCOMES:
        continue
    ld = lead_key(r)
    if latest_recovery_by_lead.get(ld, 0) > int(r.get("unix") or 0):
        continue
    transition_ts, transition_subtype = latest_transition_by_lead.get(ld, (0, ""))
    row_subtype = str(r.get("failure_subtype") or "").strip().lower()
    if transition_ts > int(r.get("unix") or 0) and transition_subtype != row_subtype:
        continue
    txt = feedback_text(r)
    sig = feedback_error_signature(r, oc)
    if not sig.strip():
        continue
    if (
        verify_vm_nil_evidence_row(r, txt)
        and latest_recovery_by_signature.get("method-blocker:verify-vm-feedback-nil-evidence", 0)
        >= int(r.get("unix") or 0)
    ):
        continue
    sip_build = sip_disabled_signature_build(sig)
    if sip_build and EXACT_SIP_ON_RECOVERY_BY_BUILD.get(sip_build, 0) > int(r.get("unix") or 0):
        continue
    if latest_recovery_by_signature.get(sig, 0) > int(r.get("unix") or 0):
        continue
    if fc == "transient-infra":
        subtype = row_subtype or "unknown-subtype"
        subtype_counts[subtype] += 1
        latest_by_subtype[subtype] = max(latest_by_subtype.get(subtype, 0), int(r.get("unix") or 0))
        if admission_only_repeat(r, txt):
            subtype_admission_repeats[subtype] += 1
        else:
            subtype_attempts[subtype] += 1
        if ld:
            subtype_leads[subtype].add(ld)
    counts[sig] += 1
    latest_by_signature[sig] = max(latest_by_signature.get(sig, 0), int(r.get("unix") or 0))
    if ld:
        leads[sig].add(ld)

if MAX_AGE_SEC > 0 and ledger_now > 0:
    for sig in [s for s in counts if ledger_now - latest_by_signature.get(s, 0) > MAX_AGE_SEC]:
        del counts[sig]
    for subtype in [s for s in subtype_counts if ledger_now - latest_by_subtype.get(s, 0) > MAX_AGE_SEC]:
        del subtype_counts[subtype]
        subtype_attempts.pop(subtype, None)
        subtype_admission_repeats.pop(subtype, None)
        subtype_leads.pop(subtype, None)

# Demote signatures whose contributing lead workspaces are all cooled/parked: the
# scheduler already deferred them, so they are not actionable recurring errors.
for sig in [s for s in counts if signature_workspace_cooled(s, leads)]:
    del counts[sig]
for subtype in [s for s in subtype_counts if leads_workspace_cooled(subtype_leads.get(s, ()))]:
    del subtype_counts[subtype]
    subtype_attempts.pop(subtype, None)
    subtype_admission_repeats.pop(subtype, None)
    subtype_leads.pop(subtype, None)

top = counts.most_common(topn)
subtype_top = [
    (subtype, n)
    for subtype, n in subtype_counts.most_common()
    if len(subtype_leads.get(subtype, ())) > 1
][:topn]
if json_output:
    print(json.dumps({
        "signatures": [
            {
                "count": n,
                "lead_count": len(leads.get(sig, ())),
                "sample_leads": sorted(leads.get(sig, ())),
                "signature": sig,
                "resolution_key": "recurring-feedback:" + sig,
            }
            for sig, n in top
        ],
        "subtype_aggregates": [
            {
                "admission_repeats": subtype_admission_repeats.get(subtype, 0),
                "attempts": subtype_attempts.get(subtype, 0),
                "count": n,
                "lead_count": len(subtype_leads.get(subtype, ())),
                "sample_leads": sorted(subtype_leads.get(subtype, ())),
                "subtype": subtype,
            }
            for subtype, n in subtype_top
        ],
    }, sort_keys=True))
    sys.exit(0)
for sig, n in top:
    print(f"{n:4d}x [{len(leads.get(sig, ()))} leads] {sig}")
if subtype_top:
    print("subtype-aggregates:")
    for subtype, n in subtype_top:
        print(
            f"{n:4d}x [{len(subtype_leads.get(subtype, ())) } leads, "
            f"attempts={subtype_attempts.get(subtype, 0)}, "
            f"admission-repeats={subtype_admission_repeats.get(subtype, 0)}] subtype={subtype}"
        )
