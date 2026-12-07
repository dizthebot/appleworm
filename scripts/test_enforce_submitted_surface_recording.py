#!/usr/bin/env python3
"""Tests for scripts/enforce_submitted_surface_recording.py.

Failing-scenario first: each test encodes the way the re-surfacing bug actually
happened (2026-09-26 PrintUITool / OE90000000079):

  - A finding was submitted to Apple out-of-band on 2026-09-04. The loop's submit
    path never ran, so no surface/submitted event was emitted, so the surface never
    entered data/submitted_surfaces.json (a projection of data/hunt_events.jsonl).
  - With no token in the ledger, packageFinding dedup / the crash-flag gate had
    nothing to suppress; the arm re-ranked at its frozen mean and the loop
    re-packaged the SAME finding on 2026-09-24 under a DRIFTED surface string
    (xpc:com.apple.printuitool.agent -> sideeffect:sandbox-network-egress),
    dodging even the older hold dir.

The structural fix: any package whose TYPED PACKAGE_STATUS.status is submitted/sent
must have a surface/submitted event, keyed on every stable identity string the
package advertises (Lead + surface alias) so a later strategy rename still dedups.
Enforcer keys ONLY off typed fields (PACKAGE_STATUS.json {status, lead, ticket},
COMPLETENESS.txt structured key=value lines) -- never report prose.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, ".."))


def write(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        if isinstance(obj, str):
            fh.write(obj)
        else:
            json.dump(obj, fh)


def read_events(path):
    if not os.path.exists(path):
        return []
    out = []
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


class SubmittedSurfaceRecordingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bin_root = tempfile.mkdtemp(prefix="appleworm-mem-bin-")
        cls.mem_bin = os.path.join(cls.bin_root, "appleworm-mem")
        subprocess.run(
            ["go", "build", "-o", cls.mem_bin, "./cmd/appleworm-mem"],
            cwd=REPO_ROOT,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=180,
        )

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.bin_root, ignore_errors=True)

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="appleworm-submrec-")
        os.environ["APPLEWORM_ROOT"] = self.root
        os.environ["APPLEWORM_PACKAGE_SCAN_DIRS"] = "submissions"
        os.environ["APPLEWORM_SUBMITTED_LEDGER"] = "data/submitted_surfaces.json"
        os.environ["APPLEWORM_HUNT_LOG"] = "data/hunt_events.jsonl"
        os.environ["APPLEWORM_MEM_BIN"] = self.mem_bin
        os.environ.pop("APPLEWORM_SUBMITTED_SURFACE_AUTORECORD", None)
        for mod in ("enforce_submitted_surface_recording",):
            sys.modules.pop(mod, None)
        sys.path.insert(0, HERE)
        import enforce_submitted_surface_recording as mod
        self.mod = mod
        mod.ROOT = self.root
        mod.SCAN_DIRS = ["submissions"]
        mod.SUBMITTED_LEDGER = "data/submitted_surfaces.json"
        mod.HUNT_LOG = "data/hunt_events.jsonl"
        mod.APPLEWORM_MEM = self.mem_bin
        mod.AUTORECORD = True
        self.log = os.path.join(self.root, "data", "hunt_events.jsonl")
        self.ledger = os.path.join(self.root, "data", "submitted_surfaces.json")
        # Seed an empty ledger + log so the projection layer has a starting point.
        write(self.ledger, {"_projected_from": "data/hunt_events.jsonl", "entries": []})
        write(self.log, "")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def _pkg(self, name, status, lead=None, surface=None, strategy=None, ticket=None, reason="operator-set"):
        d = os.path.join(self.root, "submissions", name)
        row = {"status": status, "reason": reason, "owner": "operator",
               "updated_unix": time.time()}
        if lead is not None:
            row["lead"] = lead
        if ticket is not None:
            row["ticket"] = ticket
        write(os.path.join(d, "PACKAGE_STATUS.json"), row)
        comp = "APPLEWORM package completeness\n"
        if surface is not None:
            comp += "surface=%s strategy=%s\n" % (surface, strategy or "audit")
        if lead is not None or strategy is not None:
            comp += "Lead: %s\n" % (lead or (name + "-lead"))
        write(os.path.join(d, "COMPLETENESS.txt"), comp)
        return d

    def _tokens_in_log(self):
        toks = []
        for ev in read_events(self.log):
            if ev.get("type") == "surface/submitted":
                toks.append(ev["payload"]["token"])
        return toks

    def _tokens_in_ledger(self):
        with open(self.ledger) as fh:
            data = json.load(fh)
        return [e["token"] for e in data.get("entries", [])]

    # --- THE bug: submitted package absent from the ledger is backfilled ---
    def test_submitted_package_absent_from_ledger_is_backfilled(self):
        self._pkg("1790282733-printuitool", "submitted",
                  lead="xpc-com-apple-printuitool-agent-trust-boundary-audit",
                  surface="sideeffect:sandbox-network-egress",
                  ticket="OE90000000079")
        report = self.mod.enforce(now=time.time())
        self.assertEqual(report["submitted_seen"], 1)
        self.assertTrue(report["backfilled"], "submitted-but-unrecorded package must be backfilled")
        # Lead token present in BOTH the log and the (re-projected) ledger.
        self.assertIn("xpc-com-apple-printuitool-agent-trust-boundary-audit", self._tokens_in_log())
        self.assertIn("xpc-com-apple-printuitool-agent-trust-boundary-audit", self._tokens_in_ledger())

    # --- drift fix: the surface alias is also recorded so a rename still dedups ---
    def test_surface_alias_recorded_alongside_lead(self):
        self._pkg("pkg", "submitted",
                  lead="stable-lead-id",
                  surface="sideeffect:sandbox-network-egress")
        self.mod.enforce(now=time.time())
        toks = self._tokens_in_ledger()
        self.assertIn("stable-lead-id", toks)
        # surface alone is a category (blanket); with a known strategy the composite is recorded.
        self.assertIn("sideeffect:sandbox-network-egress audit", toks)
        self.assertNotIn("sideeffect:sandbox-network-egress", toks)

    # --- 'sent' is terminal-submitted too ---
    def test_sent_status_is_recorded(self):
        self._pkg("pkg", "sent", lead="lead-x")
        report = self.mod.enforce(now=time.time())
        self.assertTrue(report["backfilled"])
        self.assertIn("lead-x", self._tokens_in_ledger())

    # --- idempotent: a second run does not double-record ---
    def test_running_twice_does_not_double_record(self):
        self._pkg("pkg", "submitted", lead="lead-x", surface="surf-y")
        self.mod.enforce(now=time.time())
        first = list(self._tokens_in_log())
        report2 = self.mod.enforce(now=time.time())
        self.assertEqual(self._tokens_in_log(), first, "second run must not re-emit")
        self.assertFalse(report2["backfilled"], "nothing left to backfill")
        self.assertEqual(report2["already_recorded"], 1)

    # --- already in ledger from the start: no emit ---
    def test_already_recorded_is_noop(self):
        write(self.ledger, {"_projected_from": "data/hunt_events.jsonl",
                            "entries": [{"token": "lead-x", "reason": "prior"}]})
        # log must actually contain the event the ledger claims (authoritative stream).
        write(self.log, json.dumps({"seq": 1, "type": "surface/submitted",
                                    "payload": {"token": "lead-x", "reason": "prior"}}) + "\n")
        self._pkg("pkg", "submitted", lead="lead-x")
        report = self.mod.enforce(now=time.time())
        self.assertFalse(report["backfilled"])
        self.assertEqual(report["already_recorded"], 1)

    # --- typed-fields-only: submitted with no resolvable identity is flagged, not guessed ---
    def test_submitted_without_resolvable_identity_is_flagged_not_emitted(self):
        d = os.path.join(self.root, "submissions", "pkg")
        write(os.path.join(d, "PACKAGE_STATUS.json"),
              {"status": "submitted", "reason": "x", "updated_unix": time.time()})
        # No lead, no COMPLETENESS surface/Lead lines.
        write(os.path.join(d, "COMPLETENESS.txt"), "APPLEWORM package completeness\nsome prose only\n")
        report = self.mod.enforce(now=time.time())
        self.assertFalse(report["backfilled"])
        self.assertTrue(report["missing_identity"], "must flag, not guess from prose")
        self.assertEqual(self._tokens_in_log(), [])

    def test_submitted_package_uses_typed_appleworm_package_surface(self):
        d = self._pkg("typed-package", "sent")
        write(os.path.join(d, "APPLEWORM_PACKAGE.json"),
              {"schema_version": "1.0", "surface": "WebKit PathCG shared scratch-context dash-state race"})
        report = self.mod.enforce(now=time.time())
        self.assertFalse(report["missing_identity"])
        self.assertIn("WebKit PathCG shared scratch-context dash-state race", self._tokens_in_ledger())

    # --- non-submitted statuses are ignored entirely ---
    def test_hold_status_ignored(self):
        self._pkg("pkg", "hold", lead="lead-x")
        report = self.mod.enforce(now=time.time())
        self.assertEqual(report["submitted_seen"], 0)
        self.assertEqual(self._tokens_in_log(), [])

    # --- dry-run: report the gap but emit nothing ---
    def test_autorecord_off_reports_but_does_not_emit(self):
        self.mod.AUTORECORD = False
        self._pkg("pkg", "submitted", lead="lead-x")
        report = self.mod.enforce(now=time.time())
        self.assertTrue(report["unrecorded"], "dry-run still surfaces the gap")
        self.assertFalse(report["backfilled"])
        self.assertEqual(self._tokens_in_log(), [])

    # --- backfill is additive: hand-curated rows survive, never reaped by re-projection ---
    def test_backfill_preserves_existing_curated_rows(self):
        # A curated row that no event reproduces (e.g. a retracted-blanket guard row). A full
        # re-projection would reap it; additive merge must keep it.
        write(self.ledger, {"_projected_from": "data/hunt_events.jsonl",
                            "entries": [{"token": "curated-blanket", "reason": "hand-curated; must survive"}]})
        self._pkg("pkg", "submitted", lead="lead-x")
        self.mod.enforce(now=time.time())
        toks = self._tokens_in_ledger()
        self.assertIn("curated-blanket", toks, "additive merge must not reap curated rows")
        self.assertIn("lead-x", toks)

    # --- the recorded reason names the ticket so the ledger is auditable ---
    def test_reason_carries_ticket(self):
        self._pkg("pkg", "submitted", lead="lead-x", ticket="OE90000000079")
        self.mod.enforce(now=time.time())
        ev = [e for e in read_events(self.log) if e.get("type") == "surface/submitted"][0]
        self.assertIn("OE90000000079", ev["payload"]["reason"])


    # --- 2026-10-18: a multi-word surface must not collapse into a one-word whole-surface blanket ---
    def test_multiword_surface_records_scoped_discriminator_not_bare_word(self):
        self._pkg("1788151139-trustd-aia", "sent", surface="Notes / Local Network",
                  strategy="trustd-aia-network-deputy")
        report = self.mod.enforce(now=time.time())
        toks = self._tokens_in_ledger()
        self.assertNotIn("Notes", toks, "bare single-token blanket must never be minted")
        self.assertIn("Notes / Local Network trustd-aia-network-deputy", toks)
        self.assertFalse(report["missing_identity"])

    def test_single_token_only_identity_is_flagged_not_blanketed(self):
        d = os.path.join(self.root, "submissions", "pkg")
        write(os.path.join(d, "PACKAGE_STATUS.json"), {"status": "sent", "reason": "x", "updated_unix": time.time()})
        write(os.path.join(d, "APPLEWORM_PACKAGE.json"), {"surface": "AppleRAID"})
        report = self.mod.enforce(now=time.time())
        self.assertTrue(report["missing_identity"])
        self.assertEqual(self._tokens_in_log(), [])

    def test_legacy_autorecorded_blanket_is_retracted_once_scoped_identity_lands(self):
        name = "1788888087-AppleRAID-lvg"
        legacy = ("auto-recorded: PACKAGE_STATUS.status=sent for %s absent from submitted-surfaces ledger; "
                  "ticket=unknown; operator-set" % name)
        write(self.ledger, {"_projected_from": "data/hunt_events.jsonl", "entries": [
            {"token": "AppleRAID", "reason": legacy},
            {"token": "coresymbolication", "reason": "hand-curated standing protection"}]})
        write(self.log, json.dumps({"seq": 1, "type": "surface/submitted",
                                    "payload": {"token": "AppleRAID", "reason": legacy}}) + "\n")
        self._pkg(name, "sent", surface="AppleRAID", strategy="lvg-volume-array-sipon-uid501")
        report = self.mod.enforce(now=time.time())
        toks = self._tokens_in_ledger()
        self.assertNotIn("AppleRAID", toks)
        self.assertIn("AppleRAID lvg-volume-array-sipon-uid501", toks)
        self.assertIn("coresymbolication", toks, "hand-curated rows are never retracted by the recorder")
        self.assertEqual([r["token"] for r in report["retracted"]], ["AppleRAID"])
        types = [e.get("type") for e in read_events(self.log)]
        self.assertIn("surface/protection-retracted", types)
        # idempotent: second run neither re-mints the blanket nor re-retracts.
        report2 = self.mod.enforce(now=time.time())
        self.assertFalse(report2["retracted"])
        self.assertNotIn("AppleRAID", self._tokens_in_ledger())

    def test_legacy_blanket_kept_when_scoped_identity_absent(self):
        name = "pkg-noscope"
        legacy = "auto-recorded: PACKAGE_STATUS.status=sent for %s absent from submitted-surfaces ledger; ticket=unknown; x" % name
        write(self.ledger, {"_projected_from": "data/hunt_events.jsonl", "entries": [{"token": "nfs", "reason": legacy}]})
        d = os.path.join(self.root, "submissions", name)
        write(os.path.join(d, "PACKAGE_STATUS.json"), {"status": "sent", "reason": "x", "updated_unix": time.time()})
        write(os.path.join(d, "COMPLETENESS.txt"), "surface=nfs\n")
        report = self.mod.enforce(now=time.time())
        self.assertIn("nfs", self._tokens_in_ledger(), "never drop protection without a scoped replacement")
        self.assertFalse(report["retracted"])


    def test_retracted_token_is_never_reminted(self):
        name = "1788099527-smbfs"
        write(self.log, json.dumps({"seq": 1, "type": "surface/submitted", "payload": {"token": "chain-upgrade smbfs-xsym"}}) + "\n"
              + json.dumps({"seq": 2, "type": "surface/submitted", "payload": {"token": "chain-upgrade-lead"}}) + "\n"
              + json.dumps({"seq": 3, "type": "surface/protection-retracted", "payload": {"token": "chain-upgrade-lead"}}) + "\n")
        write(self.ledger, {"_projected_from": "data/hunt_events.jsonl", "entries": [{"token": "chain-upgrade smbfs-xsym", "reason": "x"}]})
        self._pkg(name, "sent", lead="chain-upgrade-lead", surface="chain-upgrade", strategy="smbfs-xsym")
        report = self.mod.enforce(now=time.time())
        self.assertNotIn("chain-upgrade-lead", self._tokens_in_ledger())
        self.assertFalse(report["backfilled"])


if __name__ == "__main__":
    unittest.main()
