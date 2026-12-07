#!/usr/bin/env python3
"""Tests for scripts/enforce_package_hold_timeout.py.

Failing-scenario first: each test encodes a way the hold-rot bug actually happened
(2026-09-17 AppleRAID: evidence-complete uid-501 kernel OOB write parked 8 days).
"""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def write(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        if isinstance(obj, str):
            fh.write(obj)
        else:
            json.dump(obj, fh)


class PackageHoldTimeoutTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="appleworm-holdtest-")
        os.environ["APPLEWORM_ROOT"] = self.root
        os.environ["APPLEWORM_PACKAGE_HOLD_TIMEOUT_DAYS"] = "7"
        os.environ["APPLEWORM_PACKAGE_SCAN_DIRS"] = "submissions"
        os.environ["APPLEWORM_SUBMITTED_LEDGER"] = "data/submitted_surfaces.json"
        for mod in list(sys.modules):
            if mod == "enforce_package_hold_timeout":
                del sys.modules[mod]
        sys.path.insert(0, HERE)
        import enforce_package_hold_timeout as mod
        self.mod = mod
        self.mod.ROOT = self.root
        self.mod.HOLD_TIMEOUT_DAYS = 7
        self.mod.SCAN_DIRS = ["submissions"]
        self.mod.SUBMITTED_LEDGER = "data/submitted_surfaces.json"
        self.now = time.time()

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def _pkg(self, name, status, age_days, complete=True, hard_wall=True, flag="not_captured", reason="operator-set", owner="operator", blocker_class="", next_action=""):
        d = os.path.join(self.root, "submissions", name)
        write(os.path.join(d, "PACKAGE_STATUS.json"), {
            "status": status,
            "reason": reason,
            "owner": owner,
            "blocker_class": blocker_class,
            "next_action": next_action,
            "updated_unix": self.now - age_days * 86400,
        })
        write(os.path.join(d, "QA_STATUS.json"), {
            "sip_mode": "sip-on",
            "claims": {"target_flag": flag, "victim_proc": "kernel_task"},
        })
        if complete:
            write(os.path.join(d, "apple", "REPORT.md"), "# report\n")
            write(os.path.join(d, name + "_submission.zip"), "zipbytes")
        if hard_wall:
            write(os.path.join(d, "apple", "evidence", "target-flag-hard-wall.txt"), "FLAG_NOT_CAPTURED=hard_wall: ...\n")
        return d

    def test_expired_evidence_complete_hold_demands_ship_or_close(self):
        """The AppleRAID case: complete package, hold older than the window."""
        self._pkg("appleraid", "hold", age_days=8)
        rep = self.mod.enforce(now=self.now)
        self.assertEqual(len(rep["expired"]), 1)
        row = rep["expired"][0]
        self.assertTrue(row["shippable"])
        self.assertEqual(row["decision_required"], "ship-or-close")
        self.assertIn("ship-or-close", self.mod.summarize(rep))

    def test_reopened_conversion_hold_is_not_ship_or_close(self):
        """A typed reopened conversion hold means old package files are stale."""
        self._pkg("appleraid-reopened", "hold", age_days=8, reason="impact-conversion-reopened")
        rep = self.mod.enforce(now=self.now)
        row = rep["expired"][0]
        self.assertFalse(row["shippable"])
        self.assertEqual(row["decision_required"], "complete-or-close")
        self.assertNotIn("ship-or-close", self.mod.summarize(rep))

    def test_typed_proof_blocker_prevents_false_ship_prompt(self):
        self._pkg("current-build-proof", "hold", age_days=8, hard_wall=False,
                  flag="not_applicable", reason="evidence-integrity-hold",
                  blocker_class="current-build-proof",
                  next_action="capture a current distinct-victim readback")
        row = self.mod.enforce(now=self.now)["expired"][0]
        self.assertFalse(row["shippable"])
        self.assertEqual(row["decision_required"], "complete-or-close")

    def test_fresh_hold_is_not_flagged(self):
        self._pkg("fresh", "hold", age_days=2)
        rep = self.mod.enforce(now=self.now)
        self.assertEqual(rep["expired"], [])
        self.assertEqual(len(rep["within_window"]), 1)
        self.assertIn("no action", self.mod.summarize(rep))

    def test_terminal_status_is_never_flagged(self):
        """A sent package must never be re-surfaced -- that would cause duplicate submissions."""
        self._pkg("already-sent", "sent", age_days=90)
        rep = self.mod.enforce(now=self.now)
        self.assertEqual(rep["expired"], [])
        self.assertEqual(len(rep["terminal"]), 1)

    def test_suppressed_status_is_never_flagged(self):
        self._pkg("dead", "suppressed", age_days=90)
        rep = self.mod.enforce(now=self.now)
        self.assertEqual(rep["expired"], [])

    def test_incomplete_package_asks_to_complete_not_ship(self):
        """No ZIP/report -> must NOT be advertised as shippable."""
        self._pkg("halfbuilt", "hold", age_days=30, complete=False)
        rep = self.mod.enforce(now=self.now)
        row = rep["expired"][0]
        self.assertFalse(row["shippable"])
        self.assertEqual(row["decision_required"], "complete-or-close")

    def test_unsettled_target_flag_blocks_shippable(self):
        """GATE 0b: no capture and no hard-wall record -> not shippable."""
        self._pkg("noflag", "hold", age_days=30, hard_wall=False, flag="not_captured")
        rep = self.mod.enforce(now=self.now)
        self.assertFalse(rep["expired"][0]["shippable"])

    def test_captured_flag_without_hard_wall_is_shippable(self):
        self._pkg("captured", "hold", age_days=30, hard_wall=False, flag="captured")
        rep = self.mod.enforce(now=self.now)
        self.assertTrue(rep["expired"][0]["shippable"])

    def test_not_applicable_flag_counts_as_settled(self):
        """Logic bugs are not_applicable per the rulebook; that is a settled flag, not a gap."""
        self._pkg("logicbug", "hold", age_days=30, hard_wall=False, flag="not_applicable")
        rep = self.mod.enforce(now=self.now)
        self.assertTrue(rep["expired"][0]["shippable"])

    def _ledger(self, tokens):
        import json as _j, os as _o
        d = _o.path.join(self.root, "data"); _o.makedirs(d, exist_ok=True)
        with open(_o.path.join(d, "submitted_surfaces.json"), "w") as fh:
            _j.dump({"entries": [{"token": t, "reason": "already sent"} for t in tokens]}, fh)
        self.mod.SUBMITTED_LEDGER = "data/submitted_surfaces.json"

    def test_already_submitted_package_is_not_advertised_as_shippable(self):
        """2026-09-17: the enforcer itself surfaced an already-submitted package."""
        self._ledger(["appleraid lvg volume count"])
        self._pkg("1788888087-appleraid-lvg-volume-array-sipon-uid501", "hold", age_days=8)
        rep = self.mod.enforce(now=self.now)
        row = rep["expired"][0]
        self.assertEqual(row["decision_required"], "verify-already-submitted")
        self.assertTrue(row["possibly_submitted"])
        self.assertNotIn("ship-or-close", self.mod.summarize(rep))
        self.assertIn("duplicate check", self.mod.summarize(rep))

    def test_unrelated_package_still_ships(self):
        """A ledger entry must not shadow an unrelated package."""
        self._ledger(["appleraid lvg volume count"])
        self._pkg("1799999999-someother-finding", "hold", age_days=8)
        rep = self.mod.enforce(now=self.now)
        row = rep["expired"][0]
        self.assertEqual(row["decision_required"], "ship-or-close")
        self.assertFalse(row["possibly_submitted"])

    def test_single_word_token_cannot_shadow_everything(self):
        """A one-word token like 'nfs' must not suppress every nfs package."""
        self._ledger(["nfs"])
        self._pkg("1789300114-nfs-cb-sequence-slot19", "hold", age_days=8)
        rep = self.mod.enforce(now=self.now)
        self.assertFalse(rep["expired"][0]["possibly_submitted"])

    def test_generic_strategy_suffix_overlap_is_not_a_submitted_match(self):
        """Generic APPLEWORM strategy words are not root-cause identity."""
        tokens = [
            "ASOctaneSupport trust-boundary-audit",
            "ASOctaneSupportXPCService firmware-static-lead",
            "nehelper-cachemanager privileged-sink-gap",
            "apple-neural-engine apple-cve-variant",
            "sharingd sideeffect tcc",
            "coresymbolication",
        ]
        self.assertIsNone(self.mod.submitted_match("1788612372-CoreSymbolication-trust-boundary-audit", tokens))
        self.assertIsNone(self.mod.submitted_match("1787619656-MTLCompilerService-static-lead", tokens))
        self.assertIsNone(self.mod.submitted_match("1788612674-Screen-Sharing-Server-privileged-sink-gap", tokens))
        self.assertIsNone(self.mod.submitted_match("1788668204-xpc-com-apple-ImageIOXPCService-variant-diff-sibli", tokens))
        self.assertIsNone(self.mod.submitted_match("1788463653-sideeffect-tcc-documentrevisions-appsandbox-protec", tokens))

    def test_distinctive_submitted_root_cause_tokens_still_match(self):
        tokens = [
            "appleraid lvg volume count",
            "nfs cb sequence slot oob write",
            "imageio-etc-ktx-unchecked-offset-commpage-read-26a5425a",
        ]
        self.assertEqual(
            self.mod.submitted_match("1788888087-AppleRAID-lvg-volume-array-sipon-uid501", tokens),
            "appleraid lvg volume count",
        )
        self.assertEqual(
            self.mod.submitted_match("1789300114-nfs-cb-sequence-slot19-seqid-highword", tokens),
            "nfs cb sequence slot oob write",
        )
        self.assertEqual(
            self.mod.submitted_match("1789022490-imageio-etc-commpage-arbitrary-read", tokens),
            "imageio-etc-ktx-unchecked-offset-commpage-read-26a5425a",
        )

    def test_other_hold_statuses_covered(self):
        for st in ("not-ready", "addendum-ready", "follow-up-evidence"):
            self._pkg("pkg-" + st, st, age_days=20)
        rep = self.mod.enforce(now=self.now)
        self.assertEqual(len(rep["expired"]), 3)

    def test_unparsable_timestamp_is_an_error_not_a_silent_skip(self):
        d = os.path.join(self.root, "submissions", "notime")
        write(os.path.join(d, "PACKAGE_STATUS.json"), {"status": "hold", "updated_at": ""})
        rep = self.mod.enforce(now=self.now)
        self.assertEqual(len(rep["errors"]), 1)
        self.assertIn("errors", self.mod.summarize(rep))

    def test_invalid_json_is_reported(self):
        d = os.path.join(self.root, "submissions", "broken")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "PACKAGE_STATUS.json"), "w") as fh:
            fh.write("{not json")
        rep = self.mod.enforce(now=self.now)
        self.assertEqual(len(rep["errors"]), 1)

    def test_scan_is_bounded_to_direct_package_children(self):
        """Artifact/quarantine subtrees are not package roots and must not be walked."""
        self._pkg("direct-package", "hold", age_days=8)
        nested = os.path.join(
            self.root, "submissions", "quarantine", "nested-artifact", "PACKAGE_STATUS.json"
        )
        write(nested, {
            "status": "hold",
            "updated_unix": self.now - 30 * 86400,
        })

        paths = self.mod.find_status_files()

        self.assertEqual(paths, [
            os.path.join(self.root, "submissions", "direct-package", "PACKAGE_STATUS.json")
        ])

    def test_iso_updated_at_fallback_parses(self):
        d = os.path.join(self.root, "submissions", "isotime")
        old = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.now - 30 * 86400))
        write(os.path.join(d, "PACKAGE_STATUS.json"), {"status": "hold", "updated_at": old})
        rep = self.mod.enforce(now=self.now)
        self.assertEqual(len(rep["expired"]), 1)
        self.assertGreater(rep["expired"][0]["age_days"], 7)

    def test_expired_sorted_oldest_first(self):
        self._pkg("young", "hold", age_days=8)
        self._pkg("ancient", "hold", age_days=60)
        rep = self.mod.enforce(now=self.now)
        self.assertEqual(rep["expired"][0]["package"], "ancient")

    def test_expired_hold_reports_exact_active_queue_route(self):
        """A stale hold already admitted to the typed queue is active work, not blind rot."""
        pkg = self._pkg("routed-hold", "hold", age_days=8)
        write(os.path.join(self.root, "data", "learning", "pipeline_latest.json"), {
            "metrics": {
                "yield_queue": [{
                    "kind": "package-upgrade",
                    "target": pkg,
                    "blocker_reason": "stale-package-hold",
                }],
            },
        })

        rep = self.mod.enforce(now=self.now)

        self.assertTrue(rep["expired"][0]["routed"])
        self.assertEqual(rep["routed_expired"], 1)
        self.assertEqual(rep["unrouted_expired"], 0)

    def test_expired_hold_routed_by_any_package_lifecycle_kind(self):
        """2026-10-08: package-repair/package-quarantine rows are routes too."""
        rows = []
        for kind in ("package-repair", "package-quarantine", "package-feedback-retackle"):
            pkg = self._pkg("routed-" + kind, "hold", age_days=8, owner="autonomous")
            rows.append({"kind": kind, "target": pkg})
        write(os.path.join(self.root, "data", "learning", "pipeline_latest.json"),
              {"metrics": {"yield_queue": rows}})

        rep = self.mod.enforce(now=self.now)
        by_pkg = {row["package"]: row for row in rep["expired"]}

        for kind in ("package-repair", "package-quarantine", "package-feedback-retackle"):
            row = by_pkg["routed-" + kind]
            self.assertTrue(row["routed"], kind)
            self.assertEqual(row["route_kind"], kind)
            self.assertEqual(row["actionability"], "autonomous-expired-routed")
        self.assertEqual(rep["unrouted_expired"], 0)

    def test_parked_blocker_or_ready_kind_is_not_a_route(self):
        """Opposite edge: package-blocker / package-ready rows are not autonomous work."""
        rows = []
        for kind in ("package-blocker", "package-ready", "variant-diff"):
            pkg = self._pkg("nonroute-" + kind, "hold", age_days=8, owner="autonomous")
            rows.append({"kind": kind, "target": pkg})
        write(os.path.join(self.root, "data", "learning", "pipeline_latest.json"),
              {"metrics": {"yield_queue": rows}})

        rep = self.mod.enforce(now=self.now)

        for row in rep["expired"]:
            self.assertFalse(row["routed"], row["package"])
            self.assertIsNone(row["route_kind"])
            self.assertEqual(row["actionability"], "autonomous-expired-unrouted")
        self.assertEqual(rep["unrouted_expired"], 3)

    def test_operator_owned_expired_hold_reports_typed_shape(self):
        self._pkg("operator-untyped", "hold", age_days=8)
        self._pkg(
            "operator-typed",
            "hold",
            age_days=9,
            blocker_class="external-admission",
            next_action="operator provide a second logged-in Aqua uid",
        )

        rep = self.mod.enforce(now=self.now)
        by_action = rep["expired_by_actionability"]
        rows = {row["package"]: row for row in rep["expired"]}
        summary = self.mod.summarize(rep)

        self.assertEqual(by_action["operator-expired-untyped"], 1)
        self.assertEqual(by_action["operator-expired-typed"], 1)
        self.assertEqual(rep["expired_by_owner_class"]["operator"], 2)
        self.assertFalse(rows["operator-untyped"]["typed_blocker"])
        self.assertTrue(rows["operator-typed"]["typed_blocker"])
        self.assertIn("operator-owned stale hold(s) missing blocker_class/next_action", summary)
        self.assertIn("operator-owned stale hold(s) have typed manual blockers", summary)

    def test_explicit_operator_owner_with_autonomous_work_class_stays_operator(self):
        """Explicit owner=operator is a human gate, not autonomous package work."""
        for cls in ("sip-on-proof", "poc-missing", "repackage-needed", "oracle-validity", "impact-conversion", "insufficient-impact"):
            self._pkg("auto-" + cls, "hold", age_days=8, blocker_class=cls, next_action="do it")
        self._pkg("ext", "hold", age_days=8, blocker_class="external-admission", next_action="operator uid")
        rep = self.mod.enforce(now=self.now)
        rows = {row["package"]: row for row in rep["expired"]}
        self.assertEqual(rows["ext"]["owner_class"], "operator")
        self.assertEqual(rows["ext"]["actionability"], "operator-expired-typed")
        for cls in ("sip-on-proof", "poc-missing", "repackage-needed", "oracle-validity", "impact-conversion", "insufficient-impact"):
            self.assertEqual(rows["auto-" + cls]["owner_class"], "operator", cls)
            self.assertEqual(rows["auto-" + cls]["actionability"], "operator-expired-typed", cls)

    def test_unowned_autonomous_work_class_is_autonomous(self):
        """Rows missing explicit owner still route from typed blocker_class."""
        for cls in ("sip-on-proof", "poc-missing", "repackage-needed", "oracle-validity", "impact-conversion", "insufficient-impact"):
            self._pkg("auto-" + cls, "hold", age_days=8, owner="", blocker_class=cls, next_action="do it")
        rep = self.mod.enforce(now=self.now)
        rows = {row["package"]: row for row in rep["expired"]}

        for cls in ("sip-on-proof", "poc-missing", "repackage-needed", "oracle-validity", "impact-conversion", "insufficient-impact"):
            self.assertEqual(rows["auto-" + cls]["owner_class"], "autonomous", cls)
            self.assertTrue(rows["auto-" + cls]["actionability"].startswith("autonomous-expired"), cls)

    def test_autonomous_expired_hold_reports_unrouted_queue_defect(self):
        self._pkg("autonomous-unrouted", "hold", age_days=8, owner="autonomous")

        rep = self.mod.enforce(now=self.now)
        row = rep["expired"][0]

        self.assertEqual(row["owner_class"], "autonomous")
        self.assertEqual(row["actionability"], "autonomous-expired-unrouted")
        self.assertEqual(rep["expired_by_actionability"]["autonomous-expired-unrouted"], 1)

    def test_expired_hold_does_not_accept_similar_queue_target(self):
        """Opposite edge: basename similarity cannot falsely acknowledge routing."""
        self._pkg("hold", "hold", age_days=8)
        write(os.path.join(self.root, "data", "learning", "pipeline_latest.json"), {
            "metrics": {
                "yield_queue": [{
                    "kind": "package-upgrade",
                    "target": os.path.join(self.root, "submissions", "hold-sibling"),
                    "blocker_reason": "stale-package-hold",
                }],
            },
        })

        rep = self.mod.enforce(now=self.now)

        self.assertFalse(rep["expired"][0]["routed"])
        self.assertEqual(rep["unrouted_expired"], 1)


    def test_operator_owned_current_build_proof_exposes_autonomous_analysis(self):
        # An operator-owned hold whose typed blocker is current-build-proof still has an
        # autonomous static-diff step (patched-vs-reachable) the loop can run with no human
        # seat. Expose it as autonomous_analysis_feasible WITHOUT changing the owner-based
        # actionability -- the human mutation gate stays authoritative.
        self._pkg("linkd-like", "hold", age_days=9, owner="operator",
                  reason="evidence-integrity-hold", blocker_class="current-build-proof",
                  next_action="static diff accept-path on current build")
        rep = self.mod.enforce(now=self.now)
        rows = {e["package"]: e for e in rep["expired"]}
        row = rows["linkd-like"]
        self.assertTrue(row["autonomous_analysis_feasible"])
        self.assertEqual(row["owner_class"], "operator")
        self.assertEqual(row["actionability"], "operator-expired-typed")
        self.assertIn("linkd-like", rep["autonomous_analysis_feasible"])
        self.assertIn("autonomous current-build diff", self.mod.summarize(rep))

    def test_seat_gated_operator_hold_is_not_autonomous_analysis(self):
        # sip-on-proof is purely seat-gated: no autonomous step, must NOT be flagged.
        self._pkg("seat-gated", "hold", age_days=9, owner="operator",
                  blocker_class="sip-on-proof", next_action="operator provide SIP-on seat")
        rep = self.mod.enforce(now=self.now)
        rows = {e["package"]: e for e in rep["expired"]}
        self.assertFalse(rows["seat-gated"]["autonomous_analysis_feasible"])
        self.assertEqual(rep["autonomous_analysis_feasible"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
