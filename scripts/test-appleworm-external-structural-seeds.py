#!/usr/bin/env python3

import importlib.util
import json
import struct
import tempfile
import unittest
import zlib
from pathlib import Path
from uuid import UUID


SCRIPT = Path(__file__).with_name("appleworm-external-structural-seeds.py")
SPEC = importlib.util.spec_from_file_location("appleworm_external_structural_seeds", SCRIPT)
SEEDS = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(SEEDS)


EFI_SYSTEM_PARTITION = UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b").bytes_le
BASIC_DATA_PARTITION = UUID("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7").bytes_le


def make_partition(type_guid: bytes, unique: str, first_lba: int, last_lba: int, name: str) -> bytes:
    raw_name = name.encode("utf-16le")[:72].ljust(72, b"\x00")
    return SEEDS.GPT_PARTITION.pack(
        type_guid,
        UUID(unique).bytes_le,
        first_lba,
        last_lba,
        0,
        raw_name,
    )


def make_gpt_image() -> bytes:
    lba = 512
    entries = b"".join([
        make_partition(EFI_SYSTEM_PARTITION, "11111111-1111-1111-1111-111111111111", 4, 7, "EFI"),
        make_partition(BASIC_DATA_PARTITION, "22222222-2222-2222-2222-222222222222", 8, 15, "STATE"),
    ]).ljust(128 * 128, b"\x00")
    part_crc = zlib.crc32(entries) & 0xFFFFFFFF
    header_without_crc = SEEDS.GPT_HEADER.pack(
        SEEDS.GPT_SIGNATURE,
        b"\x00\x00\x01\x00",
        92,
        0,
        0,
        1,
        63,
        4,
        60,
        UUID("33333333-3333-3333-3333-333333333333").bytes_le,
        2,
        128,
        128,
        part_crc,
    )
    header = bytearray(header_without_crc[:92])
    crc = zlib.crc32(header) & 0xFFFFFFFF
    header = bytearray(header_without_crc)
    struct.pack_into("<I", header, 16, crc)
    image = bytearray(lba * 64)
    image[lba:lba + len(header)] = header
    image[2 * lba:2 * lba + len(entries)] = entries
    return bytes(image)


class InternetRecoveryTests(unittest.TestCase):
    def test_cleartext_asset_and_downgrade_seeds_are_structured(self):
        text = """
cid=A64F96125D28533D sn=C079442000SJRWLAX bid=Mac-7BA5B2DFE22DDD8C k=CF4E os=latest bv=17.16.11081.0.0,0 fg=9ECA
AP: OS bridgeOS
AU: http://oscdn.apple.com/content/downloads/RecoveryImage/BaseSystem.dmg
AH: 0DD88446D924DC180B25085F53BEA4A2B148024F69EA93E265AEC2F1102E4CB4
AT: expires=1585251286~access=/content/downloads/RecoveryImage/BaseSystem.dmg~md5=aade63d0bf105b660880b522ee16276f
CU: http://oscdn.apple.com/content/downloads/RecoveryImage/BaseSystem.chunklist
CH: 791BD581006AD8147F988138B434A2CB792D87F4C2187BD992CC06B64234CA4A
CT: expires=1585251286~access=/content/downloads/RecoveryImage/BaseSystem.chunklist~md5=7b7ae5fd362c4ff1b216016121f6cb87
"""
        result = SEEDS.analyze_internet_recovery_text(text, source="fixture")

        risk_types = {row["type"] for row in result["risks"]}
        self.assertIn("cleartext_asset_transport", risk_types)
        self.assertIn("token_carries_md5_selector", risk_types)
        self.assertIn("server_selected_recovery_version", risk_types)
        self.assertIn("network_position_recovery_downgrade_surface", risk_types)
        self.assertEqual(result["request_params"]["bid"], "Mac-7BA5B2DFE22DDD8C")
        self.assertTrue(all(seed["kind"] == "internet_recovery_protocol_seed" for seed in result["seeds"]))


class KeychainRuleTests(unittest.TestCase):
    def test_chainfix_style_config_extracts_keychain_facets(self):
        text = """
---
rules:
- name: "Apple ID Recovery Should Not Be Synced"
  criteria:
  - key: svce
    in:
    - com.apple.account.idms.password-reset-token
    - com.apple.account.idms.password-reset-token-backup
  - key: agrp
    value: apple
  assert:
  - key: sync
    value: 0
actions:
- name: "Remove Search Party Network"
  criteria:
  - key: agrp
    value: com.apple.ProtectedCloudStorage
  - key: labl
    value: PCS com.apple.icloud.searchparty
    partial: true
  action: remove
"""
        result = SEEDS.extract_keychain_rule_seeds(text, source="fixture")
        values = {row["value"] for row in result["seeds"]}

        self.assertIn("com.apple.account.idms.password-reset-token", values)
        self.assertIn("apple", values)
        self.assertIn("PCS com.apple.icloud.searchparty", values)
        tagged = {row["value"]: set(row["tags"]) for row in result["seeds"]}
        self.assertIn("apple_id_recovery_token", tagged["com.apple.account.idms.password-reset-token"])
        self.assertIn("broad_apple_access_group", tagged["apple"])
        self.assertIn("pcs_cloud_secret", tagged["PCS com.apple.icloud.searchparty"])


class DiskIoOracleTests(unittest.TestCase):
    def test_gpt_partition_mapping_uses_byte_ranges_once(self):
        image = make_gpt_image()
        result = SEEDS.analyze_disk_io(image, events=[
            {"op": "read", "path": "/disk.img", "offset": 4 * 512, "length": 512, "buffer_hash": "a"},
            {"op": "read", "path": "/disk.img", "offset": 4 * 512, "length": 512, "buffer_hash": "a"},
            {"op": "write", "path": "/disk.img", "offset": 15 * 512 + 511, "length": 1, "buffer_hash": "b"},
            {"op": "read", "path": "/disk.img", "offset": 7 * 512, "length": 1024, "buffer_hash": "c"},
            {"op": "read", "path": "/disk.img", "offset": len(image) + 1, "length": 4, "buffer_hash": "d"},
        ])

        self.assertTrue(result["gpt"]["header_crc32_valid"])
        self.assertTrue(result["gpt"]["part_array_crc32_valid"])
        self.assertEqual(result["gpt"]["partitions"][0]["name"], "EFI")
        self.assertEqual(result["gpt"]["partitions"][0]["first_byte"], 4 * 512)
        self.assertEqual(result["gpt"]["partitions"][1]["last_byte_exclusive"], 16 * 512)
        self.assertEqual(result["mapped_events"][0]["partition"], "EFI")
        self.assertEqual(result["mapped_events"][2]["partition"], "STATE")
        self.assertEqual(result["mapped_events"][3]["partition"], "CROSS_PARTITION")
        self.assertEqual(result["out_of_bounds_events"], 1)
        self.assertEqual(result["repeated_events"][0]["count"], 2)


class TeVzTests(unittest.TestCase):
    def test_te_header_parser_classifies_runtime_driver(self):
        data = SEEDS.TE_HEADER.pack(
            SEEDS.TE_SIGNATURE,
            0xAA64,
            3,
            0x0C,
            0x20,
            0x1000,
            0x2000,
            0x80000000,
        ) + b"\x00" * 64

        record = SEEDS.parse_te_header(data, source="fixture.te")

        self.assertIsNotNone(record)
        self.assertEqual(record["machine_name"], "arm64")
        self.assertEqual(record["subsystem_name"], "efi_runtime_driver")
        self.assertTrue(record["high_signal"])


class FromRickmarkTests(unittest.TestCase):
    def test_from_rickmark_writes_all_supported_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "rickmark"
            out = Path(tmp) / "out"
            (root / "apple_net_recovery").mkdir(parents=True)
            (root / "apple_net_recovery" / "README.md").write_text(
                "cid=A sn=S bid=Mac-X os=latest\nAU: http://oscdn.apple.com/BaseSystem.dmg\nAT: expires=1~md5=abc\n"
            )
            (root / "chainfix" / "data").mkdir(parents=True)
            (root / "chainfix" / "data" / "config.yaml").write_text(
                'rules:\n- name: "R"\n  criteria:\n  - key: svce\n    value: com.apple.account.idms.password-reset-token\n'
            )
            (root / "badusb").mkdir(parents=True)
            (root / "badusb" / "config.json").write_text(json.dumps({
                "db": {"queries": {"read": [{"query": "INSERT INTO reads VALUES (?, ?)", "args": ["one"]}]}}
            }))
            (root / "peiutil" / "spec" / "fixtures").mkdir(parents=True)
            (root / "peiutil" / "spec" / "fixtures" / "boot.te").write_bytes(
                SEEDS.TE_HEADER.pack(SEEDS.TE_SIGNATURE, 0x8664, 1, 0x0B, 0x20, 1, 2, 3)
            )

            manifest = SEEDS.run_from_rickmark(root, out)

            self.assertIn("internet_recovery", manifest["outputs"])
            self.assertIn("keychain_pcs_rules", manifest["outputs"])
            self.assertIn("badusb_oracle_review", manifest["outputs"])
            self.assertIn("te_vz_firmware", manifest["outputs"])
            self.assertEqual(json.loads((out / "badusb_oracle_review.json").read_text())["findings"][0]["type"], "query_placeholder_mismatch")
            self.assertEqual(json.loads((out / "te_vz_firmware.json").read_text())["record_count"], 1)

    def test_from_rickmark_discovers_cached_repos_and_exports_importable_static_leads(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "rickmark"
            repo = root / "security_research"
            (repo / ".git").mkdir(parents=True)
            (repo / "README.md").write_text(
                "Internet Recovery\n"
                "os=latest bid=Mac-TEST\n"
                "AU: http://oscdn.apple.com/BaseSystem.dmg\n"
                "AT: expires=1~md5=abc\n"
            )
            (repo / "NOTES.txt").write_text(
                "SecItem audit for com.apple.account.idms.password-reset-token and PCS com.apple.icloud.searchparty\n"
            )
            (repo / "driver.te").write_bytes(
                SEEDS.TE_HEADER.pack(SEEDS.TE_SIGNATURE, 0xAA64, 1, 0x0C, 0x20, 1, 2, 3)
            )
            out = Path(tmp) / "out"

            manifest = SEEDS.run_from_rickmark(root, out)
            repo_inventory = json.loads((out / "repo_inventory.json").read_text())
            static_leads = json.loads((out / "static_leads.json").read_text())

        self.assertEqual(repo_inventory["repo_count"], 1)
        self.assertIn("internet_recovery_repo_scan", manifest["outputs"])
        self.assertIn("keychain_pcs_repo_scan", manifest["outputs"])
        self.assertIn("te_vz_repo_scan", manifest["outputs"])
        self.assertGreaterEqual(len(static_leads), 4)
        for lead in static_leads:
            self.assertTrue(lead["id"].startswith("static-lead:external-structural-"))
            self.assertTrue(lead["image_path"].startswith("external://"))
            self.assertTrue(lead["pattern_kind"])
            self.assertIn("Gate-0 runtime artifact", lead["required_runtime_artifact"])
            self.assertIn("static_only=HOLD", lead["notes"])


class GitHubIndexTests(unittest.TestCase):
    def test_github_metadata_index_flags_apple_security_repos_without_cloning_everything(self):
        repos = [
            {
                "name": "mojo_thor",
                "html_url": "https://github.com/rickmark/mojo_thor",
                "description": "Research about malware that infects the EFI and SMC of Apple MacBooks.",
                "language": "Assembly",
                "pushed_at": "2026-07-22T12:06:15Z",
            },
            {
                "name": "postgres",
                "html_url": "https://github.com/rickmark/postgres",
                "description": "Mirror of the official PostgreSQL GIT repository.",
                "language": "C",
                "pushed_at": "2026-09-07T07:25:03Z",
            },
        ]

        index = SEEDS.github_repo_index(repos)

        self.assertEqual(index["repo_count"], 2)
        self.assertEqual(index["high_signal_count"], 1)
        self.assertEqual(index["high_signal_repos"][0]["name"], "mojo_thor")
        self.assertIn("firmware-boot", index["high_signal_repos"][0]["signals"])


class AppleResearchCorpusTests(unittest.TestCase):
    PACKAGES = [
        "io80211_anqp_nai_realm_oob_read_CONFIRMED_20260724.zip",
        "AppleRAID_V1_COUNT_CAPACITY_OOB_WRITE_26A5416b_20260823.zip",
        "apfs_btree_node_compact_uid502_controlled_kernel_write_26A5378n_20260725.zip",
        "_PENDING_APPLEAVE2_HEVC_SIGNED_COUNT_LIST_TAIL_WRITE_26A5421a_20260827.zip",
        "remoted_identity_unauth_20260612.zip",            # logic bug -> unknown class, still seeded
        "_INVALID_cryptexd_upgradelock_dos_unreproducible.zip",
        "applejpeg_oob_20260614.zip",                      # collapses with the .txt sibling below
        "applejpeg_oob_20260614.txt",
        "acfs_getexternalrep_remote_kernel_oob_write_26A5416b.zip.sha256",  # not a record
    ]
    REPORT_STATUS = (
        "# Apple report status log\n\n"
        "## Fixed by Apple (Resolved)\n\n"
        "| Reported | Title | CVE | Fixed in |\n|---|---|---|---|\n"
        "| 6/11/26 | OOB in opendirectoryd AuthenticationAuthority DisabledTags | CVE-2026-84505 | macOS 27 |\n"
        "| 4/24/26 | Webkit container overflow via iterator invalidation | — | — |\n\n"
        "## Closed by Apple as unable to identify security issue (declined)\n\n"
        "| Reported | Title |\n|---|---|\n"
        "| 6/8/26 | WebKit MIMESniffer hasSignatureForWebM OOB read |\n"
    )

    def _make_corpus(self) -> Path:
        root = Path(tempfile.mkdtemp())
        pkgs = root / "submission_packages"
        pkgs.mkdir()
        for name in self.PACKAGES:
            (pkgs / name).write_text("")
        rs = root / "report_status"
        rs.mkdir()
        (rs / "README.md").write_text(self.REPORT_STATUS)
        return root

    def test_package_name_parse_extracts_component_class_build_status(self):
        rec = SEEDS.parse_apple_research_package("io80211_anqp_nai_realm_oob_read_CONFIRMED_20260724.zip")
        self.assertEqual(rec["bug_class"], "oob-read")
        self.assertEqual(rec["build"], "")  # 8-digit date must NOT be read as a build
        self.assertEqual(rec["status"], "open")
        self.assertIn("io80211", rec["component"])
        self.assertEqual(
            SEEDS.parse_apple_research_package("AppleRAID_V1_COUNT_CAPACITY_OOB_WRITE_26A5416b_20260823.zip")["build"],
            "26A5416b",
        )
        self.assertEqual(
            SEEDS.parse_apple_research_package("apfs_btree_node_compact_uid502_controlled_kernel_write_26A5378n.zip")["bug_class"],
            "controlled-write",
        )
        self.assertEqual(
            SEEDS.parse_apple_research_package("_PENDING_x_26A5421a.zip")["status"], "pending"
        )

    def test_corpus_run_emits_structured_and_schema_complete_outputs(self):
        root = self._make_corpus()
        out = root / "out"
        manifest = SEEDS.run_apple_research_corpus(root, out)
        leads = json.loads((out / "static_leads.json").read_text())
        required = {
            "id", "source", "source_build", "target_build", "image_path", "function",
            "pattern_kind", "trusted_field", "missing_check", "sink", "boundary_hypothesis",
            "required_runtime_artifact", "provenance_sha256", "skill", "reward_ceiling_usd", "notes",
        }
        self.assertTrue(leads, "expected static leads")
        for lead in leads:
            self.assertTrue(required.issubset(lead), f"lead missing keys: {lead.get('id')}")
            self.assertEqual(lead["target_build"], "current-runtime-required")
            self.assertTrue(lead["required_runtime_artifact"])  # Gate-0 artifact required
            self.assertIn("HOLD", lead["boundary_hypothesis"])  # HOLD until distinct-victim boundary
        # .sha256 is not a finding; _INVALID_ is excluded from seeds; the .txt collapses into its .zip.
        self.assertEqual(manifest["summary"]["status_breakdown"].get("invalid"), 1)
        self.assertEqual(manifest["summary"]["seed_records"], manifest["summary"]["dedup_cautions"])
        self.assertNotIn("invalid", [c["third_party_status"] for c in json.loads((out / "dedup_cautions.json").read_text())])

    def test_sibling_zip_and_txt_collapse_to_one_record(self):
        root = self._make_corpus()
        recs = SEEDS.apple_research_corpus_records(root)["packages"]
        jpeg = [p for p in recs if p["package"].startswith("applejpeg_oob_20260614")]
        self.assertEqual(len(jpeg), 1, "zip + same-stem txt must collapse to one record")
        self.assertNotIn("acfs_getexternalrep_remote_kernel_oob_write_26A5416b.zip.sha256",
                          [p["package"] for p in recs])

    def test_only_fixed_with_cve_becomes_suppress_proposal_declined_is_intel_only(self):
        root = self._make_corpus()
        out = root / "out"
        SEEDS.run_apple_research_corpus(root, out)
        proposals = json.loads((out / "suppress_proposals.json").read_text())["entries"]
        self.assertEqual(len(proposals), 1)  # only the CVE-backed fixed row
        self.assertEqual(proposals[0]["cve"], "CVE-2026-84505")
        self.assertEqual(proposals[0]["status"], "proposal-not-applied")  # never auto-applied
        declined = json.loads((out / "declined_intel.json").read_text())
        self.assertTrue(any("MIMESniffer" in d["title"] for d in declined))
        # an Apple-declined surface must NOT become a suppress token (sibling bugs stay huntable)
        self.assertFalse(any("mimesniffer" in p["token"] for p in proposals))


if __name__ == "__main__":
    unittest.main()
