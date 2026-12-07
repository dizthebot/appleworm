#!/usr/bin/env python3

import importlib.util
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID


SCRIPT = Path(__file__).with_name("firmware-static-lead-generator.py")
SKILL = SCRIPT.parent.parent / "skills" / "firmware-static-leads" / "SKILL.md"
SPEC = importlib.util.spec_from_file_location("firmware_static_lead_generator", SCRIPT)
GENERATOR = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(GENERATOR)


def make_self_signed_cert(common_name: str, valid_days: int = 30):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=valid_days))
        .sign(key, hashes.SHA256())
    )


class PKCS12ArtifactClassificationTests(unittest.TestCase):
    def test_password_protected_or_unparseable_container_is_not_a_private_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "opaque.p12"
            data = b"not parseable without the unavailable password"
            path.write_bytes(data)
            result = GENERATOR.scan_file(path)
            expected_source = str(path)

        self.assertEqual(result["private_keys"], [])
        self.assertEqual(
            result["encrypted_containers"],
            [{"format": "PKCS12", "source": expected_source, "sha256": GENERATOR.sha256_hex(data)}],
        )

    def test_parseable_pkcs12_private_key_keeps_nonempty_pem_and_spki(self):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "APPLEWORM fixture")])
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=1))
            .sign(key, hashes.SHA256())
        )
        bundle = pkcs12.serialize_key_and_certificates(
            b"fixture", key, cert, None, serialization.NoEncryption()
        )

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "parseable.p12"
            path.write_bytes(bundle)
            result = GENERATOR.scan_file(path)

        self.assertEqual(result["encrypted_containers"], [])
        self.assertEqual(len(result["private_keys"]), 1)
        record = result["private_keys"][0]
        self.assertTrue(record["pem"].startswith("-----BEGIN PRIVATE KEY-----"))
        self.assertEqual(len(record["spki_sha256"]), 64)

    def test_invalid_private_key_record_is_rejected_before_creating_a_lead(self):
        original_leads_root = GENERATOR.LEADS_ROOT
        with tempfile.TemporaryDirectory() as tmp:
            GENERATOR.LEADS_ROOT = Path(tmp)
            try:
                with self.assertRaisesRegex(ValueError, "non-empty PEM and SPKI"):
                    GENERATOR.create_lead(
                        "ipados",
                        "23F84",
                        key={"label": "PRIVATE KEY", "pem": "", "source": "opaque.p12"},
                        cert=None,
                        symbol_hits=[],
                        artifacts=[{"path": "opaque.p12"}],
                    )
                self.assertEqual(list(Path(tmp).iterdir()), [])
            finally:
                GENERATOR.LEADS_ROOT = original_leads_root


class EmbeddedCertificateExtractionTests(unittest.TestCase):
    def test_embedded_der_certificate_in_firmware_blob_is_recovered(self):
        cert = make_self_signed_cert("FDR-LOCAL fixture root")
        der = cert.public_bytes(serialization.Encoding.DER)
        prefix = b"IMG4 fixture padding"

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ANE.img4"
            path.write_bytes(prefix + der + b"tail")
            result = GENERATOR.scan_file(path)

        self.assertEqual(len(result["certificates"]), 1)
        record = result["certificates"][0]
        self.assertEqual(record["label"], "EMBEDDED_DER_CERTIFICATE")
        self.assertEqual(record["embedded_offset"], len(prefix))
        self.assertEqual(record["embedded_length"], len(der))
        self.assertTrue(record["lead_worthy"])
        self.assertIn("FDR-LOCAL", record["subject"])


class CertificateClassificationTests(unittest.TestCase):
    def test_production_apple_secure_boot_root_is_inventory_not_lead(self):
        record = GENERATOR.cert_record(make_self_signed_cert("Apple Secure Boot Root CA G3"), source_path="/Recovery/Ap,cL4.img4")
        self.assertFalse(record["lead_worthy"])
        self.assertFalse(record["suspicious"])
        self.assertIn("production_apple_root", record["classification"])

    def test_test_ucrt_attestation_root_is_lead_worthy(self):
        record = GENERATOR.cert_record(make_self_signed_cert("TEST UCRT ATTESTATION ROOT CA"), source_path="/Recovery/Ap,cL4.img4")
        self.assertTrue(record["lead_worthy"])
        self.assertIn("test_dev_local_material", record["classification"])
        self.assertIn("attestation_certificate", record["classification"])

    def test_device_does_not_match_dev_token(self):
        record = GENERATOR.cert_record(make_self_signed_cert("Apple Device CA"), source_path="/Recovery/ordinary.cer")
        self.assertFalse(any(reason.startswith("subject_or_issuer_tokens=DEV") for reason in record["classification_reasons"]))
        self.assertNotIn("test_dev_local_material", record["classification"])


class FirmwareArtifactInventoryTests(unittest.TestCase):
    def test_dev_and_insecure_im4m_files_are_high_signal_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Recovery" / "UUID" / "boot" / "HASH"
            dev_manifest = root / "usr" / "standalone" / "firmware" / "Centauri" / "centauri.j815ap.dev.im4m"
            insecure_manifest = root / "usr" / "standalone" / "firmware" / "Centauri" / "centauri.j815ap.insecure.im4m"
            dev_manifest.parent.mkdir(parents=True)
            dev_manifest.write_bytes(b"dev manifest")
            insecure_manifest.write_bytes(b"insecure manifest")

            dev_record = GENERATOR.artifact_inventory_record(dev_manifest, dev_manifest.read_bytes(), root)
            insecure_record = GENERATOR.artifact_inventory_record(insecure_manifest, insecure_manifest.read_bytes(), root)

        self.assertEqual(dev_record["artifact_type"], "img4_manifest")
        self.assertEqual(dev_record["role"], "centauri_manifest")
        self.assertIn("dev_manifest", dev_record["flags"])
        self.assertTrue(dev_record["high_signal"])
        self.assertIn("insecure_manifest", insecure_record["flags"])
        self.assertTrue(insecure_record["high_signal"])


class FirmwareBinaryInspectionContractTests(unittest.TestCase):
    def test_skill_rejects_synthesized_missing_executables_and_routes_to_dyld_cache(self):
        skill = SKILL.read_text()
        self.assertIn("test -f", skill)
        self.assertIn("Mach-O", skill)
        for tool in ("`strings`", "`otool`", "`nm`", "`codesign`"):
            self.assertIn(tool, skill)
        self.assertIn("synthesized or missing executable path", skill)
        self.assertIn("dyld shared cache", skill)
        self.assertIn("ipsw dyld", skill)


class FirmwareScanProgressTests(unittest.TestCase):
    def test_recovery_firmware_root_admits_img4_and_kernelcache_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Recovery" / "UUID" / "boot" / "HASH"
            fud = root / "usr" / "standalone" / "firmware" / "FUD"
            firmware = root / "usr" / "standalone" / "firmware"
            kernelcaches = root / "System" / "Library" / "Caches" / "com.apple.kernelcaches"
            fud.mkdir(parents=True)
            firmware.mkdir(parents=True, exist_ok=True)
            kernelcaches.mkdir(parents=True)

            for rel in [
                "usr/standalone/firmware/iBoot.img4",
                "usr/standalone/firmware/FUD/ANE.img4",
                "usr/standalone/firmware/FUD/AVE.img4",
                "usr/standalone/firmware/FUD/Ap,SecurePageTableMonitor.img4",
                "usr/standalone/firmware/Centauri/centauri.j815ap.im4m",
                "System/Library/Caches/com.apple.kernelcaches/kernelcache",
            ]:
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"fixture")

            (firmware / "arm64eBaseSystem.dmg").write_bytes(b"large dmg placeholder")
            (fud / "notes.txt").write_text("not firmware")

            resolved_root = root.resolve()
            got = sorted(p.relative_to(resolved_root).as_posix() for p in GENERATOR.enumerate_scan_files(root))

        self.assertIn("usr/standalone/firmware/iBoot.img4", got)
        self.assertIn("usr/standalone/firmware/FUD/ANE.img4", got)
        self.assertIn("usr/standalone/firmware/FUD/AVE.img4", got)
        self.assertIn("usr/standalone/firmware/FUD/Ap,SecurePageTableMonitor.img4", got)
        self.assertIn("usr/standalone/firmware/Centauri/centauri.j815ap.im4m", got)
        self.assertIn("System/Library/Caches/com.apple.kernelcaches/kernelcache", got)
        self.assertNotIn("usr/standalone/firmware/arm64eBaseSystem.dmg", got)
        self.assertNotIn("usr/standalone/firmware/FUD/notes.txt", got)

    def test_summary_counts_all_scanned_files_without_per_file_log_spam(self):
        original_argv = sys.argv
        original_leads_root = GENERATOR.LEADS_ROOT
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "fs_extracted"
            out = Path(tmp) / "summary"
            root.mkdir()
            for index in range(3):
                (root / f"fixture-{index}.plist").write_text("plain fixture")
            GENERATOR.LEADS_ROOT = Path(tmp) / "leads"
            sys.argv = [str(SCRIPT), "--firmware-root", str(root), "--platform", "ios", "--build", "TESTBUILD", "--out", str(out)]
            stderr = io.StringIO()
            try:
                with redirect_stderr(stderr):
                    self.assertEqual(GENERATOR.main(), 0)
            finally:
                sys.argv = original_argv
                GENERATOR.LEADS_ROOT = original_leads_root

            summary = json.loads((out / "ios_TESTBUILD_summary.json").read_text())
            self.assertEqual(summary["files_scanned"], 3)
            for index in range(3):
                self.assertNotIn(f"fixture-{index}.plist", stderr.getvalue())

    def test_summary_inventory_separates_production_roots_from_lead_worthy_certs(self):
        original_argv = sys.argv
        original_leads_root = GENERATOR.LEADS_ROOT
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Recovery" / "UUID" / "boot" / "HASH"
            firmware = root / "usr" / "standalone" / "firmware"
            out = Path(tmp) / "summary"
            firmware.mkdir(parents=True)
            production_cert = make_self_signed_cert("Apple Secure Boot Root CA G3")
            test_cert = make_self_signed_cert("TEST UCRT ATTESTATION ROOT CA")
            (firmware / "Ap,cL4.img4").write_bytes(production_cert.public_bytes(serialization.Encoding.DER))
            (firmware / "ANE.img4").write_bytes(test_cert.public_bytes(serialization.Encoding.DER))
            (firmware / "centauri.j815ap.dev.im4m").write_bytes(b"dev manifest")
            GENERATOR.LEADS_ROOT = Path(tmp) / "leads"
            sys.argv = [str(SCRIPT), "--firmware-root", str(root), "--platform", "macos", "--build", "TESTBUILD", "--out", str(out)]
            try:
                with redirect_stderr(io.StringIO()):
                    self.assertEqual(GENERATOR.main(), 0)
            finally:
                sys.argv = original_argv
                GENERATOR.LEADS_ROOT = original_leads_root

            summary = json.loads((out / "macos_TESTBUILD_summary.json").read_text())
            inventory = json.loads((out / "macos_TESTBUILD_inventory.json").read_text())

        self.assertEqual(summary["certificate_records_observed"], 2)
        self.assertEqual(summary["unique_certificates"], 2)
        self.assertEqual(summary["lead_worthy_certificates"], 1)
        self.assertEqual(len(summary["lead_manifests"]), 1)
        self.assertIn("production_apple_root", summary["certificate_class_counts"])
        self.assertIn("test_dev_local_material", summary["certificate_class_counts"])
        self.assertEqual(len(inventory["high_signal_artifacts"]), 1)
        self.assertEqual(inventory["high_signal_artifacts"][0]["flags"], ["dev_manifest"])


if __name__ == "__main__":
    unittest.main()
