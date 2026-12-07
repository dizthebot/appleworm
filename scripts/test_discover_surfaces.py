import csv
import importlib.util
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock


SCRIPT_PATH = Path(__file__).with_name("discover-surfaces.py")
SPEC = importlib.util.spec_from_file_location("discover_surfaces", SCRIPT_PATH)
discover_surfaces = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(discover_surfaces)

REFRESH_PATH = Path(__file__).with_name("refresh-registered-parser-inventory.py")
REFRESH_SPEC = importlib.util.spec_from_file_location(
    "refresh_registered_parser_inventory", REFRESH_PATH
)
refresh_registered_parser_inventory = importlib.util.module_from_spec(REFRESH_SPEC)
REFRESH_SPEC.loader.exec_module(refresh_registered_parser_inventory)


class RegisteredParserCoverageTest(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.project_root = self.root / "project"
        self.spotlight_root = self.root / "Spotlight"
        self.quicklook_root = self.root / "QuickLook"
        self.extension_root = self.root / "Extensions"
        (self.project_root / "data").mkdir(parents=True)
        self.spotlight_root.mkdir()
        self.quicklook_root.mkdir()
        self.extension_root.mkdir()

    def tearDown(self):
        self.temp_dir.cleanup()

    def write_bundle(self, root, name, suffix, plist, binary=False):
        bundle = root / f"{name}{suffix}"
        contents = bundle / "Contents"
        contents.mkdir(parents=True)
        plist_format = plistlib.FMT_BINARY if binary else plistlib.FMT_XML
        with (contents / "Info.plist").open("wb") as plist_file:
            plistlib.dump(plist, plist_file, fmt=plist_format)
        return bundle

    def write_importer(self, bundle_id, utis, binary=False):
        return self.write_bundle(
            self.spotlight_root,
            "Font",
            ".mdimporter",
            {
                "CFBundleIdentifier": bundle_id,
                "CFBundleDocumentTypes": [{"LSItemContentTypes": utis}],
            },
            binary,
        )

    def write_inventory(self, rows):
        path = self.project_root / "data" / "reachable_parsers.tsv"
        fieldnames = ["boundary", "process", "parser", "coverage_key"]
        with path.open("w", newline="") as inventory_file:
            writer = csv.DictWriter(
                inventory_file, fieldnames=fieldnames, delimiter="\t"
            )
            writer.writeheader()
            writer.writerows(rows)

    def discover_importers(self, show="all"):
        collectors = [
            "collect_kexts",
            "collect_filesystem_kexts",
            "collect_xpc_services",
            "collect_quicklook_generators",
            "collect_quicklook_extensions",
            "collect_quicklook_searchable_item_extensions",
            "collect_spotlight_extensions",
            "collect_network_daemons",
        ]
        patches = [
            mock.patch.object(discover_surfaces, name, return_value=[])
            for name in collectors
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        return discover_surfaces.discover(
            self.project_root,
            show,
            spotlight_root=self.spotlight_root,
            quicklook_root=self.quicklook_root,
            quicklook_extension_roots=(self.extension_root,),
            spotlight_extension_roots=(self.extension_root,),
        )

    def test_generic_mdimporter_token_does_not_map_uti_facet(self):
        self.write_importer("com.apple.mdimporter.font", ["public.truetype-font"])
        self.write_inventory([
            {
                "boundary": "Spotlight importer",
                "process": "mdworker,mdimport",
                "parser": "mdimporter",
            }
        ])

        results = self.discover_importers()

        self.assertEqual(1, len(results))
        self.assertNotEqual("mapped", results[0][2])

    def test_one_mapped_uti_does_not_map_sibling_uti(self):
        bundle_id = "com.apple.mdimporter.font"
        mapped_uti = "public.truetype-font"
        sibling_uti = "com.adobe.postscript-font"
        self.write_importer(bundle_id, [mapped_uti, sibling_uti], binary=True)
        self.write_inventory([
            {
                "boundary": "Spotlight importer",
                "process": "mdworker,mdimport",
                "parser": "CoreText fonts",
                "coverage_key": discover_surfaces.spotlight_importer_coverage_key(
                    bundle_id, mapped_uti
                ),
            }
        ])

        by_name = {result[4]: result for result in self.discover_importers()}

        self.assertEqual("mapped", by_name[f"Font [{mapped_uti}]"][2])
        self.assertNotEqual("mapped", by_name[f"Font [{sibling_uti}]"][2])

    def test_leaf_scoped_key_maps_registration_but_not_sibling_leaf_history(self):
        bundle_id = "com.apple.mdimporter.font"
        uti = "public.font"
        leaf_key = discover_surfaces.spotlight_importer_leaf_coverage_key(
            bundle_id, uti, "_SPFontImport_SfntRsrc"
        )
        self.write_importer(bundle_id, [uti])
        self.write_inventory([
            {
                "boundary": "Spotlight importer",
                "process": "mdworker,mdimport",
                "parser": "Font.mdimporter _SPFontImport_SfntRsrc",
                "coverage_key": leaf_key,
            }
        ])

        results = self.discover_importers()

        self.assertEqual("mapped", results[0][2])
        self.assertNotEqual(
            leaf_key,
            discover_surfaces.spotlight_importer_leaf_coverage_key(
                bundle_id, uti, "_SPFontImport_Suitcase"
            ),
        )

    def test_show_maybe_hides_exactly_mapped_facets(self):
        bundle_id = "com.apple.mdimporter.font"
        mapped_uti = "public.truetype-font"
        sibling_uti = "com.adobe.postscript-font"
        self.write_importer(bundle_id, [mapped_uti, sibling_uti])
        self.write_inventory([
            {
                "boundary": "Spotlight importer",
                "process": "mdworker,mdimport",
                "parser": "CoreText fonts",
                "coverage_key": discover_surfaces.spotlight_importer_coverage_key(
                    bundle_id, mapped_uti
                ),
            }
        ])

        names = {result[4] for result in self.discover_importers("maybe")}

        self.assertNotIn(f"Font [{mapped_uti}]", names)
        self.assertIn(f"Font [{sibling_uti}]", names)

    def test_bundle_is_complete_only_when_all_uti_facets_are_mapped(self):
        bundle_id = "com.apple.mdimporter.font"
        utis = ["public.truetype-font", "com.adobe.postscript-font"]
        self.write_importer(bundle_id, utis)
        self.write_inventory([
            {
                "boundary": "Spotlight importer",
                "process": "mdworker,mdimport",
                "parser": "CoreText fonts",
                "coverage_key": discover_surfaces.spotlight_importer_coverage_key(
                    bundle_id, uti
                ),
            }
            for uti in utis
        ])

        results = self.discover_importers()

        self.assertEqual(2, len(results))
        self.assertTrue(all(result[2] == "mapped" for result in results))

    def test_refresh_registered_parser_inventory_adds_open_missing_facets(self):
        importer_id = "com.apple.mdimporter.font"
        mapped_uti = "public.truetype-font"
        sibling_uti = "com.adobe.postscript-font"
        quicklook_id = "com.apple.qlgenerator.office"
        quicklook_uti = "com.microsoft.word.doc"
        mapped_key = discover_surfaces.spotlight_importer_coverage_key(
            importer_id, mapped_uti
        )
        sibling_key = discover_surfaces.spotlight_importer_coverage_key(
            importer_id, sibling_uti
        )
        quicklook_key = discover_surfaces.quicklook_generator_coverage_key(
            quicklook_id, quicklook_uti
        )
        self.write_importer(importer_id, [mapped_uti, sibling_uti])
        self.write_bundle(
            self.quicklook_root,
            "Office",
            ".qlgenerator",
            {
                "CFBundleIdentifier": quicklook_id,
                "CFBundleDocumentTypes": [{"LSItemContentTypes": [quicklook_uti]}],
            },
        )
        inventory = self.project_root / "data" / "reachable_parsers.tsv"
        existing_row = [
            "Spotlight importer",
            "mdworker,mdimport",
            "Font mapped",
            mapped_uti,
            "registered-parser-facet",
            "registered-parser-inventory",
            "trigger",
            "curated exact key",
            "artifact",
            "commpage-user",
            "victim",
            "done",
            "open",
            mapped_key,
        ]
        inventory.write_text(
            "\t".join(refresh_registered_parser_inventory.FIELDS)
            + "\n"
            + "\t".join(existing_row)
            + "\n"
            + "\t".join(
                [
                    "QuickLook",
                    "qlmanage",
                    "legacy generated",
                    "public.legacy",
                    "registered-parser-facet",
                    "registered-parser-inventory",
                    "120 -t",
                    "registered-parser:auto bundle=com.apple.legacy",
                    "ips",
                    "commpage-user",
                    "victim",
                    "legacy",
                    "open",
                    "quicklook-preview-uti:com.apple.legacy:public.legacy",
                ]
            )
            + "\n"
            + refresh_registered_parser_inventory.SENTINEL
            + "\nold\tgenerated\trow\twith\told-generated-key\n"
        )

        count = refresh_registered_parser_inventory.refresh_inventory(
            self.project_root,
            inventory,
            [self.spotlight_root],
            self.quicklook_root,
            [self.extension_root],
            [self.extension_root],
        )

        self.assertEqual(2, count)
        text = inventory.read_text()
        self.assertNotIn("old-generated-key", text)
        self.assertNotIn("com.apple.legacy", text)
        self.assertIn(mapped_key, text)
        self.assertIn(sibling_key, text)
        self.assertIn(quicklook_key, text)
        rows = list(
            csv.DictReader(
                [line for line in text.splitlines() if line and not line.startswith("#")],
                delimiter="\t",
            )
        )
        by_key = {row["coverage_key"]: row for row in rows}
        self.assertEqual("open", by_key[sibling_key]["hard_wall_status"])
        self.assertEqual("registered-parser-facet", by_key[quicklook_key]["class"])

        before = inventory.read_text()
        self.assertEqual(
            2,
            refresh_registered_parser_inventory.refresh_inventory(
                self.project_root,
                inventory,
                [self.spotlight_root],
                self.quicklook_root,
                [self.extension_root],
                [self.extension_root],
            ),
        )
        self.assertEqual(before, inventory.read_text())

    def test_quicklook_generator_emits_one_candidate_per_uti(self):
        bundle_id = "com.apple.qlgenerator.office"
        utis = ["com.microsoft.word.doc", "com.microsoft.excel.xls"]
        self.write_bundle(
            self.quicklook_root,
            "Office",
            ".qlgenerator",
            {
                "CFBundleIdentifier": bundle_id,
                "CFBundleDocumentTypes": [{"LSItemContentTypes": utis}],
            },
        )

        results = discover_surfaces.collect_quicklook_generators(self.quicklook_root)

        self.assertEqual(2, len(results))
        self.assertEqual(
            {discover_surfaces.quicklook_generator_coverage_key(bundle_id, uti) for uti in utis},
            {result[3] for result in results},
        )

    def test_extensionkit_quicklook_extension_emits_supported_uti_facets(self):
        bundle_id = "com.apple.quicklook.thumbnail.OfficeExtension"
        point = "com.apple.quicklook.thumbnail.secure"
        utis = ["com.microsoft.word.doc", "com.microsoft.excel.xls"]
        self.write_bundle(
            self.extension_root,
            "OfficeThumbnailExtension",
            ".appex",
            {
                "CFBundleIdentifier": bundle_id,
                "EXAppExtensionAttributes": {
                    "EXExtensionPointIdentifier": point,
                    "QLSupportedContentTypes": utis,
                },
            },
            binary=True,
        )

        results = discover_surfaces.collect_quicklook_extensions(
            (self.extension_root,)
        )

        self.assertEqual(2, len(results))
        self.assertEqual(
            {
                discover_surfaces.quicklook_extension_coverage_key(
                    point, bundle_id, uti
                )
                for uti in utis
            },
            {result[3] for result in results},
        )

    def test_nsextension_quicklook_registration_is_supported(self):
        bundle_id = "com.apple.HydraQLPreviewExtension"
        point = "com.apple.quicklook.preview"
        uti = "public.alembic"
        self.write_bundle(
            self.extension_root,
            "HydraQLPreviewExtension",
            ".appex",
            {
                "CFBundleIdentifier": bundle_id,
                "NSExtension": {
                    "NSExtensionPointIdentifier": point,
                    "NSExtensionAttributes": {"QLSupportedContentTypes": [uti]},
                },
            },
        )

        results = discover_surfaces.collect_quicklook_extensions(
            (self.extension_root,)
        )

        self.assertEqual(1, len(results))
        self.assertEqual(
            discover_surfaces.quicklook_extension_coverage_key(point, bundle_id, uti),
            results[0][3],
        )

    def test_malformed_extension_plist_does_not_abort_other_extensions(self):
        broken = self.extension_root / "Broken.appex" / "Contents"
        broken.mkdir(parents=True)
        (broken / "Info.plist").write_text("<plist><dict><key>broken</dict></plist>")
        self.write_bundle(
            self.extension_root,
            "FontThumbnailExtension",
            ".appex",
            {
                "CFBundleIdentifier": "com.apple.quicklook.thumbnail.FontExtension",
                "EXAppExtensionAttributes": {
                    "EXExtensionPointIdentifier": "com.apple.quicklook.thumbnail.secure",
                    "QLSupportedContentTypes": ["public.font"],
                },
            },
        )

        results = discover_surfaces.collect_quicklook_extensions(
            (self.extension_root,)
        )

        self.assertEqual(1, len(results))
        self.assertEqual("public.font", results[0][1].split("[")[-1].rstrip("]"))

    def test_malformed_spotlight_plist_does_not_abort_other_importers(self):
        broken = self.spotlight_root / "Broken.mdimporter" / "Contents"
        broken.mkdir(parents=True)
        (broken / "Info.plist").write_text("<plist><dict><key>broken</dict></plist>")
        self.write_bundle(
            self.spotlight_root,
            "PDF",
            ".mdimporter",
            {
                "CFBundleIdentifier": "com.apple.MDImporter.PDF",
                "CFBundleDocumentTypes": [
                    {"LSItemContentTypes": ["com.adobe.pdf"]}
                ],
            },
        )

        results = discover_surfaces.collect_spotlight_importers(
            self.spotlight_root
        )

        self.assertEqual(2, len(results))
        self.assertTrue(any(row[0] == "Broken" for row in results))
        self.assertTrue(any(row[0] == "com.apple.MDImporter.PDF" for row in results))

    def test_malformed_generic_bundle_plist_does_not_abort_walk(self):
        root = self.root / "XPCServices"
        broken = root / "Broken.xpc" / "Contents"
        broken.mkdir(parents=True)
        (broken / "Info.plist").write_text("<plist><dict><key>broken</dict></plist>")
        self.write_bundle(
            root,
            "Healthy",
            ".xpc",
            {"CFBundleIdentifier": "com.apple.Healthy"},
        )

        results = discover_surfaces.collect_bundle_walk(str(root), ".xpc")

        self.assertEqual(2, len(results))
        self.assertTrue(any(row[0] == "Broken" for row in results))
        self.assertTrue(any(row[0] == "com.apple.Healthy" for row in results))

    def test_quicklook_handler_without_declared_uti_still_requires_exact_key(self):
        bundle_id = "com.apple.CalendarUI.SpotlightEventPreview"
        point = "com.apple.quicklook.preview"
        self.write_bundle(
            self.extension_root,
            "SpotlightEventPreview",
            ".appex",
            {
                "CFBundleIdentifier": bundle_id,
                "NSExtension": {"NSExtensionPointIdentifier": point},
            },
        )
        self.write_inventory([
            {
                "boundary": "QuickLook preview",
                "process": "QuickLookUIService",
                "parser": "generic quicklook handler",
            }
        ])

        candidates = discover_surfaces.collect_quicklook_extensions(
            (self.extension_root,)
        )
        key = candidates[0][3]
        existing = discover_surfaces.load_existing_surfaces(self.project_root)
        status, _ = discover_surfaces.match_score(
            bundle_id, candidates[0][1], existing, key
        )

        self.assertEqual(
            discover_surfaces.registered_parser_bundle_coverage_key(
                "quicklook-preview", bundle_id
            ),
            key,
        )
        self.assertNotEqual("mapped", status)

    def test_searchable_item_only_quicklook_is_not_a_file_parser_candidate(self):
        bundle_id = "com.apple.reminders.quicklookextension"
        self.write_bundle(
            self.extension_root,
            "RemindersQL",
            ".appex",
            {
                "CFBundleIdentifier": bundle_id,
                "NSExtension": {
                    "NSExtensionPointIdentifier": "com.apple.quicklook.preview",
                    "NSExtensionAttributes": {"QLSupportsSearchableItems": True},
                },
            },
        )
        roots = (self.extension_root,)
        self.assertEqual([], discover_surfaces.collect_quicklook_extensions(roots))
        visible = discover_surfaces.collect_quicklook_searchable_item_extensions(roots)
        self.assertEqual([bundle_id], [row[0] for row in visible])

    def test_spotlight_import_extension_uses_cs_supported_content_types(self):
        bundle_id = "com.apple.ImageIO.imageimporter"
        point = "com.apple.spotlight.import"
        uti = "public.image"
        self.write_bundle(
            self.extension_root,
            "com.apple.imageimporter",
            ".appex",
            {
                "CFBundleIdentifier": bundle_id,
                "NSExtension": {
                    "NSExtensionPointIdentifier": point,
                    "NSExtensionAttributes": {"CSSupportedContentTypes": [uti]},
                },
            },
        )

        results = discover_surfaces.collect_spotlight_extensions(
            (self.extension_root,)
        )

        self.assertEqual(1, len(results))
        self.assertEqual(
            discover_surfaces.registered_parser_coverage_key(
                "spotlight-import", bundle_id, uti
            ),
            results[0][3],
        )

    def test_installed_app_extensions_require_apple_bundle_identity(self):
        applications_root = self.root / "Applications"
        self.write_bundle(
            applications_root,
            "ApplePreview",
            ".appex",
            {
                "CFBundleIdentifier": "com.apple.dt.ApplePreview",
                "NSExtension": {
                    "NSExtensionPointIdentifier": "com.apple.quicklook.preview"
                },
            },
        )
        self.write_bundle(
            applications_root,
            "ThirdPartyPreview",
            ".appex",
            {
                "CFBundleIdentifier": "com.example.ThirdPartyPreview",
                "NSExtension": {
                    "NSExtensionPointIdentifier": "com.apple.quicklook.preview"
                },
            },
        )
        self.write_bundle(
            applications_root,
            "SpoofedApplePreview",
            ".appex",
            {
                "CFBundleIdentifier": "com.apple.SpoofedPreview",
                "NSExtension": {
                    "NSExtensionPointIdentifier": "com.apple.quicklook.preview"
                },
            },
        )

        with mock.patch.object(
            discover_surfaces, "DEFAULT_APPLICATIONS_ROOT", applications_root
        ), mock.patch.object(
            discover_surfaces,
            "_apple_signed_bundle",
            side_effect=lambda path: path.stem == "ApplePreview",
        ):
            results = discover_surfaces.collect_quicklook_extensions(
                (applications_root,)
            )

        self.assertEqual(
            ["com.apple.dt.ApplePreview"],
            [row[0] for row in results],
        )

    def test_installed_app_importers_require_apple_bundle_identity(self):
        applications_root = self.root / "Applications"
        self.write_bundle(
            applications_root,
            "AppleImporter",
            ".mdimporter",
            {"CFBundleIdentifier": "com.apple.dt.AppleImporter"},
        )
        self.write_bundle(
            applications_root,
            "ThirdPartyImporter",
            ".mdimporter",
            {"CFBundleIdentifier": "com.example.ThirdPartyImporter"},
        )
        self.write_bundle(
            applications_root,
            "SpoofedAppleImporter",
            ".mdimporter",
            {"CFBundleIdentifier": "com.apple.SpoofedImporter"},
        )

        with mock.patch.object(
            discover_surfaces, "DEFAULT_APPLICATIONS_ROOT", applications_root
        ), mock.patch.object(
            discover_surfaces,
            "_apple_signed_bundle",
            side_effect=lambda path: path.stem == "AppleImporter",
        ):
            results = discover_surfaces.collect_spotlight_importers(
                (applications_root,)
            )

        self.assertEqual(
            ["com.apple.dt.AppleImporter"],
            [row[0] for row in results],
        )

    def test_registration_content_types_do_not_cross_extension_points(self):
        plist = {
            "EXAppExtensionAttributes": {
                "EXExtensionPointIdentifier": "com.apple.quicklook.thumbnail",
                "QLSupportedContentTypes": ["public.image"],
            },
            "NSExtension": {
                "NSExtensionPointIdentifier": "com.apple.spotlight.import",
                "NSExtensionAttributes": {
                    "CSSupportedContentTypes": ["com.adobe.pdf"]
                },
            },
        }

        registrations = dict(discover_surfaces._extension_registrations(plist))

        self.assertEqual(
            {"public.image"},
            registrations["com.apple.quicklook.thumbnail"],
        )
        self.assertEqual(
            {"com.adobe.pdf"},
            registrations["com.apple.spotlight.import"],
        )

    def test_default_extension_roots_include_shipping_system_apps(self):
        self.assertIn(
            Path("/System/Applications"),
            discover_surfaces.DEFAULT_QUICKLOOK_EXTENSION_ROOTS,
        )
        self.assertIn(
            Path("/System/Cryptexes/App/System"),
            discover_surfaces.DEFAULT_QUICKLOOK_EXTENSION_ROOTS,
        )
        self.assertIn(
            Path("/Applications"),
            discover_surfaces.DEFAULT_QUICKLOOK_EXTENSION_ROOTS,
        )
        self.assertIn(
            Path("/Applications"),
            discover_surfaces.DEFAULT_SPOTLIGHT_ROOTS,
        )


if __name__ == "__main__":
    unittest.main()
