"""Contract checks for KMJ-first public branding without stripping upstream notices.

Offline, no network, no shell, no secrets, no production mutations.
"""
import json
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]


class KmjBrandContract(unittest.TestCase):
    def test_public_readme_is_kmj_first_and_does_not_claim_deployment(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("KMJ Mail Engine", readme[:600])
        self.assertIn("KMJ TECHNO", readme[:600])
        self.assertIn("img/kmj-mail-engine-wordmark.svg", readme[:600])
        self.assertNotIn('src="./img/logo-red.svg"', readme[:1200])
        self.assertIn("SOURCE ONLY", readme)
        self.assertIn("NOT PRODUCTION DEPLOYED", readme)
        self.assertIn("kmj/UPSTREAM-README.md", readme)
        self.assertIn("kmj/UPSTREAM-NOTICES.md", readme)

    def test_brand_manifest_cannot_misstate_license_or_runtime_coverage(self):
        manifest = json.loads((ROOT / "kmj/product-identity.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["product"], "KMJ Mail Engine")
        self.assertEqual(manifest["vendor"], "KMJ TECHNO")
        self.assertEqual(manifest["edition"], "Community")
        self.assertEqual(manifest["binary"], "kmj-mail-engine")
        self.assertEqual(manifest["serviceName"], "kmj-mail-engine.service")
        self.assertEqual(manifest["release"]["status"], "source-only")
        self.assertEqual(manifest["release"]["features"], ["postgres", "rocks"])
        self.assertIs(manifest["release"]["enterpriseFeatures"], False)
        self.assertEqual(manifest["branding"]["repositoryLanding"], "KMJ_FIRST_PARTY")
        self.assertEqual(manifest["branding"]["runtimeAdminUi"], "NOT_YET_BRANDED")
        self.assertEqual(manifest["branding"]["displayName"], manifest["product"])
        self.assertEqual(manifest["branding"]["vendorName"], manifest["vendor"])
        self.assertEqual(manifest["branding"]["wordmark"], "img/kmj-mail-engine-wordmark.svg")
        self.assertEqual(manifest["branding"]["upstreamAttribution"], manifest["legalNotices"])
        self.assertFalse("Stalwart" in json.dumps(manifest))
        self.assertTrue((ROOT / manifest["legalNotices"]).is_file())

    def test_wordmark_is_self_contained_and_identifies_kmj(self):
        logo = ROOT / "img/kmj-mail-engine-wordmark.svg"
        tree = ET.parse(logo)
        root = tree.getroot()
        self.assertEqual(root.tag, "{http://www.w3.org/2000/svg}svg")
        self.assertEqual(root.attrib.get("role"), "img")
        title = root.find("{http://www.w3.org/2000/svg}title")
        self.assertIsNotNone(title)
        self.assertIn("KMJ TECHNO", title.text)
        text = logo.read_text(encoding="utf-8")
        self.assertIn("MAIL ENGINE", text)
        for banned in ["<script", "<image", "http://www.w3.org/1999/xlink", "data:image", "@import"]:
            self.assertNotIn(banned, text)

    def test_preserved_upstream_rights_and_community_boundaries(self):
        original = (ROOT / "kmj/UPSTREAM-README.md").read_text(encoding="utf-8")
        self.assertIn("Stalwart Labs LLC", original)
        self.assertIn('src="./img/logo-red.svg"', original)
        self.assertIn("AGPL", original)
        notices = (ROOT / "kmj/UPSTREAM-NOTICES.md").read_text(encoding="utf-8")
        self.assertIn("Stalwart Labs LLC", notices)
        self.assertIn("AGPL", notices)
        self.assertIn("SEL", notices)
        self.assertTrue((ROOT / "LICENSES/AGPL-3.0-only.txt").is_file())
        self.assertTrue((ROOT / "LICENSES/LicenseRef-SEL.txt").is_file())
        branding = (ROOT / "kmj/BRANDING.md").read_text(encoding="utf-8")
        self.assertIn("NOT YET VERIFIED", branding)
        self.assertIn("Postfix/OpenDKIM", branding)
        main = (ROOT / "crates/main/src/main.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-FileCopyrightText: 2020 Stalwart Labs LLC", main)
        self.assertIn('arg == "--kmj-version"', main)
        self.assertIn('println!("KMJ Mail Engine {}"', main)


if __name__ == "__main__":
    unittest.main()
