"""Testy jednostkowe warstwy językowej (EN domyślnie, `--pl` dla polskiego)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from namesur.doctor import format_doctor_report
from namesur.free_apis.keys import KeyStore, format_keys_status
from namesur.i18n import (
    get_lang,
    load_saved_lang,
    resolve_initial_lang,
    save_lang,
    set_lang,
    tr,
)
from namesur.single_email.formatters import format_single_email_summary
from namesur.single_email.models import SingleEmailReport


class TestI18nLanguageSwitching(unittest.TestCase):
    def tearDown(self) -> None:
        set_lang("en")

    def test_default_is_english_and_pl_flag_switches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = Path(tmp) / "settings.json"
            self.assertEqual(resolve_initial_lang(["--doctor"], settings_path=settings, allow_prompt=False), "en")
            self.assertEqual(get_lang(), "en")
            self.assertEqual(tr("Hello", "Cześć"), "Hello")

            self.assertEqual(resolve_initial_lang(["--doctor", "--pl"], settings_path=settings, allow_prompt=False), "pl")
            self.assertEqual(get_lang(), "pl")
            self.assertEqual(tr("Hello", "Cześć"), "Cześć")

    def test_saved_lang_persistence_and_pl_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = Path(tmp) / "settings.json"
            save_lang("pl", settings)
            self.assertEqual(load_saved_lang(settings), "pl")
            self.assertEqual(resolve_initial_lang(["--doctor"], settings_path=settings, allow_prompt=False), "pl")

    def test_summaries_render_english_by_default_and_polish_with_pl(self) -> None:
        rep = SingleEmailReport(
            email="jan@example.com",
            canonical_email="jan@example.com",
            provider_family="google",
            assessment={
                "existence_status": "potwierdzone_wysoko",
                "exposure_risk": "średnie",
                "existence_reasons": ["GHunt potwierdził istniejące konto Google."],
            },
            registrations={
                "registered_sites": [{"site_name": "Spotify", "category": "Music"}],
                "categories": {"Music": [{"site_name": "Spotify"}]},
                "ghunt": {"status": "EXISTS"},
            },
        )
        set_lang("en")
        en_out = format_single_email_summary(rep)
        self.assertIn("Email Dossier (v2)", en_out)
        self.assertIn("confirmed_high", en_out)
        self.assertIn("medium", en_out)
        self.assertIn("GHunt confirmed an existing Google account.", en_out)
        self.assertIn("[Music] Spotify", en_out)

        en_doc = format_doctor_report([{"name": "Python", "status": "OK", "detail": "3.12", "fix": ""}])
        self.assertIn("Component", en_doc)
        en_keys = format_keys_status(KeyStore())
        self.assertIn("API Keys Status", en_keys)
        self.assertIn("MISSING", en_keys)

        set_lang("pl")
        pl_out = format_single_email_summary(rep)
        self.assertIn("Raport adresu e-mail (v2)", pl_out)
        self.assertIn("potwierdzone_wysoko", pl_out)
        self.assertIn("średnie", pl_out)
        self.assertIn("[Music] Spotify", pl_out)


if __name__ == "__main__":
    unittest.main()
