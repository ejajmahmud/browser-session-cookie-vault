"""Unit tests for Browser Session Cookie Vault."""
import json
import unittest
from browser_session_cookie_vault.core import CookieRecord, CookieVault


class TestCookieVault(unittest.TestCase):
    def setUp(self):
        self.key = b"test-master-key-123"
        self.vault = CookieVault(self.key)

    def test_domain_path_secure_and_samesite_rules(self):
        self.vault.set_cookie(CookieRecord("strict_sid", "s1", "app.example.com", "/admin", secure=True, http_only=True, same_site="Strict"))
        self.vault.set_cookie(CookieRecord("lax_pref", "dark", "example.com", "/", secure=False, same_site="Lax", host_only=False))

        # HTTPS same-site admin gets both, longest path first
        hdr = self.vault.build_cookie_header("https://app.example.com/admin/users", initiator_origin="https://app.example.com", now=100.0)
        self.assertEqual(hdr, "strict_sid=s1; lax_pref=dark")

        # Cross-site POST drops both Strict and Lax
        cross_post = self.vault.build_cookie_header(
            "https://app.example.com/admin/users",
            method="POST",
            initiator_origin="https://evil.test",
            is_top_level_navigation=False,
            now=100.0,
        )
        self.assertEqual(cross_post, "")

        # HTTP drops secure cookie
        http_hdr = self.vault.build_cookie_header("http://app.example.com/admin/users", now=100.0)
        self.assertEqual(http_hdr, "lax_pref=dark")

    def test_hmac_seal_and_tamper_detection(self):
        self.vault.set_cookie(CookieRecord("auth_token", "xyz987", "api.example.com", "/", secure=True, http_only=True))
        sealed = self.vault.export_sealed(now=100.0)
        restored = CookieVault.import_sealed(sealed, self.key)
        self.assertEqual(restored.build_cookie_header("https://api.example.com/v1"), "auth_token=xyz987")

        tampered = json.loads(sealed)
        tampered["payload"][0]["value"] = "hijacked"
        with self.assertRaises(ValueError):
            CookieVault.import_sealed(json.dumps(tampered), self.key)

    def test_expiry_purge_and_llm_redaction(self):
        self.vault.set_cookie(CookieRecord("old", "1", "a.example.com", "/", expires_at=50.0))
        self.vault.set_cookie(CookieRecord("session_tok", "supersecret999", "a.example.com", "/", http_only=True))
        self.vault.set_cookie(CookieRecord("ui_mode", "compact", "a.example.com", "/", http_only=False))
        self.assertEqual(self.vault.purge_expired(now=60.0), 1)
        redacted = {item["name"]: item["value"] for item in self.vault.redact_for_llm("https://a.example.com/", now=60.0)}
        self.assertEqual(redacted["session_tok"], "[REDACTED]")
        self.assertEqual(redacted["ui_mode"], "compact")

    def test_error_paths(self):
        with self.assertRaises(ValueError):
            CookieRecord("bad", "1", "com")
        with self.assertRaises(ValueError):
            CookieRecord("bad", "1", "app.example.com", same_site="None", secure=False)
        with self.assertRaises(ValueError):
            CookieVault(b"short")
        with self.assertRaises(ValueError):
            self.vault.get_cookies_for_request("ftp://app.example.com/")
