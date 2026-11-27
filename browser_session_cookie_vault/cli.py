"""CLI for Browser Session Cookie Vault."""
import argparse
import json
from .core import CookieRecord, CookieVault


def main() -> None:
    parser = argparse.ArgumentParser(description="Demo scoped & HMAC-sealed browser cookie vault")
    parser.add_argument("--url", default="https://app.example.com/settings")
    args = parser.parse_args()

    vault = CookieVault(b"demo-vault-secret-key")
    vault.set_cookie(CookieRecord("session_id", "secret_abc123", "app.example.com", "/", secure=True, http_only=True, same_site="Strict"))
    vault.set_cookie(CookieRecord("theme", "dark", "app.example.com", "/", secure=False, http_only=False, same_site="Lax"))
    print(json.dumps({
        "llm_redacted": vault.redact_for_llm(args.url),
        "sealed_bytes": len(vault.export_sealed()),
    }, indent=2))


if __name__ == "__main__":
    main()
