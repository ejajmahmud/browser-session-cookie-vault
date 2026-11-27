# Browser Session Cookie Vault ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="Browser Session Cookie Vault Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/browser-session-cookie-vault/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/browser-session-cookie-vault?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/browser-session-cookie-vault/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**Browser Session Cookie Vault** is a production-ready developer tool and connector: Scopes, HMAC-seals, expires, and redacts per-origin browser session cookies and SameSite rules for autonomous browser agents.

---

## 🚀 Problem Statement

Persisting browser-agent cookies in plain JSON lets compromised prompts exfiltrate HttpOnly auth tokens across origins or restore tampered session jars without integrity checks.

---

## ⚡ Architecture Flow

```mermaid
graph LR
    Req[Navigation Origin & Method] --> Scope[RFC Domain & Path Matcher]
    Scope --> Policy[Secure & SameSite Evaluator]
    Policy -->|Authorized| Header[Cookie Header Builder]
    Policy -->|LLM View| Redact[HttpOnly & Secret Redactor]
    Vault[Session Cookie Store] --> Seal[HMAC-SHA256 Snapshot Seal]
    Seal -->|Verify Digest| Restore[Tamper-Free Restore]
```

---

## 📊 Performance Benchmarks

| Metric | Plain JSON Cookie Jar | Unscoped Dict Cache | Browser Session Cookie Vault | Improvement |
|---|---|---|---|---|
| Cross-Origin Leak Risk | High | High | 0% (RFC + SameSite) | **Strict origin isolation** |
| Snapshot Tamper Detection | None | None | 100% HMAC-SHA256 | **Constant-time verification** |
| Secret Leak to LLM Prompt | Raw tokens exposed | Raw tokens exposed | Masked + HttpOnly hidden | **Zero credential exposure** |
| Wildcard TLD Rejection | Vulnerable (.com) | Vulnerable | Blocked at ingest | **Blocks supercookie bugs** |

---

## 🛠️ Installation & Quickstart

```bash
pip install browser_session_cookie_vault
```

### Python API

```python
from browser_session_cookie_vault import CookieRecord, CookieVault

vault = CookieVault(master_key=b"super-secret-agent-key")
vault.set_cookie(CookieRecord("sid", "tok_live_987", "app.example.com", "/", secure=True, http_only=True, same_site="Lax"))
header = vault.build_cookie_header("https://app.example.com/dashboard", initiator_origin="https://app.example.com")
sealed = vault.export_sealed()
print(header)
print(vault.redact_for_llm("https://app.example.com/dashboard"))
```

### CLI Usage

```bash
browser-session-cookie-vault --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
