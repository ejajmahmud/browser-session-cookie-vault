"""Origin-scoped, HMAC-sealed, SameSite-enforcing cookie vault for browser agents."""
import hashlib
import hmac
import json
import time
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional
from urllib.parse import urlparse


PUBLIC_SUFFIXES = {"com", "org", "net", "edu", "gov", "io", "dev", "app", "co.uk"}
VALID_SAMESITE = {"Strict", "Lax", "None"}


@dataclass
class CookieRecord:
    name: str
    value: str
    domain: str
    path: str = "/"
    expires_at: Optional[float] = None
    secure: bool = False
    http_only: bool = False
    same_site: str = "Lax"
    host_only: bool = True

    def __post_init__(self) -> None:
        if not self.name or "=" in self.name or ";" in self.name:
            raise ValueError("Invalid cookie name")
        self.domain = self.domain.strip().lower().lstrip(".")
        if not self.domain or self.domain in PUBLIC_SUFFIXES:
            raise ValueError(f"Refusing empty or public-suffix cookie domain: {self.domain!r}")
        if not self.path.startswith("/"):
            raise ValueError("Cookie path must start with '/'")
        if self.same_site not in VALID_SAMESITE:
            raise ValueError(f"same_site must be one of {sorted(VALID_SAMESITE)}")
        if self.same_site == "None" and not self.secure:
            raise ValueError("SameSite=None cookies require secure=True")


def _domain_matches(cookie: CookieRecord, host: str) -> bool:
    host = host.lower()
    if cookie.host_only:
        return host == cookie.domain
    return host == cookie.domain or host.endswith("." + cookie.domain)


def _path_matches(cookie_path: str, req_path: str) -> bool:
    if req_path == cookie_path:
        return True
    if req_path.startswith(cookie_path):
        return cookie_path.endswith("/") or req_path[len(cookie_path)] == "/"
    return False


class CookieVault:
    """Stores, enforces, redacts, and HMAC-seals browser session cookies."""

    def __init__(self, master_key: bytes) -> None:
        if not master_key or len(master_key) < 8:
            raise ValueError("master_key must be at least 8 bytes")
        self._key = master_key
        self._cookies: Dict[tuple, CookieRecord] = {}

    def set_cookie(self, cookie: CookieRecord) -> None:
        key = (cookie.domain, cookie.path, cookie.name)
        self._cookies[key] = cookie

    def purge_expired(self, now: Optional[float] = None) -> int:
        ts = time.time() if now is None else now
        expired = [k for k, c in self._cookies.items() if c.expires_at is not None and c.expires_at <= ts]
        for k in expired:
            del self._cookies[k]
        return len(expired)

    def get_cookies_for_request(
        self,
        url: str,
        method: str = "GET",
        initiator_origin: Optional[str] = None,
        is_top_level_navigation: bool = True,
        now: Optional[float] = None,
    ) -> List[CookieRecord]:
        ts = time.time() if now is None else now
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Invalid HTTP/HTTPS URL: {url}")
        host = parsed.hostname.lower()
        req_path = parsed.path or "/"
        is_https = parsed.scheme == "https"

        same_site_req = True
        if initiator_origin:
            init_host = (urlparse(initiator_origin).hostname or "").lower()
            if init_host:
                same_site_req = (init_host == host) or init_host.endswith("." + host) or host.endswith("." + init_host)

        matched: List[CookieRecord] = []
        for c in self._cookies.values():
            if c.expires_at is not None and c.expires_at <= ts:
                continue
            if c.secure and not is_https:
                continue
            if not _domain_matches(c, host):
                continue
            if not _path_matches(c.path, req_path):
                continue
            if not same_site_req:
                if c.same_site == "Strict":
                    continue
                if c.same_site == "Lax" and not (is_top_level_navigation and method.upper() in ("GET", "HEAD")):
                    continue
            matched.append(c)

        matched.sort(key=lambda c: (-len(c.path), c.name))
        return matched

    def build_cookie_header(self, url: str, **kwargs) -> str:
        cookies = self.get_cookies_for_request(url, **kwargs)
        return "; ".join(f"{c.name}={c.value}" for c in cookies)

    def redact_for_llm(self, url: str, now: Optional[float] = None) -> List[Dict[str, object]]:
        cookies = self.get_cookies_for_request(url, now=now)
        safe: List[Dict[str, object]] = []
        for c in cookies:
            is_sensitive = c.http_only or any(
                tok in c.name.lower() for tok in ("sid", "session", "token", "auth", "jwt")
            )
            val_preview = "[REDACTED]" if is_sensitive else (c.value[:4] + "..." if len(c.value) > 8 else c.value)
            safe.append({
                "name": c.name,
                "value": val_preview,
                "domain": c.domain,
                "path": c.path,
                "same_site": c.same_site,
                "http_only": c.http_only,
            })
        return safe

    def export_sealed(self, now: Optional[float] = None) -> str:
        self.purge_expired(now=now)
        records = [asdict(self._cookies[k]) for k in sorted(self._cookies.keys())]
        payload = json.dumps(records, sort_keys=True, separators=(",", ":"))
        sig = hmac.new(self._key, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return json.dumps({"payload": records, "hmac_sha256": sig}, sort_keys=True)

    @classmethod
    def import_sealed(cls, blob: str, master_key: bytes) -> "CookieVault":
        data = json.loads(blob)
        records = data.get("payload")
        sig = data.get("hmac_sha256", "")
        if not isinstance(records, list) or not isinstance(sig, str):
            raise ValueError("Malformed sealed cookie vault")
        canonical = json.dumps(records, sort_keys=True, separators=(",", ":"))
        expected = hmac.new(master_key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            raise ValueError("HMAC verification failed: cookie vault was tampered with")
        vault = cls(master_key)
        for rec in records:
            vault.set_cookie(CookieRecord(**rec))
        return vault
