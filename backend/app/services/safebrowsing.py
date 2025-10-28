from __future__ import annotations

from typing import List, Tuple
import httpx

from app.config import settings


class SafeBrowsingClient:
    """Minimal client for Google Safe Browsing v4 threatMatches:find.

    Docs: https://developers.google.com/safe-browsing/v4
    """

    BASE_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

    def __init__(self, api_key: str | None) -> None:
        self.api_key = api_key

    def check_urls(self, urls: List[str]) -> Tuple[bool, List[str]]:
        if not urls:
            return False, []
        if not self.api_key:
            # If no key configured, do not block — return no matches and a reason
            return False, ["Safe Browsing key not configured; skipped blacklist check"]

        body = {
            "client": {"clientId": "anti-phishing-webapp", "clientVersion": "0.1"},
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": u} for u in urls],
            },
        }

        params = {"key": self.api_key}
        with httpx.Client(timeout=5.0) as client:
            resp = client.post(self.BASE_URL, params=params, json=body)
            resp.raise_for_status()
            data = resp.json()

        matches = data.get("matches", [])
        if not matches:
            return False, []

        reasons: List[str] = []
        for m in matches:
            tt = m.get("threatType")
            url = m.get("threat", {}).get("url")
            if tt and url:
                reasons.append(f"Safe Browsing flagged {url} as {tt}")
        return True, reasons


safebrowsing_client = SafeBrowsingClient(settings.safe_browsing_key)
