"""
agent/technitium_client.py
---------------------------
Thin HTTP client for Technitium DNS Server's Blocked Zone API.
"""

import os
import requests


class TechnitiumClient:
    def __init__(self, base_url=None, token=None):
        self.base_url = (base_url or os.getenv("TECHNITIUM_URL", "http://localhost:5380")).rstrip("/")
        self.token = token or os.getenv("6587c054ec7bede15d6aa3c0ae07f52141a0bd21d77a103e52c313ccfb2f2e3a")

    def _call(self, method, path, **params):
        params["token"] = self.token
        url = f"{self.base_url}{path}"
        try:
            resp = requests.get(url, params=params, timeout=5) if method == "GET" \
                else requests.post(url, data=params, timeout=5)
            data = resp.json()
            if data.get("status") != "ok":
                print(f"[Technitium] API error on {path}: {data.get('errorMessage')}")
                return None
            return data
        except requests.RequestException as e:
            print(f"[Technitium] Connection error on {path}: {e}")
            return None

    def add_domain(self, domain: str) -> bool:
        return self._call("POST", "/api/blocked/add", domain=domain) is not None

    def remove_domain(self, domain: str) -> bool:
        return self._call("POST", "/api/blocked/delete", domain=domain) is not None

    def list_blocked(self) -> set:
        result = self._call("GET", "/api/blocked/list")
        if not result:
            return set()
        return {d.lower() for d in result.get("response", {}).get("domains", [])}

    def sync(self, desired: set) -> None:
        """Reconcile Technitium's blocked zone with `desired` (add missing,
        remove anything blocked here that shouldn't be anymore)."""
        current = self.list_blocked()
        desired = {d.lower() for d in desired}

        for domain in desired - current:
            if self.add_domain(domain):
                print(f"[Technitium] Blocked: {domain}")

        for domain in current - desired:
            if self.remove_domain(domain):
                print(f"[Technitium] Unblocked: {domain}")