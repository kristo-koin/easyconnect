#!/usr/bin/env python3
import json
import os
import re
import sys
import time
import traceback
import threading
import hashlib
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from flask import Flask

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.util.ssl_ import create_urllib3_context

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
REQUIRED_SETTINGS = [
    "VOUCHER_RELAY_URL",
    "VOUCHER_RELAY_SECRET",
    "OMADA_CONTROLLER_URL",
    "OMADA_CERT_THUMBPRINT",
    "OMADA_CONTROLLER_ID",
    "OMADA_SITE_ID",
    "OMADA_OPENAPI_CLIENT_ID",
    "OMADA_OPENAPI_CLIENT_SECRET",
]

def _require_env(name: str) -> str:
    value = os.environ.get(name)
    if value is None or value.strip() == "":
        raise SystemExit(f"Set the {name} environment variable before starting the voucher relay worker.")
    return value

def _load_config() -> Dict[str, Any]:
    cfg = {}
    for key in REQUIRED_SETTINGS:
        cfg[key] = _require_env(key)

    cfg["VOUCHER_RELAY_URL"] = cfg["VOUCHER_RELAY_URL"]
    cfg["OMADA_CONTROLLER_URL"] = cfg["OMADA_CONTROLLER_URL"].rstrip("/")
    thumbprint = re.sub(r"\s", "", cfg["OMADA_CERT_THUMBPRINT"]).upper()
    cfg["OMADA_CERT_THUMBPRINT"] = thumbprint

    if len(cfg["VOUCHER_RELAY_SECRET"]) < 32:
        raise SystemExit("VOUCHER_RELAY_SECRET must be at least 32 characters long.")

    if not cfg["VOUCHER_RELAY_URL"].lower().startswith("https://"):
        raise SystemExit("VOUCHER_RELAY_URL must use HTTPS.")
    if not cfg["OMADA_CONTROLLER_URL"].lower().startswith("https://"):
        raise SystemExit("OMADA_CONTROLLER_URL must use HTTPS.")

    if not re.fullmatch(r"[A-F0-9]{40}", thumbprint):
        raise SystemExit("OMADA_CERT_THUMBPRINT must be the 40-character certificate thumbprint from the OC200.")

    return cfg

# ---------------------------------------------------------------------------
# TLS Certificate Pinning
# ---------------------------------------------------------------------------
class PinnedCertAdapter(HTTPAdapter):
    def __init__(self, expected_thumbprint: str, *args, **kwargs):
        self._expected_thumbprint = expected_thumbprint.upper().replace(" ", "")
        self.last_failure: Optional[str] = None
        super().__init__(*args, **kwargs)

    def init_poolmanager(self, *args, **kwargs):
        context = create_urllib3_context()
        super().init_poolmanager(*args, **kwargs, ssl_context=context)

    def send(self, request, *args, **kwargs):
        response = super().send(request, *args, **kwargs)
        try:
            conn = response.raw._connection
            sock = getattr(conn, "sock", None)
            if sock is not None:
                der = sock.getpeercert(binary_form=True)
                if der is None:
                    self.last_failure = "The OC200 did not present a certificate."
                    raise requests.exceptions.SSLError(self.last_failure)
                self._check_cert(der)
        except AttributeError:
            pass
        return response

    def _check_cert(self, der: bytes) -> None:
        thumb = hashlib.sha1(der).hexdigest().upper()
        if thumb != self._expected_thumbprint:
            self.last_failure = f"Thumbprint mismatch: OC200 presented {thumb}, expected {self._expected_thumbprint}."
            raise requests.exceptions.SSLError(self.last_failure)

        try:
            from cryptography import x509
            from cryptography.hazmat.backends import default_backend
            cert = x509.load_der_x509_certificate(der, default_backend())
            now = datetime.now(timezone.utc)
            nb = cert.not_valid_before
            na = cert.not_valid_after
            if nb.tzinfo is None: nb = nb.replace(tzinfo=timezone.utc)
            if na.tzinfo is None: na = na.replace(tzinfo=timezone.utc)
            if now < nb or now > na:
                self.last_failure = "The pinned OC200 certificate is outside its valid date range."
                raise requests.exceptions.SSLError(self.last_failure)
        except ImportError:
            pass # Skip date check if cryptography is not installed

# ---------------------------------------------------------------------------
# Relay Client
# ---------------------------------------------------------------------------
class RelayClient:
    def __init__(self, url: str, secret: str):
        self.url = url
        self.secret = secret
        self.session = requests.Session()

    def call(self, operation: str, payload: Optional[Dict[str, Any]] = None) -> Any:
        body = {"operation": operation}
        if payload:
            body.update(payload)
        try:
            r = self.session.post(
                self.url,
                headers={"X-Voucher-Relay-Secret": self.secret, "Content-Type": "application/json"},
                data=json.dumps(body),
                timeout=20,
            )
            r.raise_for_status()
            return r.json()
        except requests.RequestException as e:
            raise RuntimeError(f"Relay {operation} request failed: {e}") from e

# ---------------------------------------------------------------------------
# Omada Open API Client
# ---------------------------------------------------------------------------
class OmadaClient:
    def __init__(self, cfg: Dict[str, Any]):
        self.base_url = cfg["OMADA_CONTROLLER_URL"]
        self.controller_id = cfg["OMADA_CONTROLLER_ID"]
        self.site_id = cfg["OMADA_SITE_ID"]
        self.client_id = cfg["OMADA_OPENAPI_CLIENT_ID"]
        self.client_secret = cfg["OMADA_OPENAPI_CLIENT_SECRET"]
        
        self.session = requests.Session()
        self.adapter = PinnedCertAdapter(cfg["OMADA_CERT_THUMBPRINT"])
        self.session.mount("https://", self.adapter)

    def _redact(self, text: str) -> str:
        for secret in (self.client_id, self.client_secret):
            if secret: text = text.replace(secret, "[redacted]")
        return text

    def _format_failure(self, exc: Exception, response_text: Optional[str] = None) -> str:
        msg = str(exc)
        if response_text:
            response_text = re.sub(r"\s+", " ", response_text).strip()
            response_text = self._redact(response_text)
            if len(response_text) > 500: response_text = response_text[:500]
            msg += " OC200 response: " + response_text
        if self.adapter.last_failure:
            msg += " TLS detail: " + self.adapter.last_failure
        return msg

    def _call(self, path: str, request_name: str, method: str = "GET", access_token: Optional[str] = None, body: Optional[Dict] = None) -> Any:
        url = self.base_url + path
        headers = {}
        if access_token: headers["Authorization"] = f"AccessToken={access_token}"
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body)

        self.adapter.last_failure = None
        try:
            r = self.session.request(method, url, headers=headers, data=data, timeout=20)
            raw = r.text
            r.raise_for_status()
            envelope = r.json()
        except requests.RequestException as e:
            raw = getattr(getattr(e, "response", None), "text", None)
            raise RuntimeError(f"Omada API {request_name} failed: {self._format_failure(e, raw)}") from e
        except ValueError as e:
            raise RuntimeError(f"Omada API {request_name} failed: invalid JSON response: {e}") from e

        if not isinstance(envelope, dict) or envelope.get("errorCode") is None:
            raise RuntimeError("Omada API returned an invalid response envelope.")
        if int(envelope["errorCode"]) != 0:
            api_msg = str(envelope.get("msg") or "no error message provided")
            raise RuntimeError(f"Omada API {request_name} returned error {envelope['errorCode']}: {self._redact(api_msg)}")
        return envelope.get("result")

    def get_voucher_balance(self, code: str) -> Dict[str, Any]:
        token_result = self._call(
            "/openapi/authorize/token?grant_type=client_credentials", "authentication", method="POST",
            body={"omadacId": self.controller_id, "client_id": self.client_id, "client_secret": self.client_secret},
        )
        access_token = str((token_result or {}).get("accessToken") or "")
        if not access_token: raise RuntimeError("Authentication returned no access token.")

        controller = requests.utils.quote(self.controller_id, safe="")
        site = requests.utils.quote(self.site_id, safe="")
        page_size = 1000

        groups = []
        page = 1
        while page <= 1000:
            res = self._call(f"/openapi/v1/{controller}/sites/{site}/hotspot/voucher-groups?page={page}&pageSize={page_size}", "group listing", access_token=access_token)
            page_groups = (res or {}).get("data") or []
            groups.extend(page_groups)
            if len(page_groups) < page_size: break
            page += 1

        voucher = None
        query_code = requests.utils.quote(code, safe="")
        for group in groups:
            if not group or not group.get("id"): continue
            group_id = requests.utils.quote(str(group["id"]), safe="")
            page = 1
            while page <= 1000:
                res = self._call(f"/openapi/v1/{controller}/sites/{site}/hotspot/voucher-groups/{group_id}?page={page}&pageSize={page_size}&searchKey={query_code}", "voucher lookup", access_token=access_token)
                page_vouchers = (res or {}).get("data") or []
                for item in page_vouchers:
                    if item and str(item.get("code")) == code:
                        voucher = item
                        break
                if voucher is not None or len(page_vouchers) < page_size: break
                page += 1
            if voucher is not None: break

        if voucher is None: raise RuntimeError("Omada did not find this voucher.")

        status_code = float(voucher.get("status", 0))
        used_bytes = float(voucher.get("trafficUsed") or 0) if status_code == 0 else float(voucher.get("trafficUsed") or 0)
        limit_mb = float(voucher.get("trafficLimit") or 0)
        
        if limit_mb <= 0: raise RuntimeError("No positive traffic limit for this voucher.")

        used = used_bytes / 1048576.0
        limit = limit_mb
        remaining = float(voucher.get("trafficUnused") or 0) / 1048576.0 if voucher.get("trafficUnused") is not None else max(0.0, limit - used)
        
        status_str = {0: "unused", 1: "in use", 2: "expired"}.get(int(status_code), f"unknown ({int(status_code)})")

        return {
            "status": status_str,
            "used": used,
            "limit": limit,
            "remaining": min(limit, max(0.0, remaining)),
        }

# ---------------------------------------------------------------------------
# Worker Loop & Flask App
# ---------------------------------------------------------------------------
app = Flask(__name__)

@app.route('/')
def health_check():
    return "Voucher worker is running!", 200

def worker_loop():
    try:
        cfg = _load_config()
        relay = RelayClient(cfg["VOUCHER_RELAY_URL"], cfg["VOUCHER_RELAY_SECRET"])
        omada = OmadaClient(cfg)
        
        print(f"Worker started. Pinned to OC200: {cfg['OMADA_CONTROLLER_URL']}", flush=True)

        while True:
            try:
                claimed = relay.call("claim")
                task = (claimed or {}).get("task")
                if not task:
                    time.sleep(5)
                    continue

                task_id = int(task["id"])
                claim_token = str(task["claim_token"])
                code = str(task.get("code") or "")

                try:
                    balance = omada.get_voucher_balance(code)
                    relay.call("complete", {"id": task_id, "claim_token": claim_token, "success": True, "balance": balance})
                except Exception as inner_exc:
                    message = str(inner_exc)
                    if code: message = message.replace(code, "[redacted voucher]")
                    print(f"WARNING: Voucher lookup failed: {message}", flush=True)
                    relay.call("complete", {"id": task_id, "claim_token": claim_token, "success": False})
            except Exception as outer_exc:
                print(f"WARNING: Relay request failed: {outer_exc}", flush=True)
                time.sleep(5)
                
    except Exception as startup_exc:
        print(f"CRITICAL STARTUP ERROR: {startup_exc}", file=sys.stderr, flush=True)

# Start the background worker thread when the app boots
threading.Thread(target=worker_loop, daemon=True).start()

if __name__ == "__main__":
    # This only runs locally. Render uses Gunicorn.
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
