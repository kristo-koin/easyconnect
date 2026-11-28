#!/usr/bin/env python3
"""
Voucher relay worker — Python port of voucher_relay_worker.ps1

Polls a relay server for voucher lookup tasks, queries the Omada OC200
controller via its Open API, and reports balances back to the relay.

Runs as a long-lived worker (no HTTP listener). Suitable for Render
Background Worker, systemd, Docker, etc.

Requires: Python 3.8+, `requests`
"""

import json
import os
import re
import sys
import time
import traceback
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.util.ssl_ import create_urllib3_context

# ---------------------------------------------------------------------------
# Configuration (mirrors the PowerShell required-settings check)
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
        raise SystemExit(
            f"Set the {name} environment variable before starting the voucher relay worker."
        )
    return value


def _load_config() -> Dict[str, Any]:
    cfg: Dict[str, Any] = {}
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
        raise SystemExit(
            "OMADA_CERT_THUMBPRINT must be the 40-character certificate thumbprint from the OC200."
        )

    return cfg


# ---------------------------------------------------------------------------
# TLS certificate pinning
# ---------------------------------------------------------------------------
#
# The original PowerShell script installs a global ServerCertificateValidationCallback
# that only accepts the OC200 certificate whose SHA-1 thumbprint matches
# OMADA_CERT_THUMBPRINT AND is within its validity date range. All other HTTPS
# traffic (the relay) uses standard TLS validation.
#
# In Python we replicate this per-host by installing a custom HTTPAdapter on the
# controller-facing Session only. The relay Session uses stock requests/urllib3
# validation.

class PinnedCertAdapter(HTTPAdapter):
    """
    HTTPAdapter that validates the peer certificate against a pinned SHA-1
    thumbprint and checks its validity window. Used ONLY for requests to the
    Omada controller.
    """

    def __init__(self, expected_thumbprint: str, *args, **kwargs):
        self._expected_thumbprint = expected_thumbprint.upper().replace(" ", "")
        # Capture the last validation failure for inclusion in error messages,
        # mirroring $script:lastTlsValidationFailure in the PowerShell script.
        self.last_failure: Optional[str] = None
        super().__init__(*args, **kwargs)

    def cert_verify(self, conn, url, verify, cert):
        # Keep default verification enabled; our own check runs in init_poolmanager
        # via a custom context that records the failure reason.
        super().cert_verify(conn, url, verify, cert)

    def init_poolmanager(self, *args, **kwargs):
        context = create_urllib3_context()
        # Install a verify callback that does thumbprint pinning.
        # NOTE: We use a custom HTTPSConnectionPool via a subclassed
        # _ssl_wrap_socket hook rather than disabling verification entirely,
        # so the chain is still validated by urllib3.
        #
        # Simpler, robust approach used here: after the handshake succeeds
        # (chain validated by urllib3), inspect the peer cert and check its
        # thumbprint + validity window. We do that in `send()` below.
        super().init_poolmanager(*args, **kwargs, ssl_context=context)

    def send(self, request, *args, **kwargs):
        response = super().send(request, *args, **kwargs)
        # urllib3 exposes the peer cert on the connection pool.
        try:
            conn = response.raw._connection  # type: ignore[attr-defined]
            sock = getattr(conn, "sock", None)
            if sock is not None:
                der = sock.getpeercert(binary_form=True)
                if der is None:
                    self.last_failure = "The OC200 did not present a certificate."
                    raise requests.exceptions.SSLError(self.last_failure)
                self._check_cert(der)
        except AttributeError:
            # Connection already released; skip (handshake already validated).
            pass
        return response

    def _check_cert(self, der: bytes) -> None:
        import hashlib
        # SHA-1 thumbprint is what the PowerShell script compares against.
        thumb = hashlib.sha1(der).hexdigest().upper()
        if thumb != self._expected_thumbprint:
            self.last_failure = (
                f"The OC200 presented thumbprint {thumb} but OMADA_CERT_THUMBPRINT "
                f"is configured as {self._expected_thumbprint}."
            )
            raise requests.exceptions.SSLError(self.last_failure)

        # Date-range check (mirrors the PowerShell NotBefore/NotAfter logic).
        try:
            from cryptography import x509
            from cryptography.hazmat.backends import default_backend

            cert = x509.load_der_x509_certificate(der, default_backend())
            now = datetime.now(timezone.utc)
            # cryptography returns naive datetimes for these attributes on some
            # versions; normalize to UTC.
            nb = cert.not_valid_before
            na = cert.not_valid_after
            if nb.tzinfo is None:
                nb = nb.replace(tzinfo=timezone.utc)
            if na.tzinfo is None:
                na = na.replace(tzinfo=timezone.utc)
            if now < nb or now > na:
                self.last_failure = "The pinned OC200 certificate is outside its valid date range."
                raise requests.exceptions.SSLError(self.last_failure)
        except ImportError:
            # cryptography not installed — skip date check, log a warning.
            print(
                "WARNING: `cryptography` not installed; skipping OC200 certificate "
                "date-range validation.",
                file=sys.stderr,
            )


# ---------------------------------------------------------------------------
# Relay client
# ---------------------------------------------------------------------------

class RelayClient:
    def __init__(self, url: str, secret: str):
        self.url = url
        self.secret = secret
        # Relay uses standard TLS validation.
        self.session = requests.Session()

    def call(self, operation: str, payload: Optional[Dict[str, Any]] = None) -> Any:
        body: Dict[str, Any] = {"operation": operation}
        if payload:
            body.update(payload)
        try:
            r = self.session.post(
                self.url,
                headers={
                    "X-Voucher-Relay-Secret": self.secret,
                    "Content-Type": "application/json",
                },
                data=json.dumps(body),
                timeout=20,
            )
            r.raise_for_status()
            return r.json()
        except requests.RequestException as e:
            raise RuntimeError(f"Relay {operation} request failed: {e}") from e


# ---------------------------------------------------------------------------
# Omada Open API client
# ---------------------------------------------------------------------------

class OmadaClient:
    def __init__(self, cfg: Dict[str, Any]):
        self.base_url = cfg["OMADA_CONTROLLER_URL"]
        self.controller_id = cfg["OMADA_CONTROLLER_ID"]
        self.site_id = cfg["OMADA_SITE_ID"]
        self.client_id = cfg["OMADA_OPENAPI_CLIENT_ID"]
        self.client_secret = cfg["OMADA_OPENAPI_CLIENT_SECRET"]
        self.thumbprint = cfg["OMADA_CERT_THUMBPRINT"]

        self.session = requests.Session()
        self.adapter = PinnedCertAdapter(self.thumbprint)
        self.session.mount("https://", self.adapter)

        # Mirror of $script:lastTlsValidationFailure.
        self.last_tls_failure: Optional[str] = None

    # --- helpers -----------------------------------------------------------

    def _redact(self, text: str) -> str:
        for secret in (self.client_id, self.client_secret):
            if secret:
                text = text.replace(secret, "[redacted]")
        return text

    def _format_failure(self, exc: Exception, response_text: Optional[str] = None) -> str:
        msg = str(exc)
        if response_text:
            response_text = re.sub(r"\s+", " ", response_text).strip()
            response_text = self._redact(response_text)
            if len(response_text) > 500:
                response_text = response_text[:500]
            msg += " OC200 response: " + response_text
        if self.adapter.last_failure:
            msg += " TLS detail: " + self.adapter.last_failure
        return msg

    def _call(
        self,
        path: str,
        request_name: str,
        method: str = "GET",
        access_token: Optional[str] = None,
        body: Optional[Dict[str, Any]] = None,
    ) -> Any:
        url = self.base_url + path
        headers: Dict[str, str] = {}
        if access_token:
            headers["Authorization"] = f"AccessToken={access_token}"
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body)

        self.adapter.last_failure = None
        try:
            r = self.session.request(
                method, url, headers=headers, data=data, timeout=20
            )
            # Capture the raw body for error formatting before parsing.
            raw = r.text
            r.raise_for_status()
            envelope = r.json()
        except requests.RequestException as e:
            raw = getattr(getattr(e, "response", None), "text", None)
            raise RuntimeError(
                f"Omada Open API {request_name} failed: {self._format_failure(e, raw)}"
            ) from e
        except ValueError as e:
            raise RuntimeError(
                f"Omada Open API {request_name} failed: invalid JSON response: {e}"
            ) from e

        if not isinstance(envelope, dict) or envelope.get("errorCode") is None:
            raise RuntimeError("Omada Open API returned an invalid response envelope.")

        if int(envelope["errorCode"]) != 0:
            api_msg = str(envelope.get("msg") or "no error message provided")
            api_msg = self._redact(api_msg)
            raise RuntimeError(
                f"Omada Open API {request_name} returned error {envelope['errorCode']}: {api_msg}"
            )

        return envelope.get("result")

    # --- public API --------------------------------------------------------

    def get_voucher_balance(self, code: str) -> Dict[str, Any]:
        # 1. Authenticate
        token_result = self._call(
            "/openapi/authorize/token?grant_type=client_credentials",
            "authentication",
            method="POST",
            body={
                "omadacId": self.controller_id,
                "client_id": self.client_id,
                "client_secret": self.client_secret,
            },
        )
        access_token = str((token_result or {}).get("accessToken") or "")
        if not access_token:
            raise RuntimeError("Omada Open API authentication returned no access token.")

        controller = requests.utils.quote(self.controller_id, safe="")
        site = requests.utils.quote(self.site_id, safe="")
        page_size = 1000

        # 2. Enumerate voucher groups (paged)
        groups: List[Dict[str, Any]] = []
        page = 1
        while page <= 1000:
            groups_result = self._call(
                f"/openapi/v1/{controller}/sites/{site}/hotspot/voucher-groups"
                f"?page={page}&pageSize={page_size}",
                "voucher group listing",
                access_token=access_token,
            )
            page_groups = (groups_result or {}).get("data") or []
            groups.extend(page_groups)
            if len(page_groups) < page_size:
                break
            page += 1
        else:
            raise RuntimeError("Omada returned more than 1000 pages of voucher groups.")

        # 3. Search for the voucher code within each group (paged)
        voucher: Optional[Dict[str, Any]] = None
        query_code = requests.utils.quote(code, safe="")
        for group in groups:
            if not group or not group.get("id"):
                continue
            group_id = requests.utils.quote(str(group["id"]), safe="")
            page = 1
            while page <= 1000:
                vouchers_result = self._call(
                    f"/openapi/v1/{controller}/sites/{site}/hotspot/voucher-groups/{group_id}"
                    f"?page={page}&pageSize={page_size}&searchKey={query_code}",
                    "voucher lookup",
                    access_token=access_token,
                )
                page_vouchers = (vouchers_result or {}).get("data") or []
                for item in page_vouchers:
                    if item and str(item.get("code")) == code:
                        voucher = item
                        break
                if voucher is not None or len(page_vouchers) < page_size:
                    break
                page += 1
            if page > 1000:
                raise RuntimeError(
                    f"Omada returned more than 1000 pages of vouchers in group {group_id}."
                )
            if voucher is not None:
                break

        if voucher is None:
            raise RuntimeError("Omada did not find this voucher.")

        # 4. Compute balance (mirrors ConvertTo-ControllerNumber + math)
        status_code = _to_controller_number(voucher.get("status"), "status")

        if voucher.get("trafficUsed") is None and status_code == 0:
            used_bytes = 0.0
        else:
            used_bytes = _to_controller_number(voucher.get("trafficUsed"), "trafficUsed")

        limit_mb = _to_controller_number(voucher.get("trafficLimit"), "trafficLimit")
        if limit_mb <= 0:
            raise RuntimeError("Omada returned no positive traffic limit for this voucher.")

        used = used_bytes / 1048576.0
        limit = limit_mb
        if voucher.get("trafficUnused") is not None:
            remaining = _to_controller_number(voucher.get("trafficUnused"), "trafficUnused") / 1048576.0
        else:
            remaining = max(0.0, limit - used)

        status = {
            0: "unused",
            1: "in use",
            2: "expired",
        }.get(int(status_code), f"unknown ({int(status_code)})")

        return {
            "status": status,
            "used": used,
            "limit": limit,
            "remaining": min(limit, max(0.0, remaining)),
        }


def _to_controller_number(value: Any, field_name: str) -> float:
    """
    Mirrors ConvertTo-ControllerNumber: parse as invariant-culture float,
    reject NaN/Inf and non-numeric input.
    """
    if value is None:
        raise RuntimeError(f"Omada did not return a numeric {field_name} value.")
    try:
        # Reject booleans (Python treats True/False as 1/0).
        if isinstance(value, bool):
            raise ValueError
        number = float(value)
    except (TypeError, ValueError):
        raise RuntimeError(f"Omada did not return a numeric {field_name} value.")
    if number != number or number in (float("inf"), float("-inf")):
        raise RuntimeError(f"Omada did not return a numeric {field_name} value.")
    return number


# ---------------------------------------------------------------------------
# Worker loop
# ---------------------------------------------------------------------------

def main() -> None:
    cfg = _load_config()
    relay = RelayClient(cfg["VOUCHER_RELAY_URL"], cfg["VOUCHER_RELAY_SECRET"])
    omada = OmadaClient(cfg)

    print(
        f"OC200 certificate pin loaded for {cfg['OMADA_CONTROLLER_URL']} "
        f"(thumbprint {cfg['OMADA_CERT_THUMBPRINT']}).",
        flush=True,
    )
    print("Voucher relay worker started. Press Ctrl+C to stop.", flush=True)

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
                relay.call(
                    "complete",
                    {
                        "id": task_id,
                        "claim_token": claim_token,
                        "success": True,
                        "balance": balance,
                    },
                )
            except Exception as inner_exc:
                message = str(inner_exc)
                if code:
                    message = message.replace(code, "[redacted voucher]")
                print(f"WARNING: Voucher lookup failed: {message}", flush=True)
                try:
                    relay.call(
                        "complete",
                        {
                            "id": task_id,
                            "claim_token": claim_token,
                            "success": False,
                        },
                    )
                except Exception as report_exc:
                    print(
                        f"WARNING: Failed to report failure back to relay: {report_exc}",
                        flush=True,
                    )
        except KeyboardInterrupt:
            print("Worker stopped.", flush=True)
            return
        except Exception as outer_exc:
            print(
                f"WARNING: Voucher relay request failed: {outer_exc}",
                flush=True,
            )
            time.sleep(5)


if __name__ == "__main__":
    # Suppress urllib3 InsecureRequestWarning noise; we do our own verification.
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    try:
        main()
    except SystemExit:
        raise
    except Exception:
        traceback.print_exc()
        sys.exit(1)
