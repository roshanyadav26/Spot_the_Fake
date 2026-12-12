import hashlib
import os
import secrets
import sys
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

BACKEND_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_ROOT))

from app.main import app
from app.services.authentication import hash_password, hash_refresh_token
from app.services.security_events import (
    InvalidScanReference,
    MongoSecurityEventRepository,
    OutcomeNotEligible,
    SecurityEventStoreUnavailable,
    _event_document,
    _safe_hostname,
    _safe_reasons,
    _scan_snapshot,
)
from app.services.threat_cache import ThreatCacheRepository


ORIGIN = "http://localhost:5173"
REGISTRATION_KEY = "security-event-test-registration-key-long"
PASSWORD = "correct horse battery staple"


class MemoryAuthStore:
    def __init__(self):
        self.users = {}
        self.sessions = {}
        self.rates = {}

    def create_user(self, email, password_hash, single_account):
        user = {"_id": str(uuid.uuid4()), "email": email, "password_hash": password_hash,
                "created_at": datetime.now(timezone.utc), "disabled": False}
        if single_account and self.users:
            raise ValueError("account_exists")
        self.users[user["_id"]] = user
        return user

    def find_user_by_email(self, email):
        return next((user for user in self.users.values() if user["email"] == email), None)

    def find_user_by_id(self, user_id):
        return self.users.get(user_id)

    def create_session(self, user_id, refresh_hash, absolute_expiry):
        sid = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        self.sessions[sid] = {"_id": sid, "user_id": user_id, "active_refresh_hash": refresh_hash,
                              "consumed_refresh_hashes": [], "expires_at": min(now + timedelta(days=1), absolute_expiry),
                              "absolute_expires_at": absolute_expiry, "revoked": False}
        return sid

    def session_is_active(self, session_id, user_id):
        session = self.sessions.get(session_id)
        return bool(session and session["user_id"] == user_id and not session["revoked"] and session["expires_at"] > datetime.now(timezone.utc))

    def consume_rate_limit(self, key_hash, maximum, window):
        self.rates[key_hash] = self.rates.get(key_hash, 0) + 1
        return self.rates[key_hash] <= maximum

    def revoke_session(self, session_id, user_id):
        if session_id in self.sessions and self.sessions[session_id]["user_id"] == user_id:
            self.sessions[session_id]["revoked"] = True

    def revoke_by_refresh_hash(self, token_hash):
        return None


class MemoryEventRepository:
    def __init__(self):
        self.events = {}
        self.references = {}
        self.fail = False

    def _check(self):
        if self.fail:
            raise SecurityEventStoreUnavailable("test storage unavailable")

    def create_scan(self, account_id, source, url, result):
        self._check()
        reference = secrets.token_urlsafe(32)
        ref_hash = hashlib.sha256(reference.encode()).hexdigest()
        snapshot = _scan_snapshot(url, result, account_id, source, datetime.now(timezone.utc))
        self.references[ref_hash] = {"reference_hash": ref_hash, **snapshot}
        event = _event_document(snapshot, "scan", f"scan:{ref_hash}", datetime.now(timezone.utc))
        self.events[event["_id"]] = event
        return reference

    def record_outcome(self, account_id, reference, event_type, source):
        self._check()
        ref_hash = hashlib.sha256(reference.encode()).hexdigest()
        scan = self.references.get(ref_hash)
        if not scan or scan["account_id"] != account_id or scan["expires_at"] <= datetime.now(timezone.utc):
            raise InvalidScanReference("invalid")
        if scan["source"] != "extension" or source != "extension":
            raise InvalidScanReference("invalid source")
        if scan["allowed"] or scan["risk_level"] != "HIGH" or scan["risk_points"] < 6 or scan["phishing_probability"] < .95:
            raise OutcomeNotEligible("not high confidence")
        idempotency_key = f"{event_type}:{ref_hash}"
        if any(item["idempotency_key"] == idempotency_key for item in self.events.values()):
            return False
        event = _event_document(scan, event_type, idempotency_key, datetime.now(timezone.utc))
        self.events[event["_id"]] = event
        return True

    def list_events(self, account_id, page, page_size, start=None, end=None, risk_level=None, event_type=None):
        self._check()
        now = datetime.now(timezone.utc)
        items = [event for event in self.events.values() if event["account_id"] == account_id and event["expires_at"] > now]
        if start:
            items = [event for event in items if event["timestamp"] >= start]
        if end:
            items = [event for event in items if event["timestamp"] <= end]
        if risk_level:
            items = [event for event in items if event["risk_level"] == risk_level]
        if event_type:
            items = [event for event in items if event["event_type"] == event_type]
        items.sort(key=lambda event: (event["timestamp"], event["_id"]), reverse=True)
        total = len(items)
        return {"items": items[(page - 1) * page_size:page * page_size], "total": total}

    def activity(self, account_id, start, end):
        result = self.list_events(account_id, 1, 10000, start, end)
        items = result["items"]
        by_type = {key: sum(item["event_type"] == key for item in items) for key in ("scan", "warning", "block")}
        by_risk = {key: sum(item["risk_level"] == key for item in items) for key in ("LOW", "MEDIUM", "HIGH", "UNKNOWN")}
        scans = [item for item in items if item["event_type"] == "scan"]
        daily = {}
        for item in items:
            day = item["timestamp"].astimezone(timezone.utc).date().isoformat()
            daily[day] = daily.get(day, 0) + 1
        return {"total_events": len(items), "total_scans": len(scans),
                "confirmed_threats": sum(not item["allowed"] and item["risk_level"] == "HIGH" and item["phishing_probability"] >= .95 for item in scans),
                "warnings": by_type["warning"], "allowed_urls": sum(item["allowed"] for item in scans),
                "blocked_urls": by_type["block"], "by_type": by_type, "by_risk": by_risk,
                "daily": [{"date": day, "count": count} for day, count in sorted(daily.items())]}

    def clear_user(self, account_id):
        self._check()
        event_ids = [key for key, event in self.events.items() if event["account_id"] == account_id]
        ref_ids = [key for key, ref in self.references.items() if ref["account_id"] == account_id]
        for key in event_ids:
            del self.events[key]
        for key in ref_ids:
            del self.references[key]
        return {"deleted_events": len(event_ids), "deleted_scan_references": len(ref_ids)}


class MemoryThreatCacheRepository:
    def __init__(self, event_repository):
        self.event_repository = event_repository
        self.entries = {}
        self.removals = {}

    def sync_entries(self, account_id, entries):
        accepted = 0
        rejected = 0
        removed_cache_ids = set()
        for entry in entries:
            ref_hash = hashlib.sha256(entry["scan_reference"].encode()).hexdigest()
            scan = self.event_repository.references.get(ref_hash)
            if not scan or scan["account_id"] != account_id or scan["source"] != "extension" or scan["allowed"] or scan["risk_level"] != "HIGH" or scan["risk_points"] < 6 or scan["phishing_probability"] < .95:
                rejected += 1
                continue
            removal_time = self.removals.get((account_id, entry["cache_id"]))
            if removal_time and removal_time >= scan["created_at"]:
                rejected += 1
                removed_cache_ids.add(entry["cache_id"])
                continue
            self.removals.pop((account_id, entry["cache_id"]), None)
            self.entries[(account_id, entry["cache_id"])] = {
                "cache_id": entry["cache_id"], "hostname": scan["hostname"],
                "category": "malicious_domain" if entry["kind"] == "domain" else "phishing",
                "risk_level": scan["risk_level"], "kind": entry["kind"],
                "created_at": scan["created_at"], "expires_at": scan["expires_at"],
            }
            accepted += 1
        removed_cache_ids.update(cache_id for owner, cache_id in self.removals if owner == account_id)
        return {"accepted": accepted, "rejected": rejected, "removed_cache_ids": sorted(removed_cache_ids)}

    def list_entries(self, account_id, page, page_size, status, category, risk_level):
        now = datetime.now(timezone.utc)
        entries = [item for (owner, _), item in self.entries.items() if owner == account_id]
        if status:
            entries = [item for item in entries if ("active" if item["expires_at"] > now else "expired") == status]
        if category:
            entries = [item for item in entries if item["category"] == category]
        if risk_level:
            entries = [item for item in entries if item["risk_level"] == risk_level]
        entries.sort(key=lambda item: item["created_at"], reverse=True)
        total = len(entries)
        return {"items": entries[(page - 1) * page_size:page * page_size], "total": total}

    def delete_entry(self, account_id, cache_id):
        item = self.entries.pop((account_id, cache_id), None)
        if item:
            self.removals[(account_id, cache_id)] = datetime.now(timezone.utc)
        return item is not None

    def clear_user(self, account_id):
        keys = [key for key in self.entries if key[0] == account_id]
        for key in keys:
            self.removals[key] = datetime.now(timezone.utc)
            del self.entries[key]
        return len(keys)


class SecurityEventTests(unittest.TestCase):
    def setUp(self):
        self.store = MemoryAuthStore()
        self.repo = MemoryEventRepository()
        self.env = patch.dict(os.environ, {
            "AUTH_SIGNING_KEY": "test-only-auth-signing-key-over-32-bytes",
            "AUTH_JWT_ISSUER": "spot-the-fake", "AUTH_JWT_AUDIENCE": "spot-the-fake-api",
            "AUTH_ACCESS_TOKEN_TTL_SECONDS": "600", "AUTH_SINGLE_ACCOUNT": "false",
            "AUTH_REGISTRATION_ENABLED": "true", "AUTH_REGISTRATION_KEY": REGISTRATION_KEY,
            "AUTH_COOKIE_SECURE": "false", "AUTH_LOGIN_MAX_ATTEMPTS": "50",
            "CORS_ALLOWED_ORIGINS": ORIGIN,
        })
        self.env.start()
        self.patches = [
            patch("app.api.auth.get_auth_store", return_value=self.store),
            patch("app.services.authentication.get_auth_store", return_value=self.store),
            patch("app.api.security_events.get_security_event_repository", return_value=self.repo),
            patch("app.api.precheck.get_security_event_repository", return_value=self.repo),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)
        self.addCleanup(self.env.stop)
        self.client = TestClient(app)
        self.cache_repo = MemoryThreatCacheRepository(self.repo)
        self.cache_patch = patch("app.api.threat_cache.get_threat_cache_repository", return_value=self.cache_repo)
        self.cache_patch.start()
        self.addCleanup(self.cache_patch.stop)

    def register(self, email):
        response = self.client.post("/api/v1/auth/register", headers={"Origin": ORIGIN}, json={
            "email": email, "password": PASSWORD, "registration_key": REGISTRATION_KEY,
        })
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()["user"]["id"]

    def extension_token(self, email):
        response = self.client.post("/api/v1/auth/extension/login", headers={"Origin": ORIGIN}, json={"email": email, "password": PASSWORD})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["access_token"]

    def precheck_as_extension(self, token, url="https://secure-login.account-check.example/verify/password"):
        prediction = {"phishing_probability": .99, "legitimate_probability": .01, "features": {"IsHTTPS": 1, "IsDomainIP": 0}}
        risk = {"allowed": False, "risk_level": "HIGH", "risk_points": 8, "reasons": ["Website is high risk"]}
        headers = {"Authorization": f"Bearer {token}"}
        with patch("app.api.precheck.url_phishing_model.predict", return_value=prediction), \
             patch("app.api.precheck.get_domain_intelligence", return_value={"domain": "example", "registration_available": False, "registration_date": None, "domain_age_days": None, "domain_age_risk": "UNKNOWN", "lookup_error": None}), \
             patch("app.api.precheck.calculate_security_risk", return_value=risk):
            response = self.client.post("/api/v1/precheck", headers=headers, json={"url": url})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_event_records_safe_url_path_but_never_query_fragment_or_sensitive_reason_values(self):
        url = "https://tenant.example/reset/path?email=person%40example.test&token=secret-value#fragment-secret"
        snapshot = _scan_snapshot(url, {"allowed": False, "risk_level": "HIGH", "risk_points": 8, "phishing_probability": .99,
                                       "reasons": ["URL https://tenant.example/reset?token=secret-value includes token=other-secret"]},
                                 "account-1", "extension", datetime.now(timezone.utc))
        event = _event_document(snapshot, "scan", "scan:test", datetime.now(timezone.utc))
        stored_text = str(event)
        for secret in ("person%40example.test", "secret-value", "fragment-secret", "other-secret", "?email=", "#fragment-secret"):
            self.assertNotIn(secret, stored_text)
        self.assertEqual(snapshot["url"], "https://tenant.example/reset/path")
        self.assertEqual(event["url"], "https://tenant.example/reset/path")
        self.assertEqual(snapshot["hostname"], "tenant.example")
        self.assertRegex(snapshot["url_fingerprint"], r"^[0-9a-f]{64}$")
        self.assertTrue(snapshot["reasons"])
        self.assertEqual(_safe_hostname("https://tenant.example/path?x=y"), "tenant.example")
        self.assertNotIn("sensitive-value", str(_safe_reasons(["token=sensitive-value"])))

    def test_hostname_validation_rejects_credentials_and_invalid_urls(self):
        for value in ("https://user:secret@example.test/", "file:///tmp/private", "https:///missing-host"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                _safe_hostname(value)

    def test_authenticated_precheck_creates_server_reference_and_scan_event(self):
        email = "dashboard@example.test"
        self.register(email)
        # Re-authenticate through the browser login; only verified cookies identify the account.
        login = self.client.post("/api/v1/auth/login", headers={"Origin": ORIGIN}, json={"email": email, "password": PASSWORD})
        csrf = login.json()["csrf_token"]
        with patch("app.api.precheck.url_phishing_model.predict", return_value={"phishing_probability": .1, "legitimate_probability": .9, "features": {"IsHTTPS": 1}}), \
             patch("app.api.precheck.get_domain_intelligence", return_value={"domain": "example.com", "registration_available": False, "registration_date": None, "domain_age_days": None, "domain_age_risk": "UNKNOWN", "lookup_error": None}), \
             patch("app.api.precheck.calculate_security_risk", return_value={"allowed": True, "risk_level": "LOW", "risk_points": 0, "reasons": []}):
            scan = self.client.post("/api/v1/precheck", headers={"Origin": ORIGIN, "X-CSRF-Token": csrf}, json={"url": "https://example.com/path?token=secret#fragment"})
        self.assertEqual(scan.status_code, 200, scan.text)
        self.assertRegex(scan.json()["scan_reference"], r"^[A-Za-z0-9_-]{40,64}$")
        stored = list(self.repo.events.values())
        self.assertEqual(len(stored), 1)
        self.assertEqual(stored[0]["event_type"], "scan")
        self.assertEqual(stored[0]["source"], "dashboard")
        self.assertEqual(stored[0]["url"], "https://example.com/path")
        self.assertNotIn("token=secret", str(stored[0]))

    def test_extension_outcomes_require_owned_unexpired_eligible_reference_and_are_idempotent(self):
        self.register("first@example.test")
        self.register("second@example.test")
        first = self.extension_token("first@example.test")
        second = self.extension_token("second@example.test")
        scan = self.precheck_as_extension(first)
        history = self.client.get("/api/v1/security-events", headers={"Authorization": f"Bearer {first}"})
        self.assertEqual(history.status_code, 200, history.text)
        scan_event = next(item for item in history.json()["items"] if item["event_type"] == "scan")
        self.assertEqual(scan_event["source"], "extension")
        self.assertEqual(scan_event["url"], "https://secure-login.account-check.example/verify/password")
        reference = scan["scan_reference"]
        path = "/api/v1/security-events/outcomes"
        headers1 = {"Origin": ORIGIN, "Authorization": f"Bearer {first}"}
        headers2 = {"Origin": ORIGIN, "Authorization": f"Bearer {second}"}
        payload = {"scan_reference": reference, "event_type": "warning"}
        self.assertEqual(self.client.post(path, headers=headers2, json=payload).status_code, 404)
        first_response = self.client.post(path, headers=headers1, json=payload)
        self.assertEqual(first_response.status_code, 200, first_response.text)
        self.assertFalse(first_response.json()["duplicate"])
        duplicate = self.client.post(path, headers=headers1, json=payload)
        self.assertEqual(duplicate.status_code, 200)
        self.assertTrue(duplicate.json()["duplicate"])
        block = self.client.post(path, headers=headers1, json={"scan_reference": reference, "event_type": "block"})
        self.assertEqual(block.status_code, 200)
        self.assertEqual(sum(event["event_type"] == "warning" for event in self.repo.events.values()), 1)
        self.assertEqual(sum(event["event_type"] == "block" for event in self.repo.events.values()), 1)

    def test_invalid_or_client_augmented_outcome_requests_are_rejected(self):
        self.register("owner@example.test")
        token = self.extension_token("owner@example.test")
        headers = {"Origin": ORIGIN, "Authorization": f"Bearer {token}"}
        self.assertEqual(self.client.post("/api/v1/security-events/outcomes", headers=headers, json={"scan_reference": "invalid", "event_type": "block"}).status_code, 422)
        response = self.client.post("/api/v1/security-events/outcomes", headers=headers, json={"scan_reference": "A" * 43, "event_type": "block", "risk_points": 100, "allowed": False})
        self.assertEqual(response.status_code, 422)
        low = self.precheck_as_extension(token, "https://safe.example/")
        ref = low["scan_reference"]
        self.repo.references[hashlib.sha256(ref.encode()).hexdigest()]["risk_level"] = "LOW"
        ineligible = self.client.post("/api/v1/security-events/outcomes", headers=headers, json={"scan_reference": ref, "event_type": "block"})
        self.assertEqual(ineligible.status_code, 422)

    def test_oversized_outcome_body_is_rejected_before_json_validation(self):
        response = self.client.post("/api/v1/security-events/outcomes", headers={"Origin": ORIGIN}, content=b"{" + b" " * 2048 + b"}")
        self.assertEqual(response.status_code, 413)

    def test_expired_scan_reference_is_rejected(self):
        self.register("expiry@example.test")
        token = self.extension_token("expiry@example.test")
        scan = self.precheck_as_extension(token)
        ref_hash = hashlib.sha256(scan["scan_reference"].encode()).hexdigest()
        self.repo.references[ref_hash]["expires_at"] = datetime.now(timezone.utc) - timedelta(seconds=1)
        response = self.client.post("/api/v1/security-events/outcomes", headers={"Origin": ORIGIN, "Authorization": f"Bearer {token}"}, json={"scan_reference": scan["scan_reference"], "event_type": "block"})
        self.assertEqual(response.status_code, 404)

    def test_pagination_date_and_risk_filters_scope_to_authenticated_account(self):
        first_id = self.register("first@example.test")
        self.register("second@example.test")
        first_token = self.extension_token("first@example.test")
        second_token = self.extension_token("second@example.test")
        a = self.precheck_as_extension(first_token, "https://one.example/")
        self.precheck_as_extension(first_token, "https://two.example/")
        self.precheck_as_extension(second_token, "https://other.example/")
        headers = {"Authorization": f"Bearer {first_token}"}
        page = self.client.get("/api/v1/security-events?page=1&page_size=1", headers=headers)
        self.assertEqual(page.status_code, 200)
        self.assertEqual(page.json()["total"], 2)
        self.assertEqual(len(page.json()["items"]), 1)
        filtered = self.client.get("/api/v1/security-events?risk_level=HIGH&event_type=scan&start=2099-01-01T00:00:00Z", headers=headers)
        self.assertEqual(filtered.json()["total"], 0)
        own = self.client.get("/api/v1/security-events", headers=headers)
        self.assertTrue(all(item["hostname"] != "other.example" for item in own.json()["items"]))
        second_history = self.client.get("/api/v1/security-events", headers={"Authorization": f"Bearer {second_token}"})
        self.assertEqual(second_history.json()["total"], 1)
        self.assertTrue(a.get("scan_reference"))

    def test_activity_aggregation_matches_persisted_events(self):
        self.register("aggregate@example.test")
        token = self.extension_token("aggregate@example.test")
        scan = self.precheck_as_extension(token)
        headers = {"Origin": ORIGIN, "Authorization": f"Bearer {token}"}
        for event_type in ("warning", "block"):
            self.client.post("/api/v1/security-events/outcomes", headers=headers, json={"scan_reference": scan["scan_reference"], "event_type": event_type})
        result = self.client.get("/api/v1/security-events/activity?days=30", headers=headers)
        self.assertEqual(result.status_code, 200, result.text)
        body = result.json()
        self.assertEqual(body["total_events"], 3)
        self.assertEqual(body["by_type"], {"scan": 1, "warning": 1, "block": 1})
        self.assertEqual(body["by_risk"]["HIGH"], 3)
        self.assertEqual(sum(day["count"] for day in body["daily"]), 3)
        self.assertEqual(body["total_scans"], 1)
        self.assertEqual(body["confirmed_threats"], 1)
        self.assertEqual(body["warnings"], 1)
        self.assertEqual(body["allowed_urls"], 0)
        self.assertEqual(body["blocked_urls"], 1)

    def test_threat_cache_sync_uses_server_assessments_and_is_account_scoped(self):
        self.register("cache-first@example.test")
        self.register("cache-second@example.test")
        first_token = self.extension_token("cache-first@example.test")
        second_token = self.extension_token("cache-second@example.test")
        first_scan = self.precheck_as_extension(first_token, "https://first.example/login")
        second_scan = self.precheck_as_extension(second_token, "https://second.example/verify")
        path = "/api/v1/threat-cache/sync"
        first_headers = {"Origin": ORIGIN, "Authorization": f"Bearer {first_token}"}
        second_headers = {"Origin": ORIGIN, "Authorization": f"Bearer {second_token}"}

        result = self.client.post(path, headers=first_headers, json={"entries": [
            {"cache_id": "a" * 64, "scan_reference": first_scan["scan_reference"], "kind": "url"},
            {"cache_id": "b" * 64, "scan_reference": second_scan["scan_reference"], "kind": "domain"},
        ]})
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.json(), {"accepted": 1, "rejected": 1, "removed_cache_ids": []})

        own = self.client.get("/api/v1/threat-cache", headers=first_headers)
        self.assertEqual(own.status_code, 200, own.text)
        self.assertEqual(own.json()["total"], 1)
        self.assertEqual(own.json()["items"][0]["hostname"], "first.example")
        self.assertEqual(own.json()["items"][0]["category"], "phishing")
        self.assertEqual(own.json()["items"][0]["risk_level"], "HIGH")
        self.assertEqual(own.json()["items"][0]["status"], "active")
        self.assertNotIn("scan_reference", str(own.json()))
        self.assertEqual(self.client.get("/api/v1/threat-cache", headers=second_headers).json()["total"], 0)

        forged = self.client.post(path, headers=first_headers, json={"entries": [{
            "cache_id": "c" * 64, "scan_reference": first_scan["scan_reference"],
            "kind": "url", "risk_level": "LOW",
        }]})
        self.assertEqual(forged.status_code, 422)

        second_sync = self.client.post(path, headers=second_headers, json={"entries": [
            {"cache_id": "d" * 64, "scan_reference": second_scan["scan_reference"], "kind": "domain"},
        ]})
        self.assertEqual(second_sync.json(), {"accepted": 1, "rejected": 0, "removed_cache_ids": []})
        first_clear = self.client.delete("/api/v1/threat-cache", headers=first_headers)
        self.assertEqual(first_clear.json(), {"deleted": 1})
        self.assertEqual(self.client.get("/api/v1/threat-cache", headers=first_headers).json()["total"], 0)
        self.assertEqual(self.client.get("/api/v1/threat-cache", headers=second_headers).json()["total"], 1)
        cross_delete = self.client.delete("/api/v1/threat-cache/" + "d" * 64, headers=first_headers)
        self.assertEqual(cross_delete.status_code, 200)
        self.assertFalse(cross_delete.json()["deleted"])
        stale_resync = self.client.post(path, headers=first_headers, json={"entries": [
            {"cache_id": "a" * 64, "scan_reference": first_scan["scan_reference"], "kind": "url"},
        ]})
        self.assertEqual(stale_resync.json()["removed_cache_ids"], ["a" * 64])

    def test_clear_history_deletes_only_the_authenticated_account(self):
        self.register("first@example.test")
        self.register("second@example.test")
        first = self.extension_token("first@example.test")
        second = self.extension_token("second@example.test")
        self.precheck_as_extension(first)
        self.precheck_as_extension(second)
        cleared = self.client.delete("/api/v1/security-events", headers={"Authorization": f"Bearer {first}"})
        self.assertEqual(cleared.status_code, 200)
        self.assertEqual(cleared.json()["deleted_events"], 1)
        self.assertEqual(cleared.json()["deleted_scan_references"], 1)
        self.assertEqual(self.client.get("/api/v1/security-events", headers={"Authorization": f"Bearer {first}"}).json()["total"], 0)
        self.assertEqual(self.client.get("/api/v1/security-events", headers={"Authorization": f"Bearer {second}"}).json()["total"], 1)

    def test_retention_filter_excludes_expired_event_documents(self):
        self.register("retention@example.test")
        token = self.extension_token("retention@example.test")
        self.precheck_as_extension(token)
        account_id = next(iter(self.repo.references.values()))["account_id"]
        event = next(iter(self.repo.events.values()))
        event["expires_at"] = datetime.now(timezone.utc) - timedelta(seconds=1)
        response = self.client.get("/api/v1/security-events", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(response.json()["total"], 0)
        self.assertTrue(account_id)

    def test_database_failures_do_not_break_precheck_and_return_503_for_history(self):
        self.register("failure@example.test")
        token = self.extension_token("failure@example.test")
        self.repo.fail = True
        prediction = {"phishing_probability": .1, "legitimate_probability": .9, "features": {"IsHTTPS": 1, "IsDomainIP": 0}}
        with patch("app.api.precheck.url_phishing_model.predict", return_value=prediction), \
             patch("app.api.precheck.get_domain_intelligence", return_value={"domain": "example.com", "registration_available": False, "registration_date": None, "domain_age_days": None, "domain_age_risk": "UNKNOWN", "lookup_error": None}):
            precheck = self.client.post("/api/v1/precheck", headers={"Authorization": f"Bearer {token}"}, json={"url": "https://example.com"})
        self.assertEqual(precheck.status_code, 200)
        self.assertIsNone(precheck.json()["scan_reference"])
        history = self.client.get("/api/v1/security-events", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(history.status_code, 503)


class EventIndexTests(unittest.TestCase):
    def test_repository_creates_scoped_unique_and_ttl_indexes(self):
        class Collection:
            def __init__(self): self.calls = []
            def create_index(self, *args, **kwargs): self.calls.append((args, kwargs))
        class Database:
            def __init__(self): self.collections = {}
            def __getitem__(self, key): return self.collections.setdefault(key, Collection())
        db = Database()
        MongoSecurityEventRepository(db).ensure_indexes()
        event_indexes = [call[1] for call in db.collections["security_events"].calls]
        ref_indexes = [call[1] for call in db.collections["security_scan_references"].calls]
        self.assertTrue(any(item.get("unique") and item.get("name") == "account_event_idempotency_unique" for item in event_indexes))
        self.assertTrue(any(item.get("expireAfterSeconds") == 0 for item in event_indexes))
        self.assertTrue(any(item.get("unique") and item.get("name") == "scan_reference_unique" for item in ref_indexes))
        self.assertTrue(any(item.get("expireAfterSeconds") == 0 for item in ref_indexes))

    def test_threat_cache_sync_updates_existing_entry_without_changing_mongo_id(self):
        created_at = datetime.now(timezone.utc)
        scan = {
            "created_at": created_at,
            "expires_at": created_at + timedelta(days=30),
            "hostname": "confirmed.example",
            "risk_level": "HIGH",
        }

        class Collection:
            def __init__(self, is_scan_references=False):
                self.documents = {}
                self.is_scan_references = is_scan_references

            def create_index(self, *args, **kwargs):
                return None

            def find_one(self, query, projection=None):
                if self.is_scan_references:
                    return scan
                return None

            def find(self, query, projection=None):
                return []

            def update_one(self, query, update, upsert=False):
                if "_id" in update["$set"]:
                    raise ValueError("MongoDB _id is immutable.")
                key = (query["account_id"], query["cache_id"])
                document = self.documents.get(key, {}).copy()
                if key not in self.documents:
                    document.update(update.get("$setOnInsert", {}))
                document.update(update["$set"])
                self.documents[key] = document

        class Database:
            def __init__(self):
                self.collections = {
                    "security_scan_references": Collection(is_scan_references=True),
                    "synchronized_threat_cache": Collection(),
                    "synchronized_threat_cache_removals": Collection(),
                }

            def __getitem__(self, key):
                return self.collections[key]

        db = Database()
        repository = ThreatCacheRepository(db)
        entry = {"cache_id": "f" * 64, "scan_reference": "R" * 43, "kind": "url"}
        first = repository.sync_entries("account-1", [entry])
        first_id = db.collections["synchronized_threat_cache"].documents[("account-1", entry["cache_id"])]["_id"]
        second = repository.sync_entries("account-1", [entry])
        second_id = db.collections["synchronized_threat_cache"].documents[("account-1", entry["cache_id"])]["_id"]
        self.assertEqual(first["accepted"], 1)
        self.assertEqual(second["accepted"], 1)
        self.assertEqual(first_id, second_id)


if __name__ == "__main__":
    unittest.main()
