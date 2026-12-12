import os
import sys
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from jose import jwt

BACKEND_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_ROOT))

from app.main import app
from app.services.authentication import MongoAuthStore, create_access_token, decode_access_token, hash_password, hash_refresh_token


ORIGIN = "http://localhost:5173"


class MemoryAuthStore:
    """Test-only repository; production has no in-memory authentication fallback."""
    def __init__(self):
        self.users = {}
        self.sessions = {}
        self.rate_counts = {}

    def create_user(self, email, password_hash, single_account):
        if any(user["email"] == email for user in self.users.values()):
            raise ValueError("account_exists")
        if single_account and self.users:
            raise ValueError("account_exists")
        user = {"_id": str(uuid.uuid4()), "email": email, "password_hash": password_hash,
                "created_at": datetime.now(timezone.utc), "disabled": False}
        self.users[user["_id"]] = user
        return user

    def find_user_by_email(self, email):
        return next((u for u in self.users.values() if u["email"] == email), None)

    def find_user_by_id(self, user_id):
        return self.users.get(user_id)

    def create_session(self, user_id, refresh_hash, absolute_expiry):
        session_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        self.sessions[session_id] = {"_id": session_id, "user_id": user_id,
            "active_refresh_hash": refresh_hash, "consumed_refresh_hashes": [],
            "expires_at": min(now + timedelta(days=14), absolute_expiry),
            "absolute_expires_at": absolute_expiry, "revoked": False}
        return session_id

    def session_is_active(self, session_id, user_id):
        session = self.sessions.get(session_id)
        now = datetime.now(timezone.utc)
        return bool(session and session["user_id"] == user_id and not session["revoked"] and session["expires_at"] > now and session["absolute_expires_at"] > now)

    def rotate_refresh(self, old_hash, new_hash):
        now = datetime.now(timezone.utc)
        session = next((s for s in self.sessions.values() if s["active_refresh_hash"] == old_hash), None)
        if session and not session["revoked"] and session["expires_at"] > now and session["absolute_expires_at"] > now:
            session["consumed_refresh_hashes"].append(old_hash)
            session["active_refresh_hash"] = new_hash
            session["expires_at"] = min(now + timedelta(days=14), session["absolute_expires_at"])
            return session
        consumed = next((s for s in self.sessions.values() if old_hash in s["consumed_refresh_hashes"]), None)
        if consumed:
            consumed["revoked"] = True
        return None

    def revoke_session(self, session_id, user_id):
        session = self.sessions.get(session_id)
        if session and session["user_id"] == user_id:
            session["revoked"] = True

    def revoke_by_refresh_hash(self, token_hash):
        session = next((s for s in self.sessions.values() if s["active_refresh_hash"] == token_hash or token_hash in s["consumed_refresh_hashes"]), None)
        if session:
            session["revoked"] = True

    def find_session_by_refresh_hash(self, token_hash):
        return next((s for s in self.sessions.values() if s["active_refresh_hash"] == token_hash and not s["revoked"]), None)

    def consume_rate_limit(self, key_hash, max_attempts, window_seconds):
        self.rate_counts[key_hash] = self.rate_counts.get(key_hash, 0) + 1
        return self.rate_counts[key_hash] <= max_attempts

    def ping(self):
        return True


class AuthenticationRouteTests(unittest.TestCase):
    def setUp(self):
        self.store = MemoryAuthStore()
        self.env = patch.dict(os.environ, {
            "AUTH_SIGNING_KEY": "test-only-key-that-is-at-least-32-bytes-long",
            "AUTH_JWT_ISSUER": "spot-the-fake", "AUTH_JWT_AUDIENCE": "spot-the-fake-api",
            "AUTH_ACCESS_TOKEN_TTL_SECONDS": "600", "AUTH_SINGLE_ACCOUNT": "true",
            "AUTH_REGISTRATION_ENABLED": "true", "AUTH_COOKIE_SECURE": "false",
            "AUTH_REGISTRATION_KEY": "test-registration-key-that-is-long-enough",
            "AUTH_LOGIN_MAX_ATTEMPTS": "10", "AUTH_LOGIN_WINDOW_SECONDS": "900",
        })
        self.env.start()
        self.route_store_patch = patch("app.api.auth.get_auth_store", return_value=self.store)
        self.service_store_patch = patch("app.services.authentication.get_auth_store", return_value=self.store)
        self.route_store_patch.start()
        self.service_store_patch.start()
        self.addCleanup(self.env.stop)
        self.addCleanup(self.route_store_patch.stop)
        self.addCleanup(self.service_store_patch.stop)
        self.client = TestClient(app)

    def headers(self, csrf=None, origin=ORIGIN):
        result = {"Origin": origin}
        if csrf:
            result["X-CSRF-Token"] = csrf
        return result

    def register(self, email="owner@example.test", password="correct horse battery staple", key="test-registration-key-that-is-long-enough"):
        return self.client.post("/api/v1/auth/register", json={"email": email, "password": password, "registration_key": key}, headers=self.headers())

    def test_registration_hashes_password_and_sets_http_only_session_cookies(self):
        response = self.register()
        self.assertEqual(response.status_code, 201, response.text)
        body = response.json()
        user = self.store.find_user_by_email("owner@example.test")
        self.assertTrue(user["password_hash"].startswith(("$2b$", "$2a$")))
        self.assertNotIn("password_hash", body["user"])
        self.assertNotIn("password", str(body))
        cookies = response.headers.get_list("set-cookie")
        self.assertTrue(any("stf_access=" in item and "HttpOnly" in item and "SameSite=lax" in item for item in cookies))
        self.assertTrue(any("stf_refresh=" in item and "HttpOnly" in item for item in cookies))
        self.assertEqual(self.client.get("/api/v1/auth/me").json()["user"]["email"], "owner@example.test")

    def test_registration_is_single_account_by_default_and_origin_checked(self):
        self.assertEqual(self.register().status_code, 201)
        self.assertEqual(self.register("second@example.test").status_code, 409)
        rejected = self.client.post("/api/v1/auth/register", json={"email": "attacker@example.test", "password": "correct horse battery staple", "registration_key": "test-registration-key-that-is-long-enough"}, headers=self.headers(origin="https://attacker.test"))
        self.assertEqual(rejected.status_code, 403)
        self.assertIsNone(self.store.find_user_by_email("attacker@example.test"))

    def test_deployed_frontend_origin_is_allowed_for_authentication(self):
        response = self.client.post(
            "/api/v1/auth/register",
            json={"email": "deployed@example.test", "password": "correct horse battery staple", "registration_key": "test-registration-key-that-is-long-enough"},
            headers=self.headers(origin="https://spot-the-fake-two.vercel.app"),
        )
        self.assertEqual(response.status_code, 201, response.text)

    def test_deployed_frontend_origin_is_allowed_for_authentication(self):
        response = self.client.post(
            "/api/v1/auth/register",
            json={"email": "deployed@example.test", "password": "correct horse battery staple", "registration_key": "test-registration-key-that-is-long-enough"},
            headers=self.headers(origin="https://spot-the-fake-two.vercel.app"),
        )
        self.assertEqual(response.status_code, 201, response.text)

    def test_registration_requires_operator_code(self):
        denied = self.register(key="wrong-registration-code-that-is-long-enough")
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(len(self.store.users), 0)

    def test_registration_is_disabled_by_default_in_production(self):
        with patch.dict(os.environ, {"APP_ENV": "production"}):
            os.environ.pop("AUTH_REGISTRATION_ENABLED", None)
            os.environ.pop("AUTH_REGISTRATION_KEY", None)
            response = self.register()
        self.assertEqual(response.status_code, 403)
        self.assertEqual(len(self.store.users), 0)

    def test_enabled_registration_without_a_configured_key_fails_closed(self):
        with patch.dict(os.environ, {"AUTH_REGISTRATION_ENABLED": "true"}):
            os.environ.pop("AUTH_REGISTRATION_KEY", None)
            response = self.register()
        self.assertEqual(response.status_code, 503)
        self.assertEqual(len(self.store.users), 0)

    def test_enabled_registration_rejects_a_short_configured_key(self):
        with patch.dict(os.environ, {"AUTH_REGISTRATION_ENABLED": "true", "AUTH_REGISTRATION_KEY": "short"}):
            response = self.register(key="short-registration-code-that-is-long-enough")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(len(self.store.users), 0)

    def test_login_and_rate_limiting(self):
        self.register()
        response = self.client.post("/api/v1/auth/login", json={"email": "OWNER@example.test", "password": "correct horse battery staple"}, headers=self.headers())
        self.assertEqual(response.status_code, 200, response.text)
        bad = self.client.post("/api/v1/auth/login", json={"email": "owner@example.test", "password": "wrong password 123"}, headers=self.headers())
        self.assertEqual(bad.status_code, 401)
        self.assertEqual(bad.json()["detail"], "Email or password is incorrect.")
        self.assertNotIn("password_hash", str(response.json()))

    def test_login_rate_limit_is_enforced(self):
        self.register()
        with patch.dict(os.environ, {"AUTH_LOGIN_MAX_ATTEMPTS": "2"}):
            for _ in range(2):
                bad = self.client.post("/api/v1/auth/login", json={"email": "owner@example.test", "password": "wrong password 123"}, headers=self.headers())
                self.assertEqual(bad.status_code, 401)
            limited = self.client.post("/api/v1/auth/login", json={"email": "owner@example.test", "password": "wrong password 123"}, headers=self.headers())
        self.assertEqual(limited.status_code, 429)

    def test_invalid_auth_request_does_not_echo_password_or_registration_key(self):
        secrets = {"password": "this-password-is-sensitive", "registration_key": "registration-secret-must-not-echo"}
        response = self.client.post("/api/v1/auth/register", json={"email": "bad@example.test", "password": "short", "registration_key": secrets["registration_key"]}, headers=self.headers())
        self.assertEqual(response.status_code, 422)
        self.assertNotIn(secrets["password"], response.text)
        self.assertNotIn(secrets["registration_key"], response.text)

    def test_access_tokens_require_valid_issuer_audience_and_expiry(self):
        now = datetime.now(timezone.utc)
        base = {"sub": "test-user", "sid": "test-session", "token_use": "access", "iss": "spot-the-fake", "aud": "spot-the-fake-api", "iat": now, "nbf": now, "exp": now + timedelta(minutes=2)}
        valid = jwt.encode(base, os.environ["AUTH_SIGNING_KEY"], algorithm="HS256")
        self.assertEqual(decode_access_token(valid)["sub"], "test-user")
        for claims in (
            {**base, "iss": "attacker"},
            {**base, "aud": "other-api"},
            {**base, "exp": now - timedelta(seconds=1)},
            {key: value for key, value in base.items() if key != "nbf"},
        ):
            token = jwt.encode(claims, os.environ["AUTH_SIGNING_KEY"], algorithm="HS256")
            with self.assertRaises(Exception):
                decode_access_token(token)

    def test_mongo_dates_are_decoded_as_timezone_aware_for_refresh_rotation(self):
        with patch("pymongo.MongoClient") as mongo_client:
            MongoAuthStore("mongodb://localhost:27017", "test")
        self.assertIs(mongo_client.call_args.kwargs.get("tz_aware"), True)

    def test_extension_tokens_are_bearer_sessions_with_rotation_and_replay_revocation(self):
        self.register()
        login = self.client.post("/api/v1/auth/extension/login", json={"email": "owner@example.test", "password": "correct horse battery staple"}, headers=self.headers())
        self.assertEqual(login.status_code, 200, login.text)
        payload = login.json()
        self.assertNotIn("password", str(payload))
        self.assertNotIn("password_hash", str(payload))
        me = self.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {payload['access_token']}"})
        self.assertEqual(me.status_code, 200)
        rotated = self.client.post("/api/v1/auth/refresh", json={"refresh_token": payload["refresh_token"]}, headers=self.headers())
        self.assertEqual(rotated.status_code, 200, rotated.text)
        self.assertNotEqual(rotated.json()["refresh_token"], payload["refresh_token"])
        replay = self.client.post("/api/v1/auth/refresh", json={"refresh_token": payload["refresh_token"]}, headers=self.headers())
        self.assertEqual(replay.status_code, 401)
        self.assertEqual(self.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {rotated.json()['access_token']}"}).status_code, 401)

    def test_packaged_extension_origin_can_sign_in(self):
        self.register()
        origin = "chrome-extension://hpmllbddefefoekbmfkdlbohnikknngl"
        response = self.client.post(
            "/api/v1/auth/extension/login",
            json={"email": "owner@example.test", "password": "correct horse battery staple"},
            headers=self.headers(origin=origin),
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn("refresh_token", response.json())

    def test_extension_login_requires_exact_configured_extension_origin(self):
        self.register()
        extension_origin = "chrome-extension://lbamfloclefebaodcmnnddiacmdllfkk"
        with patch.dict(os.environ, {
            "CORS_ALLOWED_ORIGINS": f"{ORIGIN},{extension_origin}",
        }):
            accepted = self.client.post(
                "/api/v1/auth/extension/login",
                json={"email": "owner@example.test", "password": "correct horse battery staple"},
                headers=self.headers(origin=extension_origin),
            )
            rejected = self.client.post(
                "/api/v1/auth/extension/login",
                json={"email": "owner@example.test", "password": "correct horse battery staple"},
                headers=self.headers(origin="chrome-extension://lbamfloclefebabodcmnnddiacmdllfkk"),
            )
        self.assertEqual(accepted.status_code, 200, accepted.text)
        self.assertEqual(rejected.status_code, 403)

    def test_cookie_mutations_require_csrf_and_logout_revokes_session(self):
        response = self.register()
        missing_csrf = self.client.post("/api/v1/auth/logout", headers=self.headers())
        self.assertEqual(missing_csrf.status_code, 403)
        csrf = response.json()["csrf_token"]
        logged_out = self.client.post("/api/v1/auth/logout", headers=self.headers(csrf))
        self.assertEqual(logged_out.status_code, 200)
        self.assertEqual(self.client.get("/api/v1/auth/me").status_code, 401)

    def test_signed_token_cannot_cross_user_session_boundary(self):
        first = self.store.create_user("a@example.test", hash_password("correct horse battery staple"), False)
        second = self.store.create_user("b@example.test", hash_password("correct horse battery staple"), False)
        first_refresh = "first-test-refresh-token-value-000000000000"
        second_refresh = "second-test-refresh-token-value-000000000000"
        first_sid = self.store.create_session(first["_id"], hash_refresh_token(first_refresh), datetime.now(timezone.utc) + timedelta(days=1))
        second_sid = self.store.create_session(second["_id"], hash_refresh_token(second_refresh), datetime.now(timezone.utc) + timedelta(days=1))
        cross_user_token, _ = create_access_token(first["_id"], second_sid)
        response = self.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {cross_user_token}"})
        self.assertEqual(response.status_code, 401)
        own_token, _ = create_access_token(first["_id"], first_sid)
        self.assertEqual(self.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {own_token}"}).status_code, 200)

    def test_short_or_malformed_passwords_are_rejected_by_schema(self):
        response = self.client.post("/api/v1/auth/register", json={"email": "bad@example.test", "password": "short", "registration_key": "test-registration-key-that-is-long-enough"}, headers=self.headers())
        self.assertEqual(response.status_code, 422)


if __name__ == "__main__":
    unittest.main()
