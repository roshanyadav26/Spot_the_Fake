"""Authentication primitives and MongoDB persistence for account sessions."""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
import threading
import uuid
from urllib.parse import urlsplit
from datetime import datetime, timedelta, timezone

import bcrypt
from fastapi import HTTPException, Request, Response
from jose import JWTError, jwt


class AuthStoreUnavailable(RuntimeError):
    pass


_store = None
_store_lock = threading.Lock()
_DUMMY_PASSWORD_HASH = bcrypt.hashpw(b"nonexistent-account-password", bcrypt.gensalt(rounds=12))
_logger = logging.getLogger("uvicorn.error")


def _bool_env(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    return default if value is None else value.strip().lower() in {"1", "true", "yes", "on"}


def auth_cookie_secure() -> bool:
    production = os.getenv("APP_ENV", "development").lower() == "production"
    return True if production else _bool_env("AUTH_COOKIE_SECURE", default=False)


def allowed_origins() -> set[str]:
    raw = os.getenv("CORS_ALLOWED_ORIGINS", "")
    origins = {
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "https://spot-the-fake-two.vercel.app",
        "chrome-extension://hpmllbddefefoekbmfkdlbohnikknngl",
        *(entry.strip().rstrip("/") for entry in raw.split(",") if entry.strip()),
    }
    if "*" in origins:
        raise AuthStoreUnavailable("Wildcard origins are not supported for credentialed authentication.")
    for origin in origins:
        parsed = urlsplit(origin)
        if (parsed.scheme not in {"http", "https", "chrome-extension"} or not parsed.netloc or
                parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment):
            raise AuthStoreUnavailable("CORS origins must be exact origins without paths or credentials.")
    return origins


def validate_request_origin(request: Request) -> None:
    origin = request.headers.get("origin")
    origins = allowed_origins()
    accepted = bool(origin and origin.rstrip("/") in origins)
    if os.getenv("APP_ENV", "development").lower() == "development":
        _logger.info(
            "auth_origin_validation pid=%s origin=%r allowed=%s allowed_origins=%s",
            os.getpid(),
            origin,
            accepted,
            sorted(origins),
        )
    if not accepted:
        raise HTTPException(status_code=403, detail="Request origin is not allowed.")


def validate_csrf(request: Request) -> None:
    validate_request_origin(request)
    cookie_value = request.cookies.get("stf_csrf")
    header_value = request.headers.get("x-csrf-token")
    if not cookie_value or not header_value or not hmac.compare_digest(cookie_value, header_value):
        raise HTTPException(status_code=403, detail="CSRF validation failed.")


def set_session_cookies(response: Response, access_token: str, refresh_token: str, csrf_token: str) -> None:
    secure = auth_cookie_secure()
    response.set_cookie("stf_access", access_token, max_age=int(os.getenv("AUTH_ACCESS_TOKEN_TTL_SECONDS", "600")), httponly=True, secure=secure, samesite="lax", path="/")
    response.set_cookie("stf_refresh", refresh_token, max_age=int(os.getenv("AUTH_REFRESH_TOKEN_TTL_SECONDS", "1209600")), httponly=True, secure=secure, samesite="lax", path="/api/v1/auth")
    response.set_cookie("stf_csrf", csrf_token, max_age=int(os.getenv("AUTH_REFRESH_TOKEN_TTL_SECONDS", "1209600")), httponly=False, secure=secure, samesite="lax", path="/")


def clear_session_cookies(response: Response) -> None:
    secure = auth_cookie_secure()
    response.delete_cookie("stf_access", path="/", secure=secure, httponly=True, samesite="lax")
    response.delete_cookie("stf_refresh", path="/api/v1/auth", secure=secure, httponly=True, samesite="lax")
    response.delete_cookie("stf_csrf", path="/", secure=secure, httponly=False, samesite="lax")


def hash_password(password: str) -> str:
    rounds = max(12, min(int(os.getenv("AUTH_BCRYPT_ROUNDS", "12")), 16))
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=rounds)).decode("ascii")


def verify_password(password: str, encoded_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), encoded_hash.encode("ascii"))
    except (ValueError, TypeError):
        return False


def verify_unknown_account_password(password: str) -> None:
    """Keep unknown-account login work comparable without exposing account existence."""
    try:
        bcrypt.checkpw(password.encode("utf-8"), _DUMMY_PASSWORD_HASH)
    except (ValueError, TypeError):
        pass


def _signing_key() -> str:
    key = os.getenv("AUTH_SIGNING_KEY", "")
    if len(key.encode("utf-8")) < 32:
        raise AuthStoreUnavailable("Authentication signing key is not configured.")
    return key


def _issuer() -> str:
    return os.getenv("AUTH_JWT_ISSUER", "spot-the-fake")


def _audience() -> str:
    return os.getenv("AUTH_JWT_AUDIENCE", "spot-the-fake-api")


def create_access_token(user_id: str, session_id: str, now: datetime | None = None) -> tuple[str, int]:
    current = now or datetime.now(timezone.utc)
    # The dashboard refreshes at four minutes; maintain a five-minute minimum
    # so supported configurations cannot expire before that refresh cycle.
    ttl = max(300, min(int(os.getenv("AUTH_ACCESS_TOKEN_TTL_SECONDS", "600")), 3600))
    payload = {
        "sub": user_id, "sid": session_id, "jti": secrets.token_urlsafe(16),
        "token_use": "access", "iss": _issuer(), "aud": _audience(),
        "iat": current, "nbf": current, "exp": current + timedelta(seconds=ttl),
    }
    return jwt.encode(payload, _signing_key(), algorithm="HS256"), ttl


def decode_access_token(token: str) -> dict:
    key = _signing_key()
    try:
        claims = jwt.decode(
            token, key, algorithms=["HS256"], issuer=_issuer(), audience=_audience(),
            options={"require_exp": True, "require_iss": True, "require_aud": True, "require_sub": True, "require_iat": True, "require_nbf": True},
        )
    except JWTError as exc:
        raise HTTPException(status_code=401, detail="Authentication required.") from exc
    if claims.get("token_use") != "access" or not isinstance(claims.get("sid"), str):
        raise HTTPException(status_code=401, detail="Authentication required.")
    return claims


def new_refresh_token() -> str:
    return secrets.token_urlsafe(48)


def hash_refresh_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def refresh_ttl_seconds() -> int:
    return max(3600, min(int(os.getenv("AUTH_REFRESH_TOKEN_TTL_SECONDS", "1209600")), 60 * 60 * 24 * 30))


def refresh_absolute_ttl_seconds() -> int:
    return max(refresh_ttl_seconds(), min(int(os.getenv("AUTH_SESSION_ABSOLUTE_TTL_SECONDS", "2592000")), 60 * 60 * 24 * 90))


def public_user(user: dict) -> dict:
    return {"id": str(user["_id"]), "email": user["email"], "created_at": user["created_at"].isoformat()}


class MongoAuthStore:
    """Blocking PyMongo repository; FastAPI runs its sync routes in the worker pool."""

    def __init__(self, uri: str, database: str):
        try:
            from pymongo import MongoClient
            # Refresh rotation compares session expiry timestamps with aware
            # UTC values. PyMongo otherwise decodes BSON dates as naive UTC.
            self.client = MongoClient(uri, serverSelectionTimeoutMS=3000, connectTimeoutMS=3000, tz_aware=True, appname="SpotTheFakeAuth")
        except Exception as exc:
            raise AuthStoreUnavailable("Authentication storage is unavailable.") from exc
        self.db = self.client[database]
        self.users = self.db["users"]
        self.sessions = self.db["auth_sessions"]
        self.rate_limits = self.db["auth_rate_limits"]

    def ping(self) -> bool:
        self.client.admin.command("ping")
        return True

    def ensure_indexes(self) -> None:
        self.users.create_index("email", unique=True, name="email_unique")
        self.users.create_index("single_account_slot", unique=True, sparse=True, name="single_account_slot_unique")
        self.sessions.create_index("active_refresh_hash", unique=True, sparse=True, name="active_refresh_hash_unique")
        self.sessions.create_index("consumed_refresh_hashes", name="consumed_refresh_hashes_lookup")
        self.sessions.create_index("expires_at", expireAfterSeconds=0, name="session_expiry_ttl")
        self.rate_limits.create_index("expires_at", expireAfterSeconds=0, name="rate_limit_expiry_ttl")

    def create_user(self, email: str, password_hash: str, single_account: bool) -> dict:
        from pymongo.errors import DuplicateKeyError, PyMongoError
        now = datetime.now(timezone.utc)
        doc = {"_id": str(uuid.uuid4()), "email": email, "password_hash": password_hash, "created_at": now, "disabled": False}
        if single_account:
            doc["single_account_slot"] = "primary"
        try:
            self.users.insert_one(doc)
            return doc
        except DuplicateKeyError as exc:
            raise ValueError("account_exists") from exc
        except PyMongoError as exc:
            raise AuthStoreUnavailable("Authentication storage is unavailable.") from exc

    def find_user_by_email(self, email: str) -> dict | None:
        try:
            return self.users.find_one({"email": email})
        except Exception as exc:
            raise AuthStoreUnavailable("Authentication storage is unavailable.") from exc

    def find_user_by_id(self, user_id: str) -> dict | None:
        try:
            return self.users.find_one({"_id": user_id})
        except Exception as exc:
            raise AuthStoreUnavailable("Authentication storage is unavailable.") from exc

    def create_session(self, user_id: str, refresh_hash: str, absolute_expiry: datetime) -> str:
        from pymongo.errors import PyMongoError
        session_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        doc = {
            "_id": session_id, "user_id": user_id, "active_refresh_hash": refresh_hash,
            "consumed_refresh_hashes": [], "created_at": now, "updated_at": now,
            "expires_at": min(now + timedelta(seconds=refresh_ttl_seconds()), absolute_expiry),
            "absolute_expires_at": absolute_expiry, "revoked": False,
        }
        try:
            self.sessions.insert_one(doc)
            return session_id
        except PyMongoError as exc:
            raise AuthStoreUnavailable("Authentication storage is unavailable.") from exc

    def session_is_active(self, session_id: str, user_id: str) -> bool:
        try:
            now = datetime.now(timezone.utc)
            return self.sessions.find_one({"_id": session_id, "user_id": user_id, "revoked": False, "expires_at": {"$gt": now}, "absolute_expires_at": {"$gt": now}}) is not None
        except Exception as exc:
            raise AuthStoreUnavailable("Authentication storage is unavailable.") from exc

    def rotate_refresh(self, old_hash: str, new_hash: str) -> dict | None:
        from pymongo import ReturnDocument
        try:
            now = datetime.now(timezone.utc)
            session = self.sessions.find_one({"active_refresh_hash": old_hash, "revoked": False, "expires_at": {"$gt": now}, "absolute_expires_at": {"$gt": now}})
            if session:
                next_expiry = min(now + timedelta(seconds=refresh_ttl_seconds()), session["absolute_expires_at"])
                updated = self.sessions.find_one_and_update(
                    {"_id": session["_id"], "active_refresh_hash": old_hash, "revoked": False},
                    {"$set": {"active_refresh_hash": new_hash, "expires_at": next_expiry, "updated_at": now}, "$addToSet": {"consumed_refresh_hashes": old_hash}},
                    return_document=ReturnDocument.AFTER,
                )
                if updated:
                    return updated
            consumed = self.sessions.find_one({"consumed_refresh_hashes": old_hash})
            if consumed:
                self.sessions.update_one({"_id": consumed["_id"]}, {"$set": {"revoked": True, "updated_at": now}})
            return None
        except Exception as exc:
            if isinstance(exc, HTTPException):
                raise
            raise AuthStoreUnavailable("Authentication storage is unavailable.") from exc

    def find_session_by_refresh_hash(self, token_hash: str) -> dict | None:
        try:
            return self.sessions.find_one({"active_refresh_hash": token_hash, "revoked": False, "expires_at": {"$gt": datetime.now(timezone.utc)}})
        except Exception as exc:
            raise AuthStoreUnavailable("Authentication storage is unavailable.") from exc

    def revoke_session(self, session_id: str, user_id: str) -> None:
        try:
            self.sessions.update_one({"_id": session_id, "user_id": user_id}, {"$set": {"revoked": True, "updated_at": datetime.now(timezone.utc)}})
        except Exception as exc:
            raise AuthStoreUnavailable("Authentication storage is unavailable.") from exc

    def revoke_by_refresh_hash(self, token_hash: str) -> None:
        try:
            now = datetime.now(timezone.utc)
            session = self.sessions.find_one({"active_refresh_hash": token_hash, "revoked": False})
            if not session:
                session = self.sessions.find_one({"consumed_refresh_hashes": token_hash})
            if session:
                self.sessions.update_one({"_id": session["_id"]}, {"$set": {"revoked": True, "updated_at": now}})
        except Exception as exc:
            raise AuthStoreUnavailable("Authentication storage is unavailable.") from exc

    def consume_rate_limit(self, key_hash: str, max_attempts: int, window_seconds: int) -> bool:
        from pymongo import ReturnDocument
        try:
            now = datetime.now(timezone.utc)
            bucket = int(now.timestamp()) // window_seconds
            identifier = f"{key_hash}:{bucket}"
            doc = self.rate_limits.find_one_and_update(
                {"_id": identifier},
                {"$inc": {"count": 1}, "$setOnInsert": {"expires_at": now + timedelta(seconds=window_seconds * 2)}},
                upsert=True, return_document=ReturnDocument.AFTER,
            )
            return int(doc["count"]) <= max_attempts
        except Exception as exc:
            raise AuthStoreUnavailable("Authentication storage is unavailable.") from exc


def configure_auth_store() -> bool:
    global _store
    uri = os.getenv("MONGODB_URI", "").strip()
    database = os.getenv("MONGODB_DATABASE", "spot_the_fake").strip()
    if not uri:
        _store = None
        return False
    with _store_lock:
        try:
            store = MongoAuthStore(uri, database)
            store.ensure_indexes()
            store.ping()
            _store = store
            return True
        except Exception:
            _store = None
            return False


def get_auth_store():
    global _store
    if _store is not None:
        return _store
    if not configure_auth_store():
        raise AuthStoreUnavailable("Authentication storage is unavailable.")
    return _store


def authentication_ready() -> bool:
    try:
        _signing_key()
        return get_auth_store().ping()
    except Exception:
        return False


def enforce_rate_limit(request: Request, email: str, purpose: str) -> None:
    key = _signing_key().encode("utf-8")
    ip = request.client.host if request.client else "unknown"
    digest = hmac.new(key, f"{purpose}|{email}|{ip}".encode("utf-8"), hashlib.sha256).hexdigest()
    if purpose == "register":
        limit, window = int(os.getenv("AUTH_REGISTER_MAX_ATTEMPTS", "5")), int(os.getenv("AUTH_REGISTER_WINDOW_SECONDS", "3600"))
    else:
        limit, window = int(os.getenv("AUTH_LOGIN_MAX_ATTEMPTS", "10")), int(os.getenv("AUTH_LOGIN_WINDOW_SECONDS", "900"))
    limit, window = max(1, min(limit, 100)), max(60, min(window, 86400))
    if not get_auth_store().consume_rate_limit(digest, limit, window):
        raise HTTPException(status_code=429, detail="Too many authentication attempts. Try again later.", headers={"Retry-After": str(window)})


def issue_session(user: dict) -> tuple[str, str, str, int]:
    store = get_auth_store()
    refresh = new_refresh_token()
    now = datetime.now(timezone.utc)
    absolute_expiry = now + timedelta(seconds=refresh_absolute_ttl_seconds())
    session_id = store.create_session(str(user["_id"]), hash_refresh_token(refresh), absolute_expiry)
    access, ttl = create_access_token(str(user["_id"]), session_id, now)
    return access, refresh, session_id, ttl


def extract_access_token(request: Request) -> tuple[str | None, str | None]:
    authorization = request.headers.get("authorization", "")
    if authorization.lower().startswith("bearer "):
        return authorization[7:].strip(), "bearer"
    cookie = request.cookies.get("stf_access")
    return (cookie, "cookie") if cookie else (None, None)


def current_user_from_request(request: Request) -> dict:
    token, transport = extract_access_token(request)
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required.")
    if transport == "cookie" and request.method.upper() not in {"GET", "HEAD", "OPTIONS"}:
        validate_csrf(request)
    claims = decode_access_token(token)
    store = get_auth_store()
    user = store.find_user_by_id(claims["sub"])
    if not user or user.get("disabled") or not store.session_is_active(claims["sid"], claims["sub"]):
        raise HTTPException(status_code=401, detail="Authentication required.")
    request.state.auth_transport = transport
    request.state.auth_claims = claims
    return user


def require_authenticated_user(request: Request) -> dict:
    """Reusable FastAPI dependency for every user-scoped endpoint."""
    try:
        return current_user_from_request(request)
    except AuthStoreUnavailable as exc:
        raise HTTPException(status_code=503, detail="Authentication service is unavailable.") from exc


def optional_authenticated_user(request: Request) -> dict | None:
    """Return a verified user when present without breaking public detection."""
    try:
        return current_user_from_request(request)
    except (HTTPException, AuthStoreUnavailable):
        return None
