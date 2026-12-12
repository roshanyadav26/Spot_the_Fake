"""Privacy-minimized, user-scoped security event persistence."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit, urlunsplit

from pymongo.errors import DuplicateKeyError, PyMongoError

from app.services.authentication import AuthStoreUnavailable, _signing_key, get_auth_store
from app.services.url_privacy import sanitize_url_for_analysis


class SecurityEventStoreUnavailable(RuntimeError):
    pass


class InvalidScanReference(ValueError):
    pass


class OutcomeNotEligible(ValueError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _retention_days() -> int:
    try:
        return max(1, min(int(os.getenv("SECURITY_EVENT_RETENTION_DAYS", "180")), 3650))
    except ValueError:
        return 180


def _reference_ttl_seconds() -> int:
    try:
        return max(300, min(int(os.getenv("SECURITY_SCAN_REFERENCE_TTL_SECONDS", str(30 * 86400))), 30 * 86400))
    except ValueError:
        return 30 * 86400


def _safe_hostname(value: str) -> str:
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Invalid analysis URL.")
    hostname = parsed.hostname.rstrip(".").lower()
    try:
        return hostname.encode("idna").decode("ascii")[:253]
    except UnicodeError as exc:
        raise ValueError("Invalid analysis hostname.") from exc


def _safe_activity_url(value: str) -> str:
    """Keep the visited path for the user's history while dropping query and fragment data."""
    sanitized = sanitize_url_for_analysis(value)
    if not sanitized:
        raise ValueError("Invalid analysis URL.")
    parsed = urlsplit(sanitized)
    return urlunsplit((parsed.scheme.lower(), parsed.netloc, parsed.path or "/", "", ""))


def _privacy_fingerprint(url: str) -> str:
    return hmac.new(_signing_key().encode("utf-8"), url.encode("utf-8"), hashlib.sha256).hexdigest()


def _safe_reasons(reasons: list[str] | tuple[str, ...] | None) -> list[str]:
    sanitized: list[str] = []
    for reason in (reasons or [])[:20]:
        if not isinstance(reason, str):
            continue
        value = re.sub(r"https?://[^\s]+", "[website]", reason, flags=re.IGNORECASE)
        value = re.sub(r"([?&][^=\s&#]+)=([^&#\s]*)", r"\1=[redacted]", value)
        value = re.sub(r"\b(?:token|password|secret|session|email|code)\s*[:=]\s*[^\s,;]+", "sensitive value redacted", value, flags=re.IGNORECASE)
        value = " ".join(value.split())[:300]
        if value:
            sanitized.append(value)
    return sanitized


def _risk_level(value: object) -> str:
    return value if value in {"LOW", "MEDIUM", "HIGH", "UNKNOWN"} else "UNKNOWN"


def _scan_snapshot(url: str, result: dict, account_id: str | None, source: str, now: datetime) -> dict:
    parsed = urlsplit(url)
    risk_points = result.get("risk_points")
    probability = result.get("phishing_probability")
    risk_points = int(risk_points) if isinstance(risk_points, (int, float)) and 0 <= risk_points <= 100 else 0
    probability = float(probability) if isinstance(probability, (int, float)) and 0 <= probability <= 1 else 0.0
    return {
        "account_id": account_id,
        "url": _safe_activity_url(url),
        "hostname": _safe_hostname(url),
        "scheme": parsed.scheme.lower(),
        "url_fingerprint": _privacy_fingerprint(url),
        "risk_level": _risk_level(result.get("risk_level")),
        "risk_points": risk_points,
        "phishing_probability": probability,
        "allowed": result.get("allowed") is True,
        "reasons": _safe_reasons(result.get("reasons")),
        "source": source,
        "created_at": now,
        "expires_at": now + timedelta(seconds=_reference_ttl_seconds()),
    }


def _event_document(snapshot: dict, event_type: str, idempotency_key: str, now: datetime) -> dict:
    return {
        "_id": str(uuid.uuid4()),
        "account_id": snapshot["account_id"],
        "timestamp": now,
        "event_type": event_type,
        "url": snapshot["url"],
        "hostname": snapshot["hostname"],
        "scheme": snapshot["scheme"],
        "url_fingerprint": snapshot["url_fingerprint"],
        "risk_level": snapshot["risk_level"],
        "risk_points": snapshot["risk_points"],
        "phishing_probability": snapshot["phishing_probability"],
        "allowed": snapshot["allowed"],
        "source": snapshot["source"],
        "reasons": snapshot["reasons"],
        "idempotency_key": idempotency_key,
        "expires_at": now + timedelta(days=_retention_days()),
    }


class MongoSecurityEventRepository:
    def __init__(self, database):
        self.events = database["security_events"]
        self.scan_references = database["security_scan_references"]

    def ensure_indexes(self) -> None:
        self.events.create_index([("account_id", 1), ("timestamp", -1), ("_id", -1)], name="account_event_timeline")
        self.events.create_index([("account_id", 1), ("risk_level", 1), ("timestamp", -1)], name="account_risk_timeline")
        self.events.create_index([("account_id", 1), ("event_type", 1), ("timestamp", -1)], name="account_type_timeline")
        self.events.create_index([("account_id", 1), ("idempotency_key", 1)], unique=True, name="account_event_idempotency_unique")
        self.events.create_index("expires_at", expireAfterSeconds=0, name="event_retention_ttl")
        self.scan_references.create_index("reference_hash", unique=True, name="scan_reference_unique")
        self.scan_references.create_index("expires_at", expireAfterSeconds=0, name="scan_reference_ttl")
        self.scan_references.create_index([("account_id", 1), ("expires_at", 1)], name="account_scan_reference_expiry")

    def create_scan(self, account_id: str, source: str, url: str, result: dict) -> str:
        try:
            now = _now()
            reference = secrets.token_urlsafe(32)
            reference_hash = hashlib.sha256(reference.encode("ascii")).hexdigest()
            snapshot = _scan_snapshot(url, result, account_id, source, now)
            reference_doc = {"_id": str(uuid.uuid4()), "reference_hash": reference_hash, **snapshot}
            event = _event_document(snapshot, "scan", f"scan:{reference_hash}", now)
            self.scan_references.insert_one(reference_doc)
            try:
                self.events.insert_one(event)
            except Exception:
                self.scan_references.delete_one({"reference_hash": reference_hash})
                raise
            return reference
        except SecurityEventStoreUnavailable:
            raise
        except DuplicateKeyError as exc:
            raise SecurityEventStoreUnavailable("Could not create a unique scan reference.") from exc
        except (PyMongoError, AuthStoreUnavailable) as exc:
            raise SecurityEventStoreUnavailable("Security event storage is unavailable.") from exc
        except Exception as exc:
            if isinstance(exc, SecurityEventStoreUnavailable):
                raise
            raise SecurityEventStoreUnavailable("Security event storage is unavailable.") from exc

    def record_outcome(self, account_id: str, reference: str, event_type: str, source: str) -> bool:
        reference_hash = hashlib.sha256(reference.encode("ascii")).hexdigest()
        now = _now()
        try:
            scan = self.scan_references.find_one({"reference_hash": reference_hash, "account_id": account_id, "expires_at": {"$gt": now}})
            if not scan:
                raise InvalidScanReference("The scan reference is invalid or expired.")
            if scan.get("source") != "extension" or source != "extension":
                raise InvalidScanReference("Extension outcomes require an extension scan reference.")
            if scan.get("allowed") is not False or scan.get("risk_level") != "HIGH" or scan.get("risk_points", 0) < 6 or scan.get("phishing_probability", 0) < 0.95:
                raise OutcomeNotEligible("The server assessment does not qualify for a warning or block event.")
            event = _event_document(scan, event_type, f"{event_type}:{reference_hash}", now)
            try:
                self.events.insert_one(event)
                return True
            except DuplicateKeyError:
                return False
        except (InvalidScanReference, OutcomeNotEligible):
            raise
        except PyMongoError as exc:
            raise SecurityEventStoreUnavailable("Security event storage is unavailable.") from exc
        except Exception as exc:
            raise SecurityEventStoreUnavailable("Security event storage is unavailable.") from exc

    @staticmethod
    def _query(account_id: str, start: datetime | None, end: datetime | None, risk_level: str | None, event_type: str | None, now: datetime) -> dict:
        query: dict = {"account_id": account_id, "expires_at": {"$gt": now}}
        timestamp: dict = {}
        if start:
            timestamp["$gte"] = start
        if end:
            timestamp["$lte"] = end
        if timestamp:
            query["timestamp"] = timestamp
        if risk_level:
            query["risk_level"] = risk_level
        if event_type:
            query["event_type"] = event_type
        return query

    def list_events(self, account_id: str, page: int, page_size: int, start: datetime | None = None, end: datetime | None = None, risk_level: str | None = None, event_type: str | None = None) -> dict:
        try:
            query = self._query(account_id, start, end, risk_level, event_type, _now())
            total = self.events.count_documents(query)
            cursor = self.events.find(query, {"account_id": 0, "idempotency_key": 0, "expires_at": 0}).sort([("timestamp", -1), ("_id", -1)]).skip((page - 1) * page_size).limit(page_size)
            return {"items": list(cursor), "total": total}
        except PyMongoError as exc:
            raise SecurityEventStoreUnavailable("Security event storage is unavailable.") from exc

    def activity(self, account_id: str, start: datetime, end: datetime) -> dict:
        try:
            query = self._query(account_id, start, end, None, None, _now())
            pipeline = [{"$match": query}, {"$facet": {
                "total": [{"$count": "count"}],
                "by_type": [{"$group": {"_id": "$event_type", "count": {"$sum": 1}}}],
                "by_risk": [{"$group": {"_id": "$risk_level", "count": {"$sum": 1}}}],
                "daily": [{"$group": {"_id": {"$dateToString": {"format": "%Y-%m-%d", "date": "$timestamp", "timezone": "UTC"}}, "count": {"$sum": 1}}}, {"$sort": {"_id": 1}}],
                "scan_decisions": [
                    {"$match": {"event_type": "scan"}},
                    {"$group": {
                        "_id": None,
                        "total_scans": {"$sum": 1},
                        "confirmed_threats": {"$sum": {"$cond": [
                            {"$and": [
                                {"$eq": ["$allowed", False]},
                                {"$eq": ["$risk_level", "HIGH"]},
                                {"$gte": ["$phishing_probability", 0.95]},
                            ]}, 1, 0,
                        ]}},
                        "allowed_urls": {"$sum": {"$cond": [{"$eq": ["$allowed", True]}, 1, 0]}},
                    }},
                ],
            }}]
            result = self.events.aggregate(pipeline).next()
            by_type = {name: 0 for name in ("scan", "warning", "block")}
            by_risk = {name: 0 for name in ("LOW", "MEDIUM", "HIGH", "UNKNOWN")}
            by_type.update({row["_id"]: row["count"] for row in result["by_type"]})
            by_risk.update({row["_id"]: row["count"] for row in result["by_risk"]})
            scans = result["scan_decisions"][0] if result["scan_decisions"] else {}
            return {
                "total_events": (result["total"][0]["count"] if result["total"] else 0),
                "total_scans": scans.get("total_scans", 0),
                "confirmed_threats": scans.get("confirmed_threats", 0),
                "warnings": by_type["warning"],
                "allowed_urls": scans.get("allowed_urls", 0),
                "blocked_urls": by_type["block"],
                "by_type": by_type,
                "by_risk": by_risk,
                "daily": [{"date": row["_id"], "count": row["count"]} for row in result["daily"]],
            }
        except PyMongoError as exc:
            raise SecurityEventStoreUnavailable("Security event storage is unavailable.") from exc

    def clear_user(self, account_id: str) -> dict:
        try:
            deleted_events = self.events.delete_many({"account_id": account_id}).deleted_count
            deleted_references = self.scan_references.delete_many({"account_id": account_id}).deleted_count
            return {"deleted_events": deleted_events, "deleted_scan_references": deleted_references}
        except PyMongoError as exc:
            raise SecurityEventStoreUnavailable("Security event storage is unavailable.") from exc


_repository: MongoSecurityEventRepository | None = None


def get_security_event_repository() -> MongoSecurityEventRepository:
    global _repository
    if _repository is not None:
        return _repository
    try:
        store = get_auth_store()
        repository = MongoSecurityEventRepository(store.db)
        repository.ensure_indexes()
        _repository = repository
        return repository
    except Exception as exc:
        if isinstance(exc, SecurityEventStoreUnavailable):
            raise
        raise SecurityEventStoreUnavailable("Security event storage is unavailable.") from exc


def reset_security_event_repository_for_tests() -> None:
    global _repository
    _repository = None
