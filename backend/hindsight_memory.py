"""
Persistent learning memory wrapper for ScamShield AI using Vectorize Hindsight,
with automatic local SQLite + heuristic fallback for offline or keyless demos.
"""

from __future__ import annotations

import asyncio
import atexit
import inspect
import json
import os
import re
import threading
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from dotenv import load_dotenv

from backend.database import get_connection
from backend.indicator_extractor import extract_indicators

load_dotenv()

try:
    from hindsight_client import Hindsight
except ImportError:  # pragma: no cover - optional at import if not installed
    Hindsight = None


DEFAULT_HINDSIGHT_BASE_URL = "https://api.hindsight.vectorize.io"
DEFAULT_BANK_ID = "scamshield-prod"
BLANK_DEMO_BANK_ID = "scamshield-blank-demo"

_CLIENT_CACHE: dict[tuple[int, str, str | None], Any] = {}
_CLIENT_CACHE_LOCK = threading.Lock()
_HINDSIGHT_LOOP: asyncio.AbstractEventLoop | None = None
_HINDSIGHT_LOOP_THREAD: threading.Thread | None = None


def _ensure_hindsight_loop() -> asyncio.AbstractEventLoop:
    """Return a shared daemon event loop for async Hindsight SDK calls across threads."""
    global _HINDSIGHT_LOOP, _HINDSIGHT_LOOP_THREAD
    with _CLIENT_CACHE_LOCK:
        if _HINDSIGHT_LOOP is None or _HINDSIGHT_LOOP.is_closed():
            loop = asyncio.new_event_loop()
            ready = threading.Event()

            def _runner() -> None:
                asyncio.set_event_loop(loop)
                ready.set()
                loop.run_forever()

            thread = threading.Thread(
                target=_runner,
                name="scamshield-hindsight-loop",
                daemon=True,
            )
            thread.start()
            ready.wait(timeout=5.0)
            _HINDSIGHT_LOOP = loop
            _HINDSIGHT_LOOP_THREAD = thread
        return _HINDSIGHT_LOOP


def _call_hindsight(
    client: Any,
    sync_method: str,
    async_method: str,
    timeout: float = 35.0,
    **kwargs: Any,
) -> Any:
    """
    Invoke async Hindsight methods on the shared background loop when available so one
    cached aiohttp-backed client works safely across FastAPI worker threads. Falls back
    to the synchronous method for mock/test clients.
    """
    async_fn = getattr(client, async_method, None)
    if async_fn is not None and inspect.iscoroutinefunction(async_fn):
        loop = _ensure_hindsight_loop()
        future = asyncio.run_coroutine_threadsafe(async_fn(**kwargs), loop)
        return future.result(timeout=timeout)
    sync_fn = getattr(client, sync_method)
    return sync_fn(**kwargs)


def close_hindsight_clients() -> None:
    """Close all cached Hindsight clients and stop the shared background loop."""
    global _HINDSIGHT_LOOP, _HINDSIGHT_LOOP_THREAD
    with _CLIENT_CACHE_LOCK:
        clients = list(_CLIENT_CACHE.values())
        _CLIENT_CACHE.clear()
        loop = _HINDSIGHT_LOOP
        thread = _HINDSIGHT_LOOP_THREAD

    for client in clients:
        try:
            aclose_fn = getattr(client, "aclose", None)
            if (
                loop is not None
                and not loop.is_closed()
                and aclose_fn is not None
                and inspect.iscoroutinefunction(aclose_fn)
            ):
                asyncio.run_coroutine_threadsafe(aclose_fn(), loop).result(timeout=10.0)
            elif hasattr(client, "close"):
                client.close()
        except Exception:
            pass

    if loop is not None and not loop.is_closed():
        try:
            loop.call_soon_threadsafe(loop.stop)
        except Exception:
            pass
    if thread is not None and thread.is_alive():
        thread.join(timeout=2.0)
    if loop is not None and not loop.is_closed():
        try:
            loop.close()
        except Exception:
            pass

    with _CLIENT_CACHE_LOCK:
        _HINDSIGHT_LOOP = None
        _HINDSIGHT_LOOP_THREAD = None


def reset_hindsight_client_cache() -> None:
    """Reset cached Hindsight clients (intended for test isolation)."""
    close_hindsight_clients()


atexit.register(close_hindsight_clients)


def ensure_memory_tables() -> None:
    """Create local fallback memory and feedback tables if they do not exist."""
    connection = get_connection()
    try:
        cursor = connection.cursor()
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS memory_episodes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                bank_id TEXT NOT NULL,
                submission_id INTEGER,
                content_type TEXT NOT NULL DEFAULT 'sms',
                content TEXT NOT NULL,
                summary TEXT NOT NULL,
                scam_category TEXT,
                verdict TEXT,
                risk_score REAL DEFAULT 0,
                indicators_json TEXT DEFAULT '[]',
                findings_json TEXT DEFAULT '[]',
                user_feedback TEXT,
                correction_note TEXT,
                source TEXT DEFAULT 'analysis',
                synced_to_hindsight INTEGER DEFAULT 0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS feedback_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                bank_id TEXT NOT NULL,
                submission_id INTEGER,
                content TEXT NOT NULL,
                content_type TEXT NOT NULL DEFAULT 'sms',
                user_verdict TEXT NOT NULL,
                correction_note TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        connection.commit()
    finally:
        connection.close()


def sanitize_bank_id(bank_id: str | None) -> str:
    """Normalize bank_id to a safe identifier."""
    raw = (bank_id or os.getenv("HINDSIGHT_BANK_ID") or DEFAULT_BANK_ID).strip()
    cleaned = re.sub(r"[^a-zA-Z0-9_-]", "-", raw)
    return cleaned or DEFAULT_BANK_ID


def _get_hindsight_config() -> tuple[str, str | None, bool]:
    base_url = (
        os.getenv("HINDSIGHT_BASE_URL", DEFAULT_HINDSIGHT_BASE_URL).strip()
        or DEFAULT_HINDSIGHT_BASE_URL
    )
    api_key = os.getenv("HINDSIGHT_API_KEY", "").strip() or None
    is_local_server = base_url.startswith("http://localhost") or base_url.startswith(
        "http://127.0.0.1"
    )
    configured = Hindsight is not None and (bool(api_key) or is_local_server)
    return base_url, api_key, configured


def get_hindsight_client() -> tuple[Any | None, dict[str, Any]]:
    """
    Return a cached Hindsight client if configured; otherwise return (None, status_info).
    """
    base_url, api_key, configured = _get_hindsight_config()
    if Hindsight is None:
        return None, {
            "enabled": False,
            "mode": "local_fallback",
            "reason": "hindsight-client package is not installed",
            "base_url": base_url,
        }
    if not configured:
        return None, {
            "enabled": False,
            "mode": "local_fallback",
            "reason": "HINDSIGHT_API_KEY not set (using local SQLite memory bank)",
            "base_url": base_url,
        }

    cache_key = (id(Hindsight), base_url.rstrip("/"), api_key)
    try:
        with _CLIENT_CACHE_LOCK:
            client = _CLIENT_CACHE.get(cache_key)
            if client is None:
                client = Hindsight(base_url=base_url, api_key=api_key, timeout=30.0)
                _CLIENT_CACHE[cache_key] = client
        return client, {
            "enabled": True,
            "mode": "hindsight_cloud" if api_key else "hindsight_local",
            "reason": None,
            "base_url": base_url,
        }
    except Exception as exc:  # pragma: no cover - defensive
        return None, {
            "enabled": False,
            "mode": "local_fallback",
            "reason": f"Hindsight client init failed: {exc}",
            "base_url": base_url,
        }


def _is_bank_not_found_error(exc: Exception) -> bool:
    status = getattr(exc, "status", None)
    if status == 404:
        return True
    msg = str(exc).lower()
    return "not found" in msg and ("404" in msg or "bank" in msg)


def _extract_feedback_and_verdict(
    metadata: dict[str, Any], tags: list[str]
) -> tuple[str | None, str | None]:
    user_feedback = metadata.get("user_feedback")
    verdict = metadata.get("verdict")
    tags_lower = [str(t).strip().lower() for t in (tags or []) if t]

    if not verdict:
        for tag in tags_lower:
            if tag.startswith("verdict:"):
                parsed_verdict = tag.split(":", 1)[1].strip().upper()
                if parsed_verdict:
                    verdict = parsed_verdict
                    break

    if not user_feedback:
        if any(
            t in {"false_positive", "false_positive_safe", "safe", "legitimate", "ham"}
            for t in tags_lower
        ):
            user_feedback = "false_positive"
        elif any(t in {"confirmed_scam", "scam", "spam"} for t in tags_lower):
            user_feedback = "confirmed_scam"
        elif "user_feedback" in tags_lower and verdict:
            if str(verdict).upper() == "SAFE":
                user_feedback = "false_positive"
            elif str(verdict).upper() in {"SCAM", "SUSPICIOUS"}:
                user_feedback = "confirmed_scam"

    if not verdict and user_feedback:
        fb_lower = str(user_feedback).strip().lower()
        if fb_lower in {"safe", "false_positive", "false_positive_safe", "legitimate", "ham"}:
            verdict = "SAFE"
        elif fb_lower in {"scam", "confirmed_scam", "spam"}:
            verdict = "SCAM"

    return (
        str(user_feedback) if user_feedback else None,
        str(verdict).upper() if verdict else None,
    )


def _compute_shared_entities(
    message: str,
    extracted_entities: list[dict[str, Any]] | None,
    item_entities: list[str] | None,
    response_entities: Any,
    item_text: str,
    item_tags: list[str],
    metadata: dict[str, Any],
) -> list[str]:
    incoming_vals = _extract_entity_values(extracted_entities)
    if not incoming_vals and message:
        incoming_vals = _extract_entity_values(extract_indicators(message))

    recalled_item_entities = [str(e).strip() for e in (item_entities or []) if str(e).strip()]
    response_entity_names: list[str] = []
    if isinstance(response_entities, dict):
        for key, val in response_entities.items():
            canonical = getattr(val, "canonical_name", None)
            if isinstance(val, dict):
                canonical = val.get("canonical_name")
            candidate = canonical or key
            if candidate and str(candidate).strip():
                response_entity_names.append(str(candidate).strip())
    elif isinstance(response_entities, list):
        for val in response_entities:
            if val and str(val).strip():
                response_entity_names.append(str(val).strip())

    recalled_extracted = _extract_entity_values(extract_indicators(item_text))
    recalled_pool = recalled_item_entities + recalled_extracted
    recalled_pool_lower = {e.lower() for e in recalled_pool}

    haystack = " ".join(
        [
            item_text,
            *recalled_item_entities,
            *[str(t) for t in (item_tags or [])],
            str(metadata.get("correction_note") or ""),
            str(metadata.get("scam_category") or ""),
        ]
    ).lower()

    matched: list[str] = []
    seen_lower: set[str] = set()

    def _add(val: str) -> None:
        cleaned = str(val).strip()
        if cleaned and cleaned.lower() not in seen_lower:
            seen_lower.add(cleaned.lower())
            matched.append(cleaned)

    for val in incoming_vals:
        low = val.lower()
        if low in recalled_pool_lower or low in haystack:
            _add(val)

    msg_lower = (message or "").lower()
    for ent in recalled_item_entities + recalled_extracted:
        low = ent.lower()
        if len(low) >= 4 and low in msg_lower:
            _add(ent)

    if matched:
        return matched

    # Fall back to salient entities extracted from the recalled memory so citations/tables
    # remain informative even for semantic-only recalls.
    for ent in recalled_extracted:
        _add(ent)
    if not matched:
        generic_noise = {"user", "scamshield", "scam", "sms", "email", "url", "upi"}
        specific_entities = [e for e in recalled_item_entities if e.lower() not in generic_noise]
        for ent in (specific_entities or recalled_item_entities):
            _add(ent)
    if not matched:
        for ent in response_entity_names:
            _add(ent)
    return matched[:5]


def _tokenize(text: str) -> set[str]:
    return {
        tok
        for tok in re.findall(r"[a-z0-9@._-]{3,}", (text or "").lower())
        if tok not in {"the", "and", "for", "your", "with", "this", "that", "from", "are"}
    }


def _extract_entity_values(extracted_entities: list[dict[str, Any]] | None) -> list[str]:
    values: list[str] = []
    for item in extracted_entities or []:
        for key in ("normalized_value", "display_value", "value"):
            val = item.get(key)
            if val and str(val).strip() not in values:
                values.append(str(val).strip())
    return values


def _build_episode_text(
    analysis_result: dict[str, Any],
    user_feedback: dict[str, Any] | None = None,
) -> tuple[str, str, dict[str, str], list[str]]:
    content = str(analysis_result.get("content") or "").strip()
    content_type = str(analysis_result.get("content_type") or "sms").lower()
    indicators = analysis_result.get("extracted_indicators") or []
    entity_summary = ", ".join(
        f"{item.get('indicator_type', 'entity')}:{item.get('display_value') or item.get('normalized_value')}"
        for item in indicators
    )

    ml = analysis_result.get("ml_analysis") or {}
    risk = analysis_result.get("risk_assessment") or {}
    url_analysis = analysis_result.get("url_analysis") or {}
    agent = analysis_result.get("agent_investigation") or {}

    findings = risk.get("findings") or url_analysis.get("findings") or []
    risk_score = (
        agent.get("risk_score")
        if agent.get("risk_score") is not None
        else risk.get("risk_score", url_analysis.get("risk_score", 0))
    )
    verdict = agent.get("verdict") or (
        "SCAM"
        if str(ml.get("prediction", "")).lower() == "spam" or float(risk_score or 0) >= 60
        else "SUSPICIOUS"
        if float(risk_score or 0) >= 25
        else "SAFE"
    )
    scam_category = analysis_result.get("scam_category") or (
        ", ".join(findings[:3]) if findings else f"{content_type}_analysis"
    )

    lines = [
        f"ScamShield Case ({content_type.upper()}) | Verdict: {verdict} | Risk Score: {risk_score}/100",
        f"Category/Triggers: {scam_category}",
        f"Message: {content[:500]}",
    ]
    if entity_summary:
        lines.append(f"Extracted Indicators: {entity_summary}")
    if findings:
        lines.append(f"Rule/Pattern Findings: {', '.join(str(f) for f in findings)}")
    if agent.get("reasoning"):
        lines.append(f"Agent Reasoning: {agent['reasoning']}")

    tags = ["scamshield", content_type, f"verdict:{str(verdict).lower()}"]
    context_label = f"scamshield_{content_type}_analysis"
    feedback_verdict = None
    correction_note = None

    if user_feedback:
        feedback_verdict = str(user_feedback.get("user_verdict") or "").strip().lower()
        correction_note = str(user_feedback.get("correction_note") or "").strip()
        is_safe = feedback_verdict in {"safe", "false_positive", "legitimate", "ham"}
        label = "FALSE_POSITIVE_SAFE_CORRECTION" if is_safe else "CONFIRMED_SCAM_FEEDBACK"
        lines.append(f"USER FEEDBACK ({label}): User marked this as {feedback_verdict.upper()}.")
        if correction_note:
            lines.append(f"User Lesson: {correction_note}")
        tags.append("user_feedback")
        tags.append("false_positive_safe" if is_safe else "confirmed_scam")
        context_label = f"scamshield_user_feedback_{label.lower()}"

    metadata = {
        "content_type": content_type,
        "verdict": str(verdict),
        "risk_score": str(risk_score),
        "scam_category": str(scam_category)[:120],
    }
    if analysis_result.get("submission_id") is not None:
        metadata["submission_id"] = str(analysis_result["submission_id"])
    if feedback_verdict:
        metadata["user_feedback"] = feedback_verdict
    if correction_note:
        metadata["correction_note"] = correction_note[:200]

    return "\n".join(lines), context_label, metadata, tags


def _store_local_episode(
    bank_id: str,
    analysis_result: dict[str, Any],
    summary: str,
    user_feedback: dict[str, Any] | None,
    synced: bool,
    timestamp: str | None = None,
    dedupe_by_content: bool = False,
) -> tuple[int, bool]:
    ensure_memory_tables()
    risk = analysis_result.get("risk_assessment") or {}
    url_analysis = analysis_result.get("url_analysis") or {}
    agent = analysis_result.get("agent_investigation") or {}
    findings = risk.get("findings") or url_analysis.get("findings") or []
    risk_score = float(
        agent.get("risk_score")
        if agent.get("risk_score") is not None
        else risk.get("risk_score", url_analysis.get("risk_score", 0))
    )

    feedback_verdict = (
        str(user_feedback.get("user_verdict")).strip().lower()
        if user_feedback and user_feedback.get("user_verdict")
        else None
    )
    correction_note = (
        str(user_feedback.get("correction_note")).strip()
        if user_feedback and user_feedback.get("correction_note")
        else None
    )
    verdict = agent.get("verdict") or (
        "SAFE"
        if feedback_verdict in {"safe", "false_positive", "legitimate", "ham"}
        else "SCAM"
        if feedback_verdict in {"scam", "confirmed_scam", "spam"} or risk_score >= 60
        else "SUSPICIOUS"
        if risk_score >= 25
        else "SAFE"
    )
    scam_category = analysis_result.get("scam_category") or (
        ", ".join(str(f) for f in findings[:3]) if findings else "general"
    )
    content_str = str(analysis_result.get("content") or "")

    connection = get_connection()
    try:
        cursor = connection.cursor()
        if dedupe_by_content:
            cursor.execute(
                """
                SELECT id, synced_to_hindsight FROM memory_episodes
                WHERE bank_id = ? AND content = ?
                ORDER BY id DESC
                LIMIT 1
                """,
                (bank_id, content_str),
            )
            existing = cursor.fetchone()
            if existing is not None:
                existing_id = int(existing["id"])
                if synced and not existing["synced_to_hindsight"]:
                    cursor.execute(
                        "UPDATE memory_episodes SET synced_to_hindsight = 1 WHERE id = ?",
                        (existing_id,),
                    )
                    connection.commit()
                return existing_id, False

        if timestamp:
            cursor.execute(
                """
                INSERT INTO memory_episodes (
                    bank_id, submission_id, content_type, content, summary,
                    scam_category, verdict, risk_score, indicators_json,
                    findings_json, user_feedback, correction_note, source,
                    synced_to_hindsight, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    bank_id,
                    analysis_result.get("submission_id"),
                    str(analysis_result.get("content_type") or "sms"),
                    content_str,
                    summary,
                    str(scam_category),
                    str(verdict),
                    risk_score,
                    json.dumps(analysis_result.get("extracted_indicators") or []),
                    json.dumps(findings),
                    feedback_verdict,
                    correction_note,
                    "feedback" if user_feedback else analysis_result.get("source", "analysis"),
                    1 if synced else 0,
                    timestamp,
                ),
            )
        else:
            cursor.execute(
                """
                INSERT INTO memory_episodes (
                    bank_id, submission_id, content_type, content, summary,
                    scam_category, verdict, risk_score, indicators_json,
                    findings_json, user_feedback, correction_note, source,
                    synced_to_hindsight
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    bank_id,
                    analysis_result.get("submission_id"),
                    str(analysis_result.get("content_type") or "sms"),
                    content_str,
                    summary,
                    str(scam_category),
                    str(verdict),
                    risk_score,
                    json.dumps(analysis_result.get("extracted_indicators") or []),
                    json.dumps(findings),
                    feedback_verdict,
                    correction_note,
                    "feedback" if user_feedback else analysis_result.get("source", "analysis"),
                    1 if synced else 0,
                ),
            )
        episode_id = cursor.lastrowid
        if user_feedback:
            cursor.execute(
                """
                INSERT INTO feedback_records (
                    bank_id, submission_id, content, content_type,
                    user_verdict, correction_note
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    bank_id,
                    analysis_result.get("submission_id"),
                    content_str,
                    str(analysis_result.get("content_type") or "sms"),
                    feedback_verdict or "unknown",
                    correction_note,
                ),
            )
        connection.commit()
        return int(episode_id), True
    finally:
        connection.close()


def retain_scam_episode(
    bank_id: str,
    analysis_result: dict[str, Any],
    user_feedback: dict[str, Any] | None = None,
    timestamp: str | None = None,
    document_id: str | None = None,
    dedupe_local: bool = False,
) -> dict[str, Any]:
    """
    Retain an analyzed message or user feedback lesson into Hindsight and local SQLite.
    """
    safe_bank = sanitize_bank_id(bank_id)
    episode_text, context_label, metadata, tags = _build_episode_text(
        analysis_result, user_feedback=user_feedback
    )

    client, status_info = get_hindsight_client()
    synced = False
    hindsight_error = None
    hindsight_response = None

    if client is not None:
        try:
            kwargs: dict[str, Any] = {
                "bank_id": safe_bank,
                "content": episode_text,
                "context": context_label,
                "metadata": metadata,
                "tags": tags,
            }
            if timestamp:
                kwargs["timestamp"] = timestamp
            if document_id:
                kwargs["document_id"] = document_id
            elif analysis_result.get("submission_id") is not None and not user_feedback:
                kwargs["document_id"] = f"submission-{analysis_result['submission_id']}"

            resp = _call_hindsight(client, "retain", "aretain", timeout=45.0, **kwargs)
            synced = bool(getattr(resp, "success", True))
            hindsight_response = {
                "success": synced,
                "items_count": getattr(resp, "items_count", 1),
                "operation_id": getattr(resp, "operation_id", None),
            }
        except Exception as exc:
            hindsight_error = str(exc)

    local_id, inserted_new = _store_local_episode(
        bank_id=safe_bank,
        analysis_result=analysis_result,
        summary=episode_text,
        user_feedback=user_feedback,
        synced=synced,
        timestamp=timestamp,
        dedupe_by_content=dedupe_local,
    )

    return {
        "retained": True,
        "bank_id": safe_bank,
        "local_episode_id": local_id,
        "local_inserted": inserted_new,
        "synced_to_hindsight": synced,
        "mode": status_info["mode"] if synced else "local_fallback",
        "hindsight_error": hindsight_error,
        "hindsight_response": hindsight_response,
    }


def _recall_local_episodes(
    bank_id: str,
    message: str,
    extracted_entities: list[dict[str, Any]] | None = None,
    limit: int = 6,
) -> list[dict[str, Any]]:
    ensure_memory_tables()
    connection = get_connection()
    try:
        cursor = connection.cursor()
        cursor.execute(
            """
            SELECT * FROM memory_episodes
            WHERE bank_id = ?
            ORDER BY id DESC
            LIMIT 100
            """,
            (bank_id,),
        )
        rows = [dict(r) for r in cursor.fetchall()]
    finally:
        connection.close()

    if not rows:
        return []

    query_tokens = _tokenize(message)
    query_entities = {v.lower() for v in _extract_entity_values(extracted_entities)}

    scored: list[tuple[float, dict[str, Any]]] = []
    for row in rows:
        row_tokens = _tokenize(row.get("content", "") + " " + row.get("summary", ""))
        try:
            row_indicators = json.loads(row.get("indicators_json") or "[]")
        except json.JSONDecodeError:
            row_indicators = []
        row_entity_vals = {v.lower() for v in _extract_entity_values(row_indicators)}

        shared_entities = sorted(query_entities & row_entity_vals)
        overlap = len(query_tokens & row_tokens)
        union = len(query_tokens | row_tokens) or 1
        jaccard = overlap / union

        # Boost exact entity matches and user corrections
        entity_boost = min(0.65, 0.45 * len(shared_entities))
        feedback_boost = 0.12 if row.get("user_feedback") else 0.0
        score = round(min(0.99, jaccard * 0.85 + entity_boost + feedback_boost), 3)

        if score >= 0.15 or shared_entities:
            memory_type = (
                "user_correction"
                if row.get("user_feedback")
                else "scam_episode"
            )
            scored.append(
                (
                    score,
                    {
                        "id": f"local-{row['id']}",
                        "text": row.get("summary") or row.get("content"),
                        "type": memory_type,
                        "relevance_score": score,
                        "shared_entities": shared_entities,
                        "verdict": row.get("verdict"),
                        "user_feedback": row.get("user_feedback"),
                        "correction_note": row.get("correction_note"),
                        "created_at": row.get("created_at"),
                        "source": "local_sqlite",
                    },
                )
            )

    scored.sort(key=lambda item: item[0], reverse=True)
    return [item[1] for item in scored[:limit]]


def recall_threat_context(
    bank_id: str,
    message: str,
    extracted_entities: list[dict[str, Any]] | None = None,
    limit: int = 6,
) -> dict[str, Any]:
    """
    Recall relevant past scam episodes, entities, and user corrections from Hindsight
    (with local SQLite fallback/augmentation).
    """
    safe_bank = sanitize_bank_id(bank_id)
    entity_values = _extract_entity_values(extracted_entities)
    query_parts = [
        f"Analyze message for past scam tactics, matching entities, or false-positive user corrections: {message[:400]}"
    ]
    if entity_values:
        query_parts.append(f"Entities: {', '.join(entity_values)}")
    query = "\n".join(query_parts)

    client, status_info = get_hindsight_client()
    hindsight_memories: list[dict[str, Any]] = []
    hindsight_error = None
    mode = status_info["mode"]

    if client is not None:
        try:
            resp = _call_hindsight(
                client,
                "recall",
                "arecall",
                timeout=30.0,
                bank_id=safe_bank,
                query=query,
                budget="mid",
                max_tokens=2048,
                include_entities=True,
            )
            response_entities = getattr(resp, "entities", None)
            for item in getattr(resp, "results", []) or []:
                scores = getattr(item, "scores", None)
                final_score = None
                if scores is not None:
                    for attr in ("final", "reranker", "semantic", "keyword"):
                        val = getattr(scores, attr, None)
                        if val is not None:
                            final_score = val
                            break
                metadata = getattr(item, "metadata", None) or {}
                item_tags = list(getattr(item, "tags", None) or [])
                item_text = str(getattr(item, "text", "") or "")
                item_entities = list(getattr(item, "entities", None) or [])
                user_feedback, verdict = _extract_feedback_and_verdict(metadata, item_tags)
                shared_entities = _compute_shared_entities(
                    message=message,
                    extracted_entities=extracted_entities,
                    item_entities=item_entities,
                    response_entities=response_entities,
                    item_text=item_text,
                    item_tags=item_tags,
                    metadata=metadata,
                )
                hindsight_memories.append(
                    {
                        "id": str(getattr(item, "id", "")),
                        "text": item_text,
                        "type": getattr(item, "type", "experience"),
                        "relevance_score": round(float(final_score), 3)
                        if final_score is not None
                        else 0.85,
                        "shared_entities": shared_entities,
                        "context": getattr(item, "context", None),
                        "metadata": metadata,
                        "tags": item_tags,
                        "verdict": verdict,
                        "user_feedback": user_feedback,
                        "correction_note": metadata.get("correction_note"),
                        "created_at": str(
                            getattr(item, "mentioned_at", None)
                            or getattr(item, "occurred_start", None)
                            or ""
                        ),
                        "source": "hindsight",
                    }
                )
        except Exception as exc:
            if _is_bank_not_found_error(exc):
                hindsight_memories = []
                hindsight_error = None
                mode = status_info["mode"]
            else:
                hindsight_error = str(exc)
                mode = "local_fallback"

    local_memories = _recall_local_episodes(
        safe_bank, message, extracted_entities=extracted_entities, limit=limit
    )

    # Merge Hindsight results with any immediate local matches (deduping by text prefix)
    merged: list[dict[str, Any]] = []
    seen_snippets: set[str] = set()
    for mem in hindsight_memories + local_memories:
        snippet = re.sub(r"\s+", " ", (mem.get("text") or "").strip().lower())[:120]
        if snippet and snippet not in seen_snippets:
            seen_snippets.add(snippet)
            merged.append(mem)
        if len(merged) >= limit:
            break

    return {
        "bank_id": safe_bank,
        "mode": mode if hindsight_memories or (client is not None and not hindsight_error) else "local_fallback",
        "hindsight_enabled": client is not None and hindsight_error is None,
        "hindsight_error": hindsight_error or status_info.get("reason"),
        "query": query,
        "memories": merged,
        "total_recalled": len(merged),
    }


def _synthesize_local_reflection(bank_id: str, query: str) -> dict[str, Any]:
    ensure_memory_tables()
    connection = get_connection()
    try:
        cursor = connection.cursor()
        cursor.execute(
            """
            SELECT * FROM memory_episodes
            WHERE bank_id = ?
            ORDER BY id DESC
            LIMIT 100
            """,
            (bank_id,),
        )
        rows = [dict(r) for r in cursor.fetchall()]
    finally:
        connection.close()

    if not rows:
        return {
            "summary": (
                f"Memory bank '{bank_id}' has no retained episodes yet. "
                "Analyze messages, submit feedback, or seed demo history to build persistent threat intelligence."
            ),
            "episodes_analyzed": 0,
            "top_categories": [],
            "recurring_entities": [],
            "safe_lessons": [],
            "recent_timeline": [],
        }

    category_counts: Counter[str] = Counter()
    entity_counts: Counter[str] = Counter()
    safe_lessons: list[str] = []
    confirmed_scams = 0
    false_positives = 0

    for row in rows:
        verdict = str(row.get("verdict") or "").upper()
        fb = str(row.get("user_feedback") or "").lower()
        if fb in {"safe", "false_positive", "legitimate", "ham"} or verdict == "SAFE":
            false_positives += 1
            if row.get("correction_note"):
                safe_lessons.append(row["correction_note"])
        elif verdict in {"SCAM", "SUSPICIOUS"} or fb in {"scam", "confirmed_scam", "spam"}:
            confirmed_scams += 1

        cat = row.get("scam_category") or "general"
        category_counts[cat] += 1

        try:
            indicators = json.loads(row.get("indicators_json") or "[]")
        except json.JSONDecodeError:
            indicators = []
        for ind in indicators:
            val = ind.get("display_value") or ind.get("normalized_value")
            if val:
                entity_counts[f"{ind.get('indicator_type', 'entity')}: {val}"] += 1

    top_categories = [
        {"category": k, "count": v} for k, v in category_counts.most_common(5)
    ]
    recurring_entities = [
        {"entity": k, "count": v} for k, v in entity_counts.most_common(8)
    ]

    bullet_lines = [
        f"Consolidated Threat Reflection for bank `{bank_id}` ({len(rows)} retained episodes):",
        f"- Threat breakdown: {confirmed_scams} scam/suspicious cases and {false_positives} verified safe/false-positive lessons.",
    ]
    if top_categories:
        cat_str = ", ".join(f"{c['category']} ({c['count']})" for c in top_categories[:3])
        bullet_lines.append(f"- Dominant attack themes: {cat_str}.")
    if recurring_entities:
        ent_str = ", ".join(f"{e['entity']} [{e['count']}x]" for e in recurring_entities[:4])
        bullet_lines.append(f"- Recurring attacker/infrastructure entities: {ent_str}.")
    if safe_lessons:
        bullet_lines.append(
            "- Learned safe-list / false-positive rules: " + "; ".join(safe_lessons[:3])
        )

    return {
        "summary": "\n".join(bullet_lines),
        "episodes_analyzed": len(rows),
        "confirmed_scams": confirmed_scams,
        "safe_lessons_count": false_positives,
        "top_categories": top_categories,
        "recurring_entities": recurring_entities,
        "safe_lessons": safe_lessons[:5],
        "recent_timeline": [
            {
                "id": r["id"],
                "content_type": r["content_type"],
                "verdict": r["verdict"],
                "risk_score": r["risk_score"],
                "scam_category": r["scam_category"],
                "user_feedback": r["user_feedback"],
                "correction_note": r["correction_note"],
                "content_preview": (r["content"] or "")[:140],
                "created_at": r["created_at"],
            }
            for r in rows[:15]
        ],
    }


def reflect_threat_patterns(
    bank_id: str,
    query: str = (
        "Summarize emerging scam campaigns, recurring UPI/phone/domain entities, "
        "evolving social-engineering tactics, and false-positive corrections."
    ),
) -> dict[str, Any]:
    """
    Generate consolidated threat intelligence over retained episodes via Hindsight reflect()
    with local structured fallback.
    """
    safe_bank = sanitize_bank_id(bank_id)
    local_stats = _synthesize_local_reflection(safe_bank, query)

    client, status_info = get_hindsight_client()
    reflection_text = local_stats["summary"]
    based_on_memories: list[str] = []
    hindsight_error = None
    mode = "local_fallback"

    if client is not None:
        try:
            resp = _call_hindsight(
                client,
                "reflect",
                "areflect",
                timeout=45.0,
                bank_id=safe_bank,
                query=query,
                budget="mid",
                include_facts=True,
            )
            text = getattr(resp, "text", None)
            if text:
                reflection_text = text
                mode = status_info["mode"]
            based_on = getattr(resp, "based_on", None)
            if based_on is not None:
                for mem in getattr(based_on, "memories", None) or []:
                    mem_text = getattr(mem, "text", None) or str(mem)
                    based_on_memories.append(mem_text)
        except Exception as exc:
            if _is_bank_not_found_error(exc):
                hindsight_error = None
                mode = status_info["mode"]
            else:
                hindsight_error = str(exc)

    return {
        "bank_id": safe_bank,
        "mode": mode,
        "hindsight_enabled": client is not None and hindsight_error is None,
        "hindsight_error": hindsight_error or status_info.get("reason"),
        "query": query,
        "reflection": reflection_text,
        "based_on": based_on_memories,
        "episodes_analyzed": local_stats["episodes_analyzed"],
        "top_categories": local_stats["top_categories"],
        "recurring_entities": local_stats["recurring_entities"],
        "safe_lessons": local_stats["safe_lessons"],
        "recent_timeline": local_stats["recent_timeline"],
    }


def seed_demo_history(bank_id: str = DEFAULT_BANK_ID) -> dict[str, Any]:
    """
    Populate realistic multi-day Indian scam & false-positive episodes into the memory bank
    so judges can demonstrate multi-week learning immediately (idempotent per bank_id).
    """
    safe_bank = sanitize_bank_id(bank_id)
    now = datetime.now(timezone.utc)

    demo_episodes = [
        {
            "seed_id": "scamshield-seed-01",
            "days_ago": 5,
            "analysis_result": {
                "content_type": "sms",
                "content": (
                    "Dear customer, your cashback of Rs. 4,999 is pending. Open GPay/PhonePe "
                    "and approve collect request to refund.desk@okaxis or call +91 9876501234 immediately."
                ),
                "scam_category": "upi_refund_trap",
                "extracted_indicators": [
                    {
                        "indicator_type": "upi",
                        "display_value": "refund.desk@okaxis",
                        "normalized_value": "refund.desk@okaxis",
                    },
                    {
                        "indicator_type": "phone",
                        "display_value": "+91 9876501234",
                        "normalized_value": "919876501234",
                    },
                ],
                "ml_analysis": {"prediction": "spam", "confidence": 0.94},
                "risk_assessment": {
                    "risk_score": 85,
                    "risk_level": "high",
                    "findings": ["urgency", "payment_request", "upi_collect_trap"],
                },
                "agent_investigation": {
                    "verdict": "SCAM",
                    "risk_score": 90,
                    "reasoning": "Classic UPI collect-request cashback trap demanding immediate approval.",
                },
                "source": "demo_seed",
            },
            "user_feedback": {
                "user_verdict": "confirmed_scam",
                "correction_note": (
                    "Confirmed UPI refund trap: attacker uses refund.desk@okaxis and +91 9876501234 "
                    "to trick victims into approving debit collect requests."
                ),
            },
        },
        {
            "seed_id": "scamshield-seed-02",
            "days_ago": 3,
            "analysis_result": {
                "content_type": "sms",
                "content": (
                    "IndiaPost: Your parcel IN8849201 is held at customs due to incomplete address. "
                    "Update KYC within 12 hours at https://indiapost-kyc-verify.top/track or pay Rs 25 redelivery fee."
                ),
                "scam_category": "fake_courier_kyc",
                "extracted_indicators": [
                    {
                        "indicator_type": "url",
                        "display_value": "https://indiapost-kyc-verify.top/track",
                        "normalized_value": "https://indiapost-kyc-verify.top/track",
                    },
                    {
                        "indicator_type": "domain",
                        "display_value": "indiapost-kyc-verify.top",
                        "normalized_value": "indiapost-kyc-verify.top",
                    },
                ],
                "ml_analysis": {"prediction": "spam", "confidence": 0.91},
                "risk_assessment": {
                    "risk_score": 80,
                    "risk_level": "high",
                    "findings": ["urgency", "credential_request", "payment_request", "suspicious_link"],
                },
                "agent_investigation": {
                    "verdict": "SCAM",
                    "risk_score": 88,
                    "reasoning": "Impersonates India Post with lookalike .top phishing domain.",
                },
                "source": "demo_seed",
            },
            "user_feedback": {
                "user_verdict": "confirmed_scam",
                "correction_note": (
                    "Confirmed fake India Post KYC SMS campaign harvesting card/UPI details via .top domains."
                ),
            },
        },
        {
            "seed_id": "scamshield-seed-03",
            "days_ago": 2,
            "analysis_result": {
                "content_type": "sms",
                "content": (
                    "BlueDart Express: Package #BD4419 delivery paused. Verify pincode & pay Rs.15 "
                    "verification to refund.desk@okaxis via http://bluedart-track-pay.xyz"
                ),
                "scam_category": "evolving_courier_upi_campaign",
                "extracted_indicators": [
                    {
                        "indicator_type": "upi",
                        "display_value": "refund.desk@okaxis",
                        "normalized_value": "refund.desk@okaxis",
                    },
                    {
                        "indicator_type": "url",
                        "display_value": "http://bluedart-track-pay.xyz",
                        "normalized_value": "http://bluedart-track-pay.xyz",
                    },
                    {
                        "indicator_type": "domain",
                        "display_value": "bluedart-track-pay.xyz",
                        "normalized_value": "bluedart-track-pay.xyz",
                    },
                ],
                "ml_analysis": {"prediction": "spam", "confidence": 0.89},
                "risk_assessment": {
                    "risk_score": 78,
                    "risk_level": "high",
                    "findings": ["payment_request", "suspicious_link"],
                },
                "agent_investigation": {
                    "verdict": "SCAM",
                    "risk_score": 92,
                    "reasoning": "Linked to earlier UPI refund scam via shared handle refund.desk@okaxis.",
                },
                "source": "demo_seed",
            },
            "user_feedback": {
                "user_verdict": "confirmed_scam",
                "correction_note": (
                    "Same operator rotated from IndiaPost to BlueDart courier lure while reusing refund.desk@okaxis."
                ),
            },
        },
        {
            "seed_id": "scamshield-seed-04",
            "days_ago": 1,
            "analysis_result": {
                "content_type": "email",
                "content": (
                    "University Exam Cell Reminder: Semester lab and examination fee — pay now via "
                    "official portal https://portal.university.edu/pay before 5 PM or contact examcell@university.edu."
                ),
                "scam_category": "legitimate_university_alert",
                "extracted_indicators": [
                    {
                        "indicator_type": "url",
                        "display_value": "https://portal.university.edu/pay",
                        "normalized_value": "https://portal.university.edu/pay",
                    },
                    {
                        "indicator_type": "domain",
                        "display_value": "portal.university.edu",
                        "normalized_value": "portal.university.edu",
                    },
                    {
                        "indicator_type": "email",
                        "display_value": "examcell@university.edu",
                        "normalized_value": "examcell@university.edu",
                    },
                ],
                "ml_analysis": {"prediction": "ham", "confidence": 0.78},
                "risk_assessment": {
                    "risk_score": 55,
                    "risk_level": "medium",
                    "findings": ["urgency", "payment_request", "suspicious_link"],
                },
                "agent_investigation": {
                    "verdict": "SAFE",
                    "risk_score": 5,
                    "reasoning": "User verified official institutional fee portal portal.university.edu/pay.",
                },
                "source": "demo_seed",
            },
            "user_feedback": {
                "user_verdict": "false_positive",
                "correction_note": (
                    "Actually safe — official university semester and exam fee portal "
                    "(portal.university.edu/pay / examcell@university.edu)."
                ),
            },
        },
    ]

    client, status_info = get_hindsight_client()
    batch_items: list[dict[str, Any]] = []
    prepared: list[tuple[dict[str, Any], str, str]] = []
    for episode in demo_episodes:
        ts = (now - timedelta(days=episode["days_ago"])).isoformat()
        episode_text, context_label, metadata, tags = _build_episode_text(
            episode["analysis_result"], user_feedback=episode["user_feedback"]
        )
        batch_items.append(
            {
                "content": episode_text,
                "context": context_label,
                "metadata": metadata,
                "tags": tags,
                "timestamp": ts,
                "document_id": f"{safe_bank}-{episode['seed_id']}",
            }
        )
        prepared.append((episode, episode_text, ts))

    batch_synced = False
    batch_error = None
    batch_response = None
    if client is not None and (
        hasattr(client, "retain_batch") or hasattr(client, "aretain_batch")
    ):
        try:
            resp = _call_hindsight(
                client,
                "retain_batch",
                "aretain_batch",
                timeout=45.0,
                bank_id=safe_bank,
                items=batch_items,
            )
            batch_synced = bool(getattr(resp, "success", True))
            batch_response = {
                "success": batch_synced,
                "items_count": getattr(resp, "items_count", len(batch_items)),
                "operation_id": getattr(resp, "operation_id", None),
            }
        except Exception as exc:
            batch_error = str(exc)

    results: list[dict[str, Any]] = []
    if batch_synced:
        for episode, episode_text, ts in prepared:
            local_id, inserted_new = _store_local_episode(
                bank_id=safe_bank,
                analysis_result=episode["analysis_result"],
                summary=episode_text,
                user_feedback=episode["user_feedback"],
                synced=True,
                timestamp=ts,
                dedupe_by_content=True,
            )
            results.append(
                {
                    "retained": True,
                    "bank_id": safe_bank,
                    "local_episode_id": local_id,
                    "local_inserted": inserted_new,
                    "synced_to_hindsight": True,
                    "mode": status_info["mode"],
                    "hindsight_error": None,
                    "hindsight_response": batch_response,
                }
            )
    else:
        for episode, _, ts in prepared:
            res = retain_scam_episode(
                bank_id=safe_bank,
                analysis_result=episode["analysis_result"],
                user_feedback=episode["user_feedback"],
                timestamp=ts,
                document_id=f"{safe_bank}-{episode['seed_id']}",
                dedupe_local=True,
            )
            if batch_error and not res.get("hindsight_error"):
                res["hindsight_error"] = batch_error
            results.append(res)

    return {
        "seeded": len(results),
        "newly_inserted": sum(1 for r in results if r.get("local_inserted")),
        "bank_id": safe_bank,
        "hindsight_synced_count": sum(1 for r in results if r.get("synced_to_hindsight")),
        "details": results,
    }
