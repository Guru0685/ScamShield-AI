"""
Groq-powered Agentic Scam Investigation Engine for ScamShield AI.
Combines ML predictions, rule heuristics, VirusTotal reputation, and
Hindsight memory recall/reflection with deterministic fallback when offline.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any

from dotenv import load_dotenv

load_dotenv()

try:
    from groq import Groq
except ImportError:  # pragma: no cover - optional at import if not installed
    Groq = None


DEFAULT_GROQ_MODEL = "openai/gpt-oss-120b"
SUPPORTED_GROQ_MODELS = ("openai/gpt-oss-120b", "qwen/qwen3-32b")


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    cleaned = (raw_text or "").strip()
    # Strip <think>...</think> blocks emitted by reasoning models like qwen3-32b
    cleaned = re.sub(r"<think>.*?</think>", "", cleaned, flags=re.DOTALL).strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
        if match:
            return json.loads(match.group(0))
        raise


def _risk_level_from_score(score: float) -> str:
    if score >= 60:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def _build_memory_citations(memories: list[dict[str, Any]]) -> list[dict[str, Any]]:
    citations: list[dict[str, Any]] = []
    for mem in memories[:4]:
        snippet = (mem.get("correction_note") or mem.get("text") or "").strip()
        snippet = re.sub(r"\s+", " ", snippet)[:220]
        fb = str(mem.get("user_feedback") or "").lower()
        shared = mem.get("shared_entities") or []
        if fb in {"safe", "false_positive", "legitimate", "ham"}:
            impact = "Matched prior user safe/false-positive correction"
        elif fb in {"scam", "confirmed_scam", "spam"}:
            impact = "Matched prior confirmed scam episode"
        elif shared:
            impact = f"Matched recurring indicator(s): {', '.join(shared)}"
        else:
            impact = "Matched similar historical scam/message pattern"
        citations.append(
            {
                "memory_id": str(mem.get("id", "mem")),
                "type": str(mem.get("type", "experience")),
                "relevance_score": mem.get("relevance_score", 0.0),
                "shared_entities": shared,
                "impact": impact,
                "summary": snippet,
            }
        )
    return citations


def _fallback_investigate(
    content: str,
    content_type: str,
    ml_result: dict[str, Any] | None,
    risk_result: dict[str, Any] | None,
    url_result: dict[str, Any] | None,
    virustotal_result: dict[str, Any] | None,
    extracted_indicators: list[dict[str, Any]],
    recalled_context: dict[str, Any] | None,
    use_memory: bool,
    fallback_reason: str,
) -> dict[str, Any]:
    base_score = 0.0
    findings: list[str] = []
    reasons: list[str] = []

    if risk_result:
        base_score = float(risk_result.get("risk_score", 0))
        findings.extend(risk_result.get("findings") or [])
    elif url_result:
        base_score = float(url_result.get("risk_score", 0))
        findings.extend(url_result.get("findings") or [])

    ml_pred = str((ml_result or {}).get("prediction") or "").lower()
    ml_conf = float((ml_result or {}).get("confidence") or 0.5)
    if ml_pred == "spam":
        reasons.append(f"ML classifier predicted SPAM ({ml_conf * 100:.0f}% confidence).")
    elif ml_pred == "ham":
        reasons.append(f"ML classifier predicted HAM ({ml_conf * 100:.0f}% confidence).")

    if virustotal_result and virustotal_result.get("success"):
        mal = int(virustotal_result.get("malicious", 0))
        susp = int(virustotal_result.get("suspicious", 0))
        if mal > 0:
            base_score = max(base_score, min(100.0, 65.0 + mal * 5.0))
            reasons.append(f"VirusTotal reported {mal} malicious engine detections.")
        elif susp > 0:
            base_score = max(base_score, 45.0)
            reasons.append(f"VirusTotal reported {susp} suspicious engine detections.")

    memories = (recalled_context or {}).get("memories") or [] if use_memory else []
    citations = _build_memory_citations(memories) if memories else []
    adjusted_score = base_score
    scam_category = findings[0] if findings else f"{content_type}_check"
    confidence = round(max(0.5, min(0.95, ml_conf if ml_result else 0.7)), 2)

    if use_memory and memories:
        safe_hits = []
        scam_hits = []
        for mem in memories:
            fb = str(mem.get("user_feedback") or "").lower()
            verdict_mem = str(mem.get("verdict") or "").upper()
            rel = float(mem.get("relevance_score") or 0.0)
            shared = mem.get("shared_entities") or []
            if rel < 0.25 and not shared:
                continue
            if fb in {"safe", "false_positive", "legitimate", "ham"} or verdict_mem == "SAFE":
                safe_hits.append(mem)
            elif fb in {"scam", "confirmed_scam", "spam"} or verdict_mem in {"SCAM", "SUSPICIOUS"}:
                scam_hits.append(mem)

        # Prefer scam match if shared malicious entity exists; otherwise honor verified safe correction
        has_scam_shared = any(m.get("shared_entities") for m in scam_hits)
        has_safe_shared = any(m.get("shared_entities") for m in safe_hits)

        if safe_hits and not has_scam_shared and (has_safe_shared or float(safe_hits[0].get("relevance_score") or 0) >= 0.35):
            adjusted_score = min(base_score, 12.0)
            confidence = max(confidence, 0.91)
            scam_category = "verified_safe_allowlisted"
            lesson = safe_hits[0].get("correction_note") or "Prior user feedback marked this pattern safe."
            reasons.append(f"Hindsight Memory override: recalled verified safe lesson — {lesson}")
        elif scam_hits:
            boost = 35.0 if has_scam_shared else 25.0
            adjusted_score = max(base_score, min(98.0, max(78.0, base_score + boost)))
            confidence = max(confidence, 0.93 if has_scam_shared else 0.86)
            scam_category = "linked_scam_campaign" if has_scam_shared else "recalled_scam_pattern"
            shared_names = sorted(
                {e for m in scam_hits for e in (m.get("shared_entities") or [])}
            )
            if shared_names:
                reasons.append(
                    f"Hindsight Memory alert: shares indicator(s) [{', '.join(shared_names)}] "
                    "with previously reported scam campaigns."
                )
            else:
                reasons.append(
                    "Hindsight Memory alert: strongly matches previously retained scam episodes."
                )
    elif not use_memory:
        reasons.append("Stateless baseline evaluation (Hindsight memory disabled).")

    adjusted_score = round(max(0.0, min(100.0, adjusted_score)), 1)
    risk_level = _risk_level_from_score(adjusted_score)
    if adjusted_score >= 60:
        verdict = "SCAM"
    elif adjusted_score >= 25:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    recommended_actions = list((risk_result or {}).get("recommendations") or [])
    if verdict == "SCAM" and not any("report" in r.lower() for r in recommended_actions):
        recommended_actions.append(
            "Do not click links, approve UPI collect requests, or share OTPs; report via cybercrime.gov.in / 1930."
        )
    elif verdict == "SAFE":
        recommended_actions = [
            "Matches verified safe context or low-risk signals; still double-check sender authenticity if unsure."
        ]
    elif not recommended_actions:
        recommended_actions = [
            "Verify sender identity through official channels before taking action."
        ]

    if not reasons:
        reasons.append("Evaluated using local ML and heuristic signals.")

    return {
        "verdict": verdict,
        "risk_score": adjusted_score,
        "risk_level": risk_level,
        "confidence": confidence,
        "scam_category": scam_category,
        "reasoning": " ".join(reasons),
        "recommended_actions": recommended_actions,
        "memory_citations": citations,
        "agent_mode": "heuristic_fallback",
        "model": None,
        "fallback_reason": fallback_reason,
        "memory_used": use_memory,
    }


def investigate_with_agent(
    content: str,
    content_type: str,
    ml_result: dict[str, Any] | None = None,
    risk_result: dict[str, Any] | None = None,
    url_result: dict[str, Any] | None = None,
    virustotal_result: dict[str, Any] | None = None,
    extracted_indicators: list[dict[str, Any]] | None = None,
    recalled_context: dict[str, Any] | None = None,
    use_memory: bool = True,
) -> dict[str, Any]:
    """
    Run the Groq scam investigation agent combining ML, heuristics, VirusTotal,
    and Hindsight memory recall; falls back cleanly to heuristic synthesis.
    """
    indicators = extracted_indicators or []
    memories = (recalled_context or {}).get("memories") or [] if use_memory else []
    api_key = os.getenv("GROQ_API_KEY", "").strip()
    model_name = os.getenv("GROQ_MODEL", DEFAULT_GROQ_MODEL).strip() or DEFAULT_GROQ_MODEL

    if Groq is None:
        return _fallback_investigate(
            content,
            content_type,
            ml_result,
            risk_result,
            url_result,
            virustotal_result,
            indicators,
            recalled_context,
            use_memory,
            fallback_reason="groq SDK is not installed",
        )

    if not api_key:
        return _fallback_investigate(
            content,
            content_type,
            ml_result,
            risk_result,
            url_result,
            virustotal_result,
            indicators,
            recalled_context,
            use_memory,
            fallback_reason="GROQ_API_KEY not configured",
        )

    system_prompt = (
        "You are ScamShield AI's Senior Fraud & Cyber Threat Investigation Agent. "
        "Synthesize ML classification, heuristic risk rules, VirusTotal reputation, extracted indicators, "
        "and—when provided—recalled Hindsight long-term memories (past scam campaigns & user feedback corrections). "
        "If recalled memories contain a verified USER FEEDBACK safe/false-positive correction for the exact sender/domain/template "
        "and there are no conflicting confirmed scam indicators sharing the same entity, respect that learned lesson, classify as SAFE "
        "(risk_score <= 12, risk_level 'low'), and cite the memory. "
        "If recalled memories show a recurring scam UPI ID, phone, domain, or campaign template, elevate the verdict to SCAM "
        "(risk_score >= 92, risk_level 'high' when confirmed scam entities match) and cite the memory. "
        "Respond strictly with valid JSON matching keys: "
        "verdict ('SCAM'|'SUSPICIOUS'|'SAFE'), risk_score (0-100 number), risk_level ('high'|'medium'|'low'), "
        "confidence (0.0-1.0 float), scam_category (short snake_case string), reasoning (clear 2-4 sentence explanation), "
        "recommended_actions (list of strings), cited_memory_ids (list of memory ids used)."
    )

    evidence_payload = {
        "content_type": content_type,
        "content": content[:1500],
        "extracted_indicators": indicators,
        "ml_analysis": ml_result,
        "heuristic_risk": risk_result,
        "url_analysis": url_result,
        "virustotal": virustotal_result,
        "memory_enabled": use_memory,
        "recalled_memories": [
            {
                "id": m.get("id"),
                "type": m.get("type"),
                "relevance_score": m.get("relevance_score"),
                "shared_entities": m.get("shared_entities", []),
                "verdict": m.get("verdict"),
                "user_feedback": m.get("user_feedback"),
                "correction_note": m.get("correction_note"),
                "text": (m.get("text") or "")[:400],
            }
            for m in memories
        ],
    }

    try:
        client = Groq(api_key=api_key, timeout=30.0)
        completion = client.chat.completions.create(
            model=model_name,
            temperature=0.1,
            max_tokens=1200,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": json.dumps(evidence_payload, default=str)},
            ],
        )
        raw_content = completion.choices[0].message.content or "{}"
        parsed = _extract_json_object(raw_content)

        score = round(max(0.0, min(100.0, float(parsed.get("risk_score", 50)))), 1)
        verdict = str(parsed.get("verdict", "SUSPICIOUS")).upper()
        if verdict not in {"SCAM", "SUSPICIOUS", "SAFE"}:
            verdict = "SCAM" if score >= 60 else "SUSPICIOUS" if score >= 25 else "SAFE"

        risk_level = str(parsed.get("risk_level") or _risk_level_from_score(score)).lower()
        if risk_level not in {"high", "medium", "low"}:
            risk_level = _risk_level_from_score(score)

        confidence = round(max(0.0, min(1.0, float(parsed.get("confidence", 0.8)))), 2)

        cited_ids = {str(cid) for cid in (parsed.get("cited_memory_ids") or [])}
        all_citations = _build_memory_citations(memories) if use_memory else []
        if cited_ids and all_citations:
            filtered = [c for c in all_citations if c["memory_id"] in cited_ids]
            citations = filtered or all_citations
        else:
            citations = all_citations

        actions = parsed.get("recommended_actions") or []
        if not isinstance(actions, list):
            actions = [str(actions)]

        return {
            "verdict": verdict,
            "risk_score": score,
            "risk_level": risk_level,
            "confidence": confidence,
            "scam_category": str(parsed.get("scam_category") or f"{content_type}_investigation"),
            "reasoning": str(parsed.get("reasoning") or "Investigation completed."),
            "recommended_actions": [str(a) for a in actions] or [
                "Verify unexpected requests via official channels."
            ],
            "memory_citations": citations,
            "agent_mode": "groq_llm",
            "model": model_name,
            "fallback_reason": None,
            "memory_used": use_memory,
        }
    except Exception as exc:
        return _fallback_investigate(
            content,
            content_type,
            ml_result,
            risk_result,
            url_result,
            virustotal_result,
            indicators,
            recalled_context,
            use_memory,
            fallback_reason=f"Groq call fell back to local synthesis: {exc}",
        )
