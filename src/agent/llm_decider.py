from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional


def build_llm_prompts(
    scored_candidates: List[Dict[str, Any]],
    default_action: str,
) -> Dict[str, Any]:
    """Build the system/user prompts sent to the model (for logging and demos)."""
    top = scored_candidates[:3]
    system_prompt = (
        "You are a defensive endpoint security agent for Windows telemetry. "
        "Choose exactly one action from: alert, contain, kill. "
        "Prefer contain over kill unless risk is clearly high. "
        "Respond in strict JSON: {\"action\":\"...\",\"rationale\":\"...\"}."
    )
    user_prompt = {
        "default_rule_action": default_action,
        "candidates": top,
        "policy": {
            "kill_requires_high_confidence": True,
            "contain_is_preferred_over_kill": True,
            "alert_if_uncertain": True,
        },
    }
    return {
        "system_prompt": system_prompt,
        "user_prompt": user_prompt,
        "user_prompt_json": json.dumps(user_prompt, indent=2),
    }


def llm_choose_action(
    scored_candidates: List[Dict[str, Any]],
    default_action: str,
    timeout_sec: int = 15,
    include_exchange: bool = False,
) -> Optional[Dict[str, Any]]:
    """
    Ask an LLM to choose an endpoint response action.

    Returns dict with keys:
      - action: alert|contain|kill
      - rationale: short explanation
    Returns None on API/network/parse errors.
    """
    api_key = os.getenv("OPENAI_API_KEY", "").strip()
    if not api_key:
        return None

    model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
    prompts = build_llm_prompts(scored_candidates, default_action)
    system_prompt = prompts["system_prompt"]
    user_prompt = prompts["user_prompt"]

    body = {
        "model": model,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": json.dumps(user_prompt)},
        ],
        "temperature": 0.1,
    }
    data = json.dumps(body).encode("utf-8")

    req = urllib.request.Request(
        "https://api.openai.com/v1/chat/completions",
        data=data,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            raw = resp.read().decode("utf-8")
        payload = json.loads(raw)
        content = payload["choices"][0]["message"]["content"]
        parsed = json.loads(content)
        action = str(parsed.get("action", "")).strip().lower()
        rationale = str(parsed.get("rationale", "")).strip()
        if action not in {"alert", "contain", "kill"}:
            return None
        if not rationale:
            rationale = "LLM decision without explanation."
        result: Dict[str, Any] = {"action": action, "rationale": rationale}
        if include_exchange:
            result["llm_exchange"] = {
                "model": model,
                "request": {
                    "system_prompt": system_prompt,
                    "user_prompt": user_prompt,
                },
                "response_raw": content,
                "response_parsed": parsed,
            }
        return result
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, KeyError, ValueError, json.JSONDecodeError) as exc:
        if include_exchange:
            return {
                "action": default_action,
                "rationale": f"LLM unavailable; using rule action ({type(exc).__name__}).",
                "llm_exchange": {
                    "model": model,
                    "request": prompts,
                    "error": str(exc),
                },
                "fallback": True,
            }
        return None

