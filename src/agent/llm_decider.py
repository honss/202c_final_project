from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional


def llm_choose_action(
    scored_candidates: List[Dict[str, Any]],
    default_action: str,
    timeout_sec: int = 15,
) -> Optional[Dict[str, str]]:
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
        return {"action": action, "rationale": rationale}
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, KeyError, ValueError, json.JSONDecodeError):
        return None

