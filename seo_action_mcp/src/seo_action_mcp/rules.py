"""Generic, data-driven strategy rule evaluation.

All strategy content (conditions, wording, sources, ordering stages, guardrails)
lives in a JSON rules document; this module only validates and evaluates it.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

GOALS = {"search", "ai_answers", "spread"}
CATEGORIES = {"bug", "search_action", "refresh", "ai_access", "ai_content", "off_site", "spread"}
EVIDENCE_STRENGTHS = {"official", "court_or_leak", "independent_study", "vendor_or_practitioner", "inference"}
PRIORITIES = {"now", "next", "optional"}
RULE_STATUSES = {"draft", "reviewed"}
OUTPUT_FIELDS = (
    "page_or_query", "goal", "algorithm", "category", "evidence", "source", "source_date",
    "evidence_strength", "priority", "verify_check", "caveat", "rule_id",
)
# Text fields that are screened by guardrails and owner rules.
SCREENED_FIELDS = ("recommendation", "draft_angle", "format", "verify_check")
WORDING_FIELDS = ("recommendation", "draft_angle", "format", "verify_check", "caveat")

# Safety floor that alternate rules files cannot remove (Section 6 "must never").
SAFETY_FLOOR = {
    "id": "safety-floor",
    "section": "6",
    "description": "Built-in floor: never recommend crawler/firewall/bot-protection changes, challenge modes, user-agent blocks, blocking AI search crawlers, a training-crawler policy, hidden text for AI, fake data, or listing private paths.",
    "forbidden_phrases": [
        "block ai search crawlers", "blocking ai search crawlers", "disallow oai-searchbot",
        "disallow claude-searchbot", "disallow perplexitybot", "disallow bingbot", "disallow googlebot",
        "challenge mode", "attack challenge mode", "under attack mode", "ai bots ruleset",
        "user-agent block", "user agent block", "block by user-agent", "block by user agent",
        "change robots.txt", "edit robots.txt", "update robots.txt", "change the firewall", "change firewall",
        "change bot protection", "enable bot protection", "block gptbot", "allow gptbot", "block claudebot",
        "allow claudebot", "block google-extended", "allow google-extended",
        "hidden text aimed at ai", "hidden instructions", "fake data", "fabricated statistics",
        "llms.txt as a ranking", "add admin paths", "list admin paths", "list preview paths",
        "add preview paths",
    ],
}


def default_rules_path() -> Path:
    package_rules = Path(__file__).resolve().parent / "data" / "strategy_rules.json"
    source_rules = Path(__file__).resolve().parents[2] / "data" / "strategy_rules.json"
    return package_rules if package_rules.is_file() else source_rules


def validate_ruleset(data: Any) -> dict:
    if not isinstance(data, dict):
        raise ValueError("strategy rules must be a JSON object")
    problems: list[str] = []
    if data.get("status") not in RULE_STATUSES:
        problems.append("status must be 'draft' or 'reviewed'")
    if not isinstance(data.get("version"), str):
        problems.append("version must be a string")
    if data.get("status") == "reviewed" and not (data.get("reviewed_by") and data.get("reviewed_date")):
        problems.append("reviewed rules need reviewed_by and reviewed_date")
    rules = data.get("rules")
    if not isinstance(rules, list):
        raise ValueError("strategy rules need a rules array; " + "; ".join(problems))
    stages = data.get("ordering_stages", [])
    if not isinstance(stages, list):
        problems.append("ordering_stages must be a list")
        stages = []
    stage_numbers = {stage.get("stage") for stage in stages if isinstance(stage, dict)}
    seen: set[str] = set()
    for index, rule in enumerate(rules):
        label = f"rules[{index}]"
        if not isinstance(rule, dict):
            problems.append(f"{label} must be an object")
            continue
        rule_id = rule.get("id")
        if not isinstance(rule_id, str) or not rule_id:
            problems.append(f"{label}.id is required")
        elif rule_id in seen:
            problems.append(f"duplicate rule id {rule_id}")
        seen.add(rule_id)
        checks = (
            ("goal", GOALS), ("category", CATEGORIES), ("evidence_strength", EVIDENCE_STRENGTHS),
            ("priority", PRIORITIES),
        )
        for field, allowed in checks:
            if rule.get(field) not in allowed:
                problems.append(f"{rule_id or label}.{field} must be one of {sorted(allowed)}")
        for field in ("algorithm", "recommendation_template", "verify_check", "caveat"):
            if not rule.get(field):
                problems.append(f"{rule_id or label}.{field} is required")
        if "source" not in rule or "source_date" not in rule:
            problems.append(f"{rule_id or label} needs source and source_date (use null with source_date_note when unknown)")
        elif rule.get("source_date") is None and not rule.get("source_date_note"):
            problems.append(f"{rule_id or label}.source_date is null without source_date_note")
        if stage_numbers and rule.get("ordering_stage") not in stage_numbers:
            problems.append(f"{rule_id or label}.ordering_stage is not declared in ordering_stages")
    if problems:
        raise ValueError("invalid strategy rules: " + "; ".join(problems[:20]))
    return data


def load_rules(path: str | None = None, *, reader=None) -> dict:
    candidate = path or os.environ.get("SEO_ACTION_RULES_FILE")
    if candidate:
        if reader is None:
            raise ValueError("alternate rules files need a restricted reader")
        data = reader(candidate)
    else:
        data = json.loads(default_rules_path().read_text(encoding="utf-8"))
    return validate_ruleset(data)


def get_path(obj: Any, path: str) -> Any:
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
    return cur


def condition(context: dict, cond: dict) -> bool:
    value = get_path(context, cond.get("path", ""))
    op, expected = cond.get("op"), cond.get("value")
    numeric = isinstance(value, (int, float)) and not isinstance(value, bool)
    if op == "exists":
        return value is not None
    if op == "missing":
        return value is None
    if op == "eq":
        return value == expected
    if op == "neq":
        return value != expected
    if op == "in":
        return isinstance(expected, list) and value in expected
    if op == "gt":
        return numeric and value > expected
    if op == "gte":
        return numeric and value >= expected
    if op == "lt":
        return numeric and value < expected
    if op == "lte":
        return numeric and value <= expected
    if op == "contains":
        return isinstance(value, (str, list)) and expected in value
    if op == "any":
        return bool(value)
    if op == "none":
        return not value
    return False


def _render_value(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return f"{value:.4g}"
    if isinstance(value, list):
        return "; ".join(_render_value(item) for item in value) or "none"
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True, ensure_ascii=False)
    return str(value)


def render(template: Any, context: dict) -> str:
    """Substitute {name} or {dotted.path}; unknown names render as 'unavailable'."""
    if template is None:
        return ""

    def replace(match: re.Match) -> str:
        key = match.group(1)
        if key in context:
            return _render_value(context[key])
        value = get_path(context, key)
        return "unavailable" if value is None else _render_value(value)

    return re.sub(r"\{([A-Za-z0-9_.]+)\}", replace, str(template))


def owner_rule_parts(owner_rules: Any) -> tuple[list, list]:
    if isinstance(owner_rules, list):
        return owner_rules, []
    if not isinstance(owner_rules, dict):
        return [], []
    blocked = owner_rules.get("do_not_recommend", [])
    wording = owner_rules.get("wording", [])
    return (blocked if isinstance(blocked, list) else []), (wording if isinstance(wording, list) else [])


def apply_owner_rules(
    item: dict, rule_ids: set[str], owner_rules: Any, applied: list, *,
    text_fields=SCREENED_FIELDS, wording_fields=WORDING_FIELDS,
) -> dict | None:
    """Return the possibly-changed item, or None if an owner rule removed it."""
    do_not, wording = owner_rule_parts(owner_rules)
    rule_id = item.get("rule_id") or item.get("id")
    target = item.get("page_or_query", item.get("page"))
    for restriction in do_not:
        if isinstance(restriction, dict):
            blocked_id, phrase = restriction.get("rule_id"), restriction.get("phrase")
        elif isinstance(restriction, str) and restriction in rule_ids:
            blocked_id, phrase = restriction, None
        else:
            blocked_id, phrase = None, restriction
        if blocked_id and blocked_id == rule_id:
            applied.append({"owner_rule": f"do_not_recommend rule_id: {blocked_id}", "rule_id": rule_id, "page_or_query": target, "action": "removed"})
            return None
        if isinstance(phrase, str) and phrase.strip():
            for field in text_fields:
                if phrase.casefold() in str(item.get(field) or "").casefold():
                    applied.append({"owner_rule": f"do_not_recommend phrase: {phrase}", "rule_id": rule_id, "page_or_query": target, "field": field, "action": "removed"})
                    return None
    for entry in wording:
        if not isinstance(entry, dict):
            continue
        avoid, prefer = entry.get("avoid"), entry.get("prefer")
        if not isinstance(avoid, str) or not avoid or not isinstance(prefer, str):
            continue
        for field in wording_fields:
            value = item.get(field)
            if not isinstance(value, str):
                continue
            changed, count = re.subn(re.escape(avoid), lambda _m: prefer, value, flags=re.IGNORECASE)
            if count:
                item[field] = changed
                applied.append({"owner_rule": f"wording: avoid '{avoid}' -> prefer '{prefer}'", "rule_id": rule_id, "page_or_query": target, "field": field, "action": "changed"})
    return item


def guardrails(ruleset: dict) -> list[dict]:
    configured = [g for g in ruleset.get("guardrails", []) if isinstance(g, dict)]
    return [*configured, SAFETY_FLOOR]


def guardrail_violation(item: dict, rails: list[dict], fields=SCREENED_FIELDS) -> tuple[str, str] | None:
    for rail in rails:
        for phrase in rail.get("forbidden_phrases", []):
            if not isinstance(phrase, str) or not phrase:
                continue
            for field in fields:
                if phrase.casefold() in str(item.get(field) or "").casefold():
                    return rail.get("id", "guardrail"), phrase
    return None


def _impressions(item: Any) -> float | None:
    value = item.get("impressions") if isinstance(item, dict) else None
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def evaluate(analysis: dict, ruleset: dict, goal: str, owner_rules: Any) -> dict:
    stages = {s["stage"]: s.get("name") for s in ruleset.get("ordering_stages", []) if isinstance(s, dict)}
    rails = guardrails(ruleset)
    rule_ids = {rule["id"] for rule in ruleset["rules"]}
    recs, suppressed, owner_applied = [], [], []
    base = {
        **analysis,
        "site": analysis.get("site", ""),
        "generative_ai_status": get_path(analysis, "search_console.generative_ai.status") or "unavailable",
    }
    for rule in ruleset["rules"]:
        if goal != "all" and rule.get("goal") != goal:
            continue
        if "for_each" in rule:
            values = get_path(analysis, rule["for_each"])
            rows = values if isinstance(values, list) else ([values] if isinstance(values, dict) else [])
        else:
            rows = [None]
        for value in rows:
            fields = value if isinstance(value, dict) else {}
            context = {**base, "item": value, **fields}
            if not all(condition(context, c) for c in rule.get("when", []) if isinstance(c, dict)):
                continue
            item = {
                "page_or_query": render(rule.get("page_or_query_template"), context) or None,
                "goal": rule["goal"],
                "algorithm": rule["algorithm"],
                "category": rule["category"],
                "evidence": render(rule.get("evidence_template"), context) if rule.get("evidence_template") else "none",
                "source": rule.get("source"),
                "source_date": rule.get("source_date"),
                "evidence_strength": rule["evidence_strength"],
                "priority": rule["priority"],
                "verify_check": render(rule.get("verify_check"), context),
                "caveat": render(rule.get("caveat"), context),
                "rule_id": rule["id"],
                "recommendation": render(rule.get("recommendation_template"), context),
                "ordering_stage": rule.get("ordering_stage"),
                "ordering_stage_name": stages.get(rule.get("ordering_stage")),
            }
            if rule.get("source_date") is None:
                item["source_date_note"] = rule.get("source_date_note")
            if isinstance(rule.get("additional_sources"), list):
                item["additional_sources"] = rule["additional_sources"]
            if rule.get("heuristic"):
                item["heuristic"] = True
            if rule["goal"] == "spread":
                item.update({
                    "draft": True,
                    "never_post": True,
                    "draft_angle": render(rule.get("draft_angle_template"), context) or None,
                    "format": render(rule.get("format_template"), context) or None,
                })
            item = apply_owner_rules(item, rule_ids, owner_rules, owner_applied)
            if item is None:
                continue
            violation = guardrail_violation(item, rails)
            if violation:
                suppressed.append({"rule_id": rule["id"], "page_or_query": item["page_or_query"], "guardrail": violation[0], "matched": violation[1]})
                continue
            item["_impressions"] = _impressions(value)
            recs.append(item)

    def key(item):
        impressions = item["_impressions"]
        return (
            item["ordering_stage"] if isinstance(item["ordering_stage"], int) else 99,
            0 if impressions is not None else 1,
            -(impressions or 0),
            item["rule_id"],
            str(item["page_or_query"]),
        )

    recs.sort(key=key)
    for item in recs:
        item.pop("_impressions", None)
    return {"recommendations": recs, "guardrail_suppressed": suppressed, "owner_rules_applied": owner_applied}
