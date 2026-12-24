"""MCP stdio entry point. Exactly three tools are registered."""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from .analysis import analyze_site as run_analysis
from .analysis import choose_analysis, find_bugs as run_find_bugs, strategy as run_strategy

mcp = FastMCP("read-only-seo-action")


@mcp.tool()
def analyze_site(
    site_url: str,
    gsc_property: str | None = None,
    date_range: dict[str, Any] | None = None,
    search_console_data: dict[str, Any] | None = None,
    search_console_file: str | None = None,
    owner_rules: dict[str, Any] | list[Any] | None = None,
    max_pages: int = 15,
) -> dict[str, Any]:
    """Analyze public pages and optional caller-supplied Search Console export.

    date_range is {"start":"YYYY-MM-DD","end":"YYYY-MM-DD"} or {"days":28}.
    """
    return run_analysis(
        site_url,
        gsc_property=gsc_property,
        date_range=date_range,
        search_console_data=search_console_data,
        search_console_file=search_console_file,
        owner_rules=owner_rules,
        max_pages=max_pages,
    )


@mcp.tool()
def find_bugs(
    site_url: str | None = None,
    analysis: dict[str, Any] | None = None,
    gsc_property: str | None = None,
    date_range: dict[str, Any] | None = None,
    search_console_data: dict[str, Any] | None = None,
    search_console_file: str | None = None,
    owner_rules: dict[str, Any] | list[Any] | None = None,
    max_pages: int = 15,
) -> dict[str, Any]:
    """Return prioritized defects from a validated analysis or run a fresh one."""
    data, source = choose_analysis(
        site_url,
        analysis,
        gsc_property=gsc_property,
        date_range=date_range,
        search_console_data=search_console_data,
        search_console_file=search_console_file,
        owner_rules=owner_rules,
        max_pages=max_pages,
    )
    bugs, applied = run_find_bugs(data, owner_rules=owner_rules)
    blocked = data.get("site_status") == "blocked"
    return {
        "analysis_source": source,
        "site_status": data.get("site_status"),
        "site_message": (
            "The site could not be reached. This is not a healthy or zero-issue result; only the reachability bug is reported."
            if blocked else None
        ),
        "bugs": bugs,
        "not_checked": {
            "pages_not_checked_safety": sum(
                1 for page in data.get("pages", []) if page.get("fetch_disposition") == "not_checked_safety"
            ),
            "links_not_checked": sum(
                sum((page.get("links_not_checked") or {}).get(k, 0) for k in ("safety", "limit", "unreachable"))
                for page in data.get("pages", [])
            ),
            "note": "Safety refusals and skipped admin, login, preview, or draft targets are reported as not checked, never as site bugs.",
        },
        "unavailable": data.get("unavailable", []),
        "owner_rules_applied": applied,
    }


@mcp.tool()
def strategy(
    site_url: str | None = None,
    analysis: dict[str, Any] | None = None,
    goal: str = "all",
    gsc_property: str | None = None,
    date_range: dict[str, Any] | None = None,
    search_console_data: dict[str, Any] | None = None,
    search_console_file: str | None = None,
    owner_rules: dict[str, Any] | list[Any] | None = None,
    max_pages: int = 15,
    rules_file: str | None = None,
) -> dict[str, Any]:
    """Return evidence-backed recommendations from the reviewed rules file; spread items are drafts and are never posted."""
    if goal not in {"search", "ai_answers", "spread", "all"}:
        raise ValueError("goal must be search, ai_answers, spread, or all")
    data, source = choose_analysis(
        site_url,
        analysis,
        gsc_property=gsc_property,
        date_range=date_range,
        search_console_data=search_console_data,
        search_console_file=search_console_file,
        owner_rules=owner_rules,
        max_pages=max_pages,
    )
    result = run_strategy(data, goal=goal, rules_file=rules_file, owner_rules=owner_rules)
    result["analysis_source"] = source
    return result


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
