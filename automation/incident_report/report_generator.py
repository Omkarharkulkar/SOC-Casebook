def _get_text(data, key, default="Not provided"):
    value = data.get(key)
    if value is None or not str(value).strip():
        return default
    return str(value).strip()


def _get_list(data, key):
    value = data.get(key, [])

    if value is None:
        return []

    if not isinstance(value, list):
        raise ValueError(f"{key} must be a list")

    if not all(isinstance(item, str) for item in value):
        raise ValueError(f"All items in {key} must be strings")

    return [item.strip() for item in value if item.strip()]


def _format_section(title, items):
    lines = [f"## {title}", ""]

    if items:
        lines.extend(f"- {item}" for item in items)
    else:
        lines.append("- Not provided")

    return "\n".join(lines)


def generate_report(case_data):
    if not isinstance(case_data, dict):
        raise ValueError("Case data must be a dictionary")

    affected_assets = _get_list(case_data, "affected_assets")
    timeline = _get_list(case_data, "timeline")
    evidence = _get_list(case_data, "evidence")
    findings = _get_list(case_data, "findings")
    next_steps = _get_list(case_data, "recommended_next_steps")
    limitations = _get_list(case_data, "limitations")

    sections = [
        f"# Incident Report — {_get_text(case_data, 'case_id')}",
        "",
        "## Case Overview",
        "",
        f"- **Title:** {_get_text(case_data, 'title')}",
        f"- **Severity:** {_get_text(case_data, 'severity', 'Not assessed')}",
        f"- **Status:** {_get_text(case_data, 'status', 'Under investigation')}",
        "",
        "## Executive Summary",
        "",
        _get_text(case_data, "summary"),
        "",
        _format_section("Affected Assets", affected_assets),
        "",
        _format_section("Timeline", timeline),
        "",
        _format_section("Evidence Collected", evidence),
        "",
        _format_section("Investigation Findings", findings),
        "",
        _format_section("Recommended Next Steps", next_steps),
        "",
        "## Analyst Assessment",
        "",
        _get_text(case_data, "analyst_assessment"),
        "",
        _format_section("Limitations and Review Notes", limitations),
        "",
        "---",
        "Report generated from structured investigation data.",
        "Analyst review is required before final incident classification or action.",
        ""
    ]

    return "\n".join(sections)


def export_report(report, output_file):
    if not isinstance(report, str):
        raise ValueError("Report must be a string")

    with open(output_file, "w", encoding="utf-8") as file:
        file.write(report)
