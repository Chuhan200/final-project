import json
import os


def load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def shorten_list(items, max_items=5):
    if not isinstance(items, list):
        return items
    return items[:max_items]


def build_summary(static_report, dynamic_report):
    manifest = static_report.get("manifest_summary", {})
    runtime_flags = dynamic_report.get("runtime_flags", {})
    behavioral = dynamic_report.get("behavioral_signals", {})

    network_logs = dynamic_report.get("network_logs", [])
    failed_requests = dynamic_report.get("failed_requests", [])
    response_logs = dynamic_report.get("response_logs", [])
    ad_related_requests = dynamic_report.get("ad_related_requests", [])
    ad_related_failed_requests = dynamic_report.get("ad_related_failed_requests", [])
    blocked_by_client_console = dynamic_report.get("blocked_by_client_console", [])

    # Simple host summary
    third_party_hosts = sorted(list(set(
        req.get("host", "")
        for req in network_logs
        if req.get("host", "")
    )))[:10]

    summary = {
        "extension_name": manifest.get("name", "unknown"),
        "extension_version": manifest.get("version", "unknown"),
        "manifest_version": manifest.get("manifest_version"),

        "permissions": manifest.get("permissions", []),
        "host_permissions": manifest.get("host_permissions", []),

        "static_analysis": {
            "detected_api_usage": static_report.get("detected_api_usage", []),
            "derived_usage": static_report.get("derived_usage", []),
            "unused_permissions": static_report.get("unused_permissions", []),
            "missing_declared_permissions": static_report.get("missing_declared_permissions", []),
            "risk_score": static_report.get("risk_score"),
            "risk_level": static_report.get("risk_level"),
            "key_reasons": shorten_list(static_report.get("reasons", []), 4),
            "summary_flags": {
                "has_unused_sensitive_permissions": any(
                    p in {"cookies", "webRequest", "history", "identity", "management"}
                    for p in static_report.get("unused_permissions", [])
                ),
                "has_missing_declared_permissions": len(
                    static_report.get("missing_declared_permissions", [])
                ) > 0
            }
        },

        "dynamic_analysis": {
            "test_url": dynamic_report.get("test_url"),
            "service_worker_present": runtime_flags.get("service_worker_present", False),
            "popup_opened": runtime_flags.get("popup_opened", False),
            "page_changed": runtime_flags.get("page_changed", False),
            "runtime_errors_count": len(runtime_flags.get("runtime_errors", [])),

            "message_activity": behavioral.get("message_like_activity_observed", False),
            "script_execution_activity": behavioral.get("script_execution_like_activity_observed", False),
            "external_requests_observed": behavioral.get("external_requests_observed", False),
            "blocked_request_observed": behavioral.get("blocked_request_observed", False),

            "total_requests_count": len(network_logs),
            "failed_requests_count": len(failed_requests),
            "responses_count": len(response_logs),
            "ad_related_requests_count": len(ad_related_requests),
            "ad_related_failed_requests_count": len(ad_related_failed_requests),
            "blocked_by_client_console_count": len(blocked_by_client_console),

            "sample_hosts": third_party_hosts,
            "popup_result_text": dynamic_report.get("popup_result_text")
        }
    }

    return summary


def build_ai_prompt(summary):
    prompt = f"""
You are a browser extension privacy risk auditor.

You are given a structured summary from:
1. Static analysis of browser extension permissions and source code evidence
2. Dynamic analysis of runtime behavior

Your task is to produce an explainable privacy/security risk assessment.

Please evaluate:
- whether declared permissions are justified by observed code evidence
- whether dynamic behavior supports or contradicts static findings
- whether there are signs of over-privilege
- whether there is evidence of network control, content injection, or suspicious runtime behavior
- whether the observed behavior appears consistent with benign functionality

Return STRICT JSON with this schema:
{{
  "overall_risk_level": "Low | Medium | High",
  "confidence": 0.0,
  "findings": [
    "short finding 1",
    "short finding 2"
  ],
  "explanation": "short paragraph",
  "limitations": [
    "limitation 1",
    "limitation 2"
  ]
}}

Here is the summary:
{json.dumps(summary, indent=2)}
""".strip()

    return prompt


def main():
    os.makedirs("reports", exist_ok=True)

    static_path = "static_report.json"
    dynamic_path = "dynamic_report.json"

    if not os.path.exists(static_path):
        raise FileNotFoundError(f"Missing file: {static_path}")
    if not os.path.exists(dynamic_path):
        raise FileNotFoundError(f"Missing file: {dynamic_path}")

    static_report = load_json(static_path)
    dynamic_report = load_json(dynamic_path)

    summary = build_summary(static_report, dynamic_report)
    prompt = build_ai_prompt(summary)

    summary_path = os.path.join("reports", "summary.json")
    prompt_path = os.path.join("reports", "ai_prompt.txt")

    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    with open(prompt_path, "w", encoding="utf-8") as f:
        f.write(prompt)

    print(f"Summary saved to: {summary_path}")
    print(f"AI prompt saved to: {prompt_path}")


if __name__ == "__main__":
    main()