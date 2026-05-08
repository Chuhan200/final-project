import json
import os
import re
import sys
from typing import Dict, List, Tuple, Any

# -----------------------------
# Configuration
# -----------------------------

API_PATTERNS = {
    "tabs": r"chrome\.tabs|browser\.tabs",
    "cookies": r"chrome\.cookies|browser\.cookies",
    "webRequest": r"chrome\.webRequest|browser\.webRequest",
    "privacy": r"chrome\.privacy|browser\.privacy",
    "storage": r"chrome\.storage|browser\.storage",
    "runtime": r"chrome\.runtime|browser\.runtime",
    "scripting": r"chrome\.scripting|browser\.scripting|executeScript",
    "history": r"chrome\.history|browser\.history",
    "bookmarks": r"chrome\.bookmarks|browser\.bookmarks",
    "downloads": r"chrome\.downloads|browser\.downloads",
    "notifications": r"chrome\.notifications|browser\.notifications",
    "contextMenus": r"chrome\.contextMenus|browser\.contextMenus",
    "alarms": r"chrome\.alarms|browser\.alarms",
    "identity": r"chrome\.identity|browser\.identity",
    "management": r"chrome\.management|browser\.management",
    "declarativeNetRequest": r"chrome\.declarativeNetRequest|browser\.declarativeNetRequest"
}

SENSITIVE_PERMISSIONS = {
    "cookies",
    "webRequest",
    "history",
    "identity",
    "management"
}

NORMAL_PERMISSIONS = {
    "activeTab",
    "tabs",
    "scripting",
    "privacy",
    "storage",
    "runtime",
    "bookmarks",
    "downloads",
    "notifications",
    "contextMenus",
    "alarms",
    "declarativeNetRequest"
}

# APIs that often do not need explicit permission declarations in manifest
NON_DECLARED_APIS = {
    "runtime"
}

POSSIBLE_PERMISSION_MAPPING = {
    "tabs": "tabs",
    "cookies": "cookies",
    "webRequest": "webRequest",
    "privacy": "privacy",
    "storage": "storage",
    "scripting": "scripting",
    "history": "history",
    "bookmarks": "bookmarks",
    "downloads": "downloads",
    "notifications": "notifications",
    "contextMenus": "contextMenus",
    "alarms": "alarms",
    "identity": "identity",
    "management": "management",
    "declarativeNetRequest": "declarativeNetRequest"
}



# Helpers


def load_manifest(extension_path: str) -> Tuple[Dict[str, Any], str]:
    manifest_path = os.path.join(extension_path, "manifest.json")
    if not os.path.isfile(manifest_path):
        raise FileNotFoundError(f"manifest.json not found in: {extension_path}")

    with open(manifest_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    return data, manifest_path


def extract_manifest_features(manifest: Dict[str, Any]) -> Dict[str, Any]:
    permissions = manifest.get("permissions", [])
    host_permissions = manifest.get("host_permissions", [])

    background = manifest.get("background", {})
    action = manifest.get("action", {})
    browser_action = manifest.get("browser_action", {})  # MV2 compatibility
    content_scripts = manifest.get("content_scripts", [])
    web_accessible_resources = manifest.get("web_accessible_resources", [])

    has_background = False
    background_type = None

    if background:
        has_background = True
        if "service_worker" in background:
            background_type = "service_worker"
        elif "scripts" in background:
            background_type = "background_scripts"
        else:
            background_type = "background_other"

    default_popup = None
    if action and isinstance(action, dict):
        default_popup = action.get("default_popup")
    elif browser_action and isinstance(browser_action, dict):
        default_popup = browser_action.get("default_popup")

    return {
        "manifest_version": manifest.get("manifest_version"),
        "name": manifest.get("name"),
        "version": manifest.get("version"),
        "description": manifest.get("description", ""),
        "permissions": permissions,
        "host_permissions": host_permissions,
        "has_background": has_background,
        "background_type": background_type,
        "has_popup": default_popup is not None,
        "default_popup": default_popup,
        "has_content_scripts": len(content_scripts) > 0,
        "content_script_count": len(content_scripts),
        "has_web_accessible_resources": len(web_accessible_resources) > 0
    }


def find_js_files(extension_path: str) -> List[str]:
    js_files = []
    for root, _, files in os.walk(extension_path):
        for file in files:
            if file.endswith(".js"):
                js_files.append(os.path.join(root, file))
    return js_files


def scan_js_files(js_files: List[str]) -> Dict[str, List[Tuple[str, int, str]]]:
    evidence = {key: [] for key in API_PATTERNS.keys()}

    for file_path in js_files:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()

        for line_num, line in enumerate(lines, start=1):
            for api_name, pattern in API_PATTERNS.items():
                if re.search(pattern, line):
                    evidence[api_name].append(
                        (os.path.basename(file_path), line_num, line.strip())
                    )

    return evidence


def detect_found_apis(evidence: Dict[str, List[Tuple[str, int, str]]]) -> List[str]:
    found_apis = []
    for api_name, hits in evidence.items():
        if hits:
            found_apis.append(api_name)
    return found_apis


def derive_usage(found_apis: List[str]) -> List[str]:
    derived = set(found_apis)

    # Heuristic: activeTab often appears indirectly via tabs or scripting use
    if "tabs" in found_apis or "scripting" in found_apis:
        derived.add("activeTab")

    return sorted(list(derived))


def detect_missing_declared_permissions(
    found_apis: List[str],
    permissions: List[str]
) -> List[str]:
    declared = set(permissions)
    missing = []

    for api in found_apis:
        if api in NON_DECLARED_APIS:
            continue

        expected_permission = POSSIBLE_PERMISSION_MAPPING.get(api)
        if expected_permission and expected_permission not in declared:
            if expected_permission != "tabs" or "activeTab" not in declared:
                missing.append(expected_permission)

    return sorted(list(set(missing)))


def compute_risk(
    permissions: List[str],
    host_permissions: List[str],
    derived_usage: List[str]
) -> Tuple[int, str, List[str], List[str]]:
    score = 0
    reasons = []
    unused_permissions = []

    derived_set = set(derived_usage)

    for p in permissions:
        if p in SENSITIVE_PERMISSIONS or p in NORMAL_PERMISSIONS:
            if p not in derived_set:
                unused_permissions.append(p)
                if p in SENSITIVE_PERMISSIONS:
                    score += 5
                    reasons.append(
                        f"Sensitive permission '{p}' was requested but not observed in code."
                    )
                else:
                    score += 2
                    reasons.append(
                        f"Permission '{p}' was requested but not clearly supported by observed API usage."
                    )

    for hp in host_permissions:
        if hp == "<all_urls>" or "*://*/*" in hp or "http://*/*" in hp or "https://*/*" in hp:
            score += 3
            reasons.append(
                f"Broad host permission '{hp}' increases potential privacy risk."
            )

    if score == 0:
        risk = "Low"
    elif score <= 5:
        risk = "Medium"
    else:
        risk = "High"

    if not reasons:
        reasons.append("Requested permissions are broadly consistent with observed API usage.")

    return score, risk, reasons, sorted(list(set(unused_permissions)))


def build_report(
    extension_path: str,
    manifest_path: str,
    manifest_features: Dict[str, Any],
    js_files: List[str],
    evidence: Dict[str, List[Tuple[str, int, str]]],
    found_apis: List[str],
    derived_usage_list: List[str],
    score: int,
    risk: str,
    reasons: List[str],
    unused_permissions: List[str],
    missing_declared_permissions: List[str]
) -> Dict[str, Any]:
    structured_evidence = {}
    for api_name, hits in evidence.items():
        if hits:
            structured_evidence[api_name] = [
                {
                    "file": file_name,
                    "line": line_num,
                    "code": code_line
                }
                for file_name, line_num, code_line in hits
            ]

    report = {
        "extension_path": extension_path,
        "manifest_path": manifest_path,
        "manifest_summary": manifest_features,
        "structural_features": {
            "js_file_count": len(js_files),
            "js_files_scanned": [os.path.basename(f) for f in js_files],
            "has_background": manifest_features["has_background"],
            "background_type": manifest_features["background_type"],
            "has_popup": manifest_features["has_popup"],
            "has_content_scripts": manifest_features["has_content_scripts"],
            "content_script_count": manifest_features["content_script_count"],
            "has_web_accessible_resources": manifest_features["has_web_accessible_resources"]
        },
        "detected_api_usage": found_apis,
        "derived_usage": derived_usage_list,
        "missing_declared_permissions": missing_declared_permissions,
        "evidence": structured_evidence,
        "risk_score": score,
        "risk_level": risk,
        "reasons": reasons,
        "unused_permissions": unused_permissions
    }

    return report


def print_human_readable_report(report: Dict[str, Any]) -> None:
    manifest_summary = report["manifest_summary"]

    print("=== Extension Summary ===")
    print("Name:", manifest_summary.get("name"))
    print("Version:", manifest_summary.get("version"))
    print("Manifest Version:", manifest_summary.get("manifest_version"))

    print("\n=== Permissions ===")
    if manifest_summary["permissions"]:
        for p in manifest_summary["permissions"]:
            print("-", p)
    else:
        print("(none)")

    print("\n=== Host Permissions ===")
    if manifest_summary["host_permissions"]:
        for hp in manifest_summary["host_permissions"]:
            print("-", hp)
    else:
        print("(none)")

    print("\n=== Structural Features ===")
    sf = report["structural_features"]
    print("JS file count:", sf["js_file_count"])
    print("Has background:", sf["has_background"])
    print("Background type:", sf["background_type"])
    print("Has popup:", sf["has_popup"])
    print("Has content scripts:", sf["has_content_scripts"])

    print("\n=== JS Files Scanned ===")
    for f in sf["js_files_scanned"]:
        print("-", f)

    print("\n=== Detected API Usage ===")
    if report["detected_api_usage"]:
        for api in report["detected_api_usage"]:
            print("-", api)
    else:
        print("No tracked Chrome API found.")

    print("\n=== Derived Usage ===")
    if report["derived_usage"]:
        for api in report["derived_usage"]:
            print("-", api)
    else:
        print("(none)")

    print("\n=== Evidence ===")
    if report["evidence"]:
        for api_name, hits in report["evidence"].items():
            print(f"{api_name}:")
            for hit in hits:
                print(f"  - {hit['file']}, line {hit['line']}: {hit['code']}")
    else:
        print("No evidence found.")

    print("\n=== Missing Declared Permissions (Possible) ===")
    if report["missing_declared_permissions"]:
        for p in report["missing_declared_permissions"]:
            print("-", p)
    else:
        print("(none)")

    print("\n=== Risk Analysis ===")
    print("Risk Score:", report["risk_score"])
    print("Risk Level:", report["risk_level"])

    print("\nReasons:")
    for r in report["reasons"]:
        print("-", r)

    print("\nUnused / Suspicious Permissions:")
    if report["unused_permissions"]:
        for p in report["unused_permissions"]:
            print("-", p)
    else:
        print("(none)")


def save_report(report: Dict[str, Any], output_dir: str = "reports") -> str:
    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, "static_report.json")
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    return output_path


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: python parse.py <extension_path>")
        sys.exit(1)

    extension_path = os.path.abspath(sys.argv[1])

    if not os.path.isdir(extension_path):
        print(f"Extension path does not exist: {extension_path}")
        sys.exit(1)

    manifest, manifest_path = load_manifest(extension_path)
    manifest_features = extract_manifest_features(manifest)

    js_files = find_js_files(extension_path)
    evidence = scan_js_files(js_files)
    found_apis = detect_found_apis(evidence)
    derived_usage_list = derive_usage(found_apis)

    permissions = manifest_features["permissions"]
    host_permissions = manifest_features["host_permissions"]

    missing_declared_permissions = detect_missing_declared_permissions(
        found_apis,
        permissions
    )

    score, risk, reasons, unused_permissions = compute_risk(
        permissions,
        host_permissions,
        derived_usage_list
    )

    report = build_report(
        extension_path=extension_path,
        manifest_path=manifest_path,
        manifest_features=manifest_features,
        js_files=js_files,
        evidence=evidence,
        found_apis=found_apis,
        derived_usage_list=derived_usage_list,
        score=score,
        risk=risk,
        reasons=reasons,
        unused_permissions=unused_permissions,
        missing_declared_permissions=missing_declared_permissions
    )

    print_human_readable_report(report)
    output_path = save_report(report)
    print(f"\nStatic report saved to: {output_path}")


if __name__ == "__main__":
    main()