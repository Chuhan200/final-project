import json
import os
import shutil
import sys
import time
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright

TEST_URL = "https://www.youtube.com"


def is_ad_related(host, url):
    text = f"{host} {url}".lower()
    keywords = [
        "doubleclick",
        "googlesyndication",
        "googleads",
        "adservice",
        "pagead",
        "/ads",
        "ad_status"
    ]
    return any(word in text for word in keywords)


def main():
    if len(sys.argv) < 2:
        print("Usage: python dynamic_runner.py <extension_path>")
        sys.exit(1)

    extension_path = os.path.abspath(sys.argv[1])

    if not os.path.isdir(extension_path):
        print(f"Extension path not found: {extension_path}")
        sys.exit(1)

    user_data_dir = "pw-user-data"
    reports_dir = "reports"

    if os.path.exists(user_data_dir):
        shutil.rmtree(user_data_dir, ignore_errors=True)
    os.makedirs(reports_dir, exist_ok=True)

    network_logs = []
    failed_requests = []
    blocked_by_client_console = []
    popup_result_text = None

    runtime_flags = {
        "service_worker_present": False,
        "popup_opened": False,
        "page_changed": False,
        "runtime_errors": []
    }

    with sync_playwright() as p:
        context = p.chromium.launch_persistent_context(
            user_data_dir,
            channel="chromium",
            headless=False,
            args=[
                f"--disable-extensions-except={extension_path}",
                f"--load-extension={extension_path}"
            ]
        )

        worker = None
        try:
            if context.service_workers:
                worker = context.service_workers[0]
            else:
                worker = context.wait_for_event("serviceworker", timeout=15000)

            if worker is not None:
                runtime_flags["service_worker_present"] = True
        except Exception as e:
            runtime_flags["runtime_errors"].append(f"service worker not found: {e}")

        extension_id = None
        worker_url = None
        if worker is not None:
            try:
                worker_url = worker.url
                extension_id = worker_url.split("/")[2]
            except Exception as e:
                runtime_flags["runtime_errors"].append(f"failed to get extension id: {e}")

        page = context.new_page()

        def on_request(req):
            parsed = urlparse(req.url)
            network_logs.append({
                "url": req.url,
                "host": parsed.netloc
            })

        def on_request_failed(req):
            parsed = urlparse(req.url)
            failure_text = ""

            try:
                failure = req.failure
                if callable(failure):
                    failure = failure()

                if isinstance(failure, dict):
                    failure_text = failure.get("errorText", "")
                elif failure is not None:
                    failure_text = str(failure)
            except Exception:
                pass

            failed_requests.append({
                "url": req.url,
                "host": parsed.netloc,
                "failure_text": failure_text
            })

        def on_console(msg):
            text = msg.text or ""
            if "err_blocked_by_client" in text.lower():
                blocked_by_client_console.append({
                    "type": msg.type,
                    "text": text
                })

        page.on("request", on_request)
        page.on("requestfailed", on_request_failed)
        page.on("console", on_console)

        before_title = ""
        before_html = ""

        try:
            page.goto(TEST_URL, wait_until="load")
            time.sleep(2)
            before_title = page.title()
            before_html = page.content()
        except Exception as e:
            runtime_flags["runtime_errors"].append(f"failed to load test page: {e}")

        if extension_id:
            popup_page = context.new_page()
            popup_url = f"chrome-extension://{extension_id}/popup.html"

            try:
                popup_page.goto(popup_url, wait_until="load")
                runtime_flags["popup_opened"] = True

                if popup_page.locator("#greetButton").count() > 0:
                    popup_page.locator("#greetButton").click()
                    time.sleep(1)

                if popup_page.locator("#dynamicCheckButton").count() > 0:
                    popup_page.locator("#dynamicCheckButton").click()
                    time.sleep(2)

                if popup_page.locator("#result").count() > 0:
                    popup_result_text = popup_page.locator("#result").inner_text()

            except Exception as e:
                runtime_flags["runtime_errors"].append(f"popup test failed: {e}")

        try:
            page.reload(wait_until="load")
            time.sleep(2)

            after_title = page.title()
            after_html = page.content()

            if before_title != after_title or before_html != after_html:
                runtime_flags["page_changed"] = True
        except Exception as e:
            runtime_flags["runtime_errors"].append(f"failed to compare page before/after reload: {e}")

        all_text = " ".join(log.get("text", "") for log in blocked_by_client_console).lower()

        behavioral_signals = {
            "message_like_activity_observed": "message" in all_text or "sendmessage" in all_text or "onmessage" in all_text,
            "script_execution_like_activity_observed": "script" in all_text or "inject" in all_text or "execute" in all_text,
            "external_requests_observed": any(
                req.get("host") and "example.com" not in req.get("host", "")
                for req in network_logs
            ),
            "blocked_request_observed": len(failed_requests) > 0
        }

        ad_related_requests = [
            req for req in network_logs
            if is_ad_related(req.get("host", ""), req.get("url", ""))
        ]

        ad_related_failed_requests = [
            req for req in failed_requests
            if is_ad_related(req.get("host", ""), req.get("url", ""))
        ]

        report = {
            "test_url": TEST_URL,
            "extension_path": extension_path,
            "extension_id": extension_id,
            "service_worker_url": worker_url,
            "runtime_flags": runtime_flags,
            "behavioral_signals": behavioral_signals,
            "popup_result_text": popup_result_text,
            "network_logs": network_logs,
            "failed_requests": failed_requests,
            "response_logs": [],
            "ad_related_requests": ad_related_requests,
            "ad_related_failed_requests": ad_related_failed_requests,
            "blocked_by_client_console": blocked_by_client_console
        }

        with open(os.path.join(reports_dir, "dynamic_report.json"), "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        context.close()

    print("Dynamic report saved to: reports/dynamic_report.json")
    print()
    print("=== Quick Summary ===")
    print(f"Service worker present: {runtime_flags['service_worker_present']}")
    print(f"Popup opened: {runtime_flags['popup_opened']}")
    print(f"Page changed: {runtime_flags['page_changed']}")
    print(f"Total requests: {len(network_logs)}")
    print(f"Failed requests: {len(failed_requests)}")
    print(f"Ad-related requests: {len(ad_related_requests)}")
    print(f"Ad-related failed requests: {len(ad_related_failed_requests)}")
    print(f"ERR_BLOCKED_BY_CLIENT console hits: {len(blocked_by_client_console)}")


if __name__ == "__main__":
    main()