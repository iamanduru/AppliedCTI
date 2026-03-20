import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import requests


OTX_API_URL = "https://otx.alienvault.com/api/v1/pulses/subscribed"
DEFAULT_TIMEOUT = 15
OUTPUT_TXT = "otx_intelligence_report.txt"
OUTPUT_JSON = "otx_intelligence_report.json"


HIGH_PRIORITY_TAGS: Set[str] = {
    "ransomware",
    "phishing",
    "malware",
    "credential theft",
    "credential-theft",
    "infostealer",
    "trojan",
}


@dataclass
class Indicator:
    type: str
    value: str


@dataclass
class PulseFinding:
    name: str
    tags: List[str]
    priority: str
    indicators: List[Indicator]


def get_otx_api_key() -> Optional[str]:
    return os.getenv("OTX_API_KEY")


def fetch_threat_intelligence(api_key: str) -> Optional[Dict[str, Any]]:
    headers = {"X-OTX-API-KEY": api_key}

    try:
        response = requests.get(OTX_API_URL, headers=headers, timeout=DEFAULT_TIMEOUT)
        response.raise_for_status()
        return response.json()
    except requests.exceptions.Timeout:
        print("Request timed out while connecting to AlienVault OTX.")
    except requests.exceptions.HTTPError as exc:
        status_code = exc.response.status_code if exc.response is not None else "unknown"
        print(f"HTTP error while fetching threat intelligence: {status_code}")
    except requests.exceptions.RequestException as exc:
        print(f"Network error while fetching threat intelligence: {exc}")
    except ValueError:
        print("Failed to parse JSON response from AlienVault OTX.")

    return None


def normalize_tags(tags: Any) -> List[str]:
    if not isinstance(tags, list):
        return []
    return [str(tag).strip() for tag in tags if str(tag).strip()]


def extract_indicators(indicators_raw: Any) -> List[Indicator]:
    indicators: List[Indicator] = []

    if not isinstance(indicators_raw, list):
        return indicators

    for item in indicators_raw:
        if not isinstance(item, dict):
            continue

        indicator_type = str(item.get("type", "unknown")).strip()
        indicator_value = item.get("indicator") or item.get("content") or ""

        if indicator_value:
            indicators.append(
                Indicator(
                    type=indicator_type,
                    value=str(indicator_value).strip(),
                )
            )

    return indicators


def assign_priority(tags: List[str]) -> str:
    normalized = {tag.lower() for tag in tags}
    return "HIGH" if normalized & HIGH_PRIORITY_TAGS else "LOW"


def parse_threat_intelligence(data: Dict[str, Any]) -> List[PulseFinding]:
    if not isinstance(data, dict):
        print("Invalid response format: expected a dictionary.")
        return []

    results = data.get("results")
    if not isinstance(results, list) or not results:
        print("No pulse results found in the retrieved data.")
        return []

    findings: List[PulseFinding] = []

    for pulse in results:
        if not isinstance(pulse, dict):
            continue

        name = (
            str(pulse.get("name") or pulse.get("title") or "Unnamed Pulse").strip()
        )
        tags = normalize_tags(pulse.get("tags"))
        indicators = extract_indicators(pulse.get("indicators"))
        priority = assign_priority(tags)

        findings.append(
            PulseFinding(
                name=name,
                tags=tags,
                priority=priority,
                indicators=indicators,
            )
        )

    return findings


def build_text_report(findings: List[PulseFinding]) -> str:
    lines: List[str] = []
    lines.append("OTX Threat Intelligence Report")
    lines.append("=" * 80)
    lines.append(f"Total Pulses Parsed: {len(findings)}")
    lines.append("")

    for index, finding in enumerate(findings, start=1):
        lines.append(f"Pulse {index}: {finding.name}")
        lines.append(f"Priority: {finding.priority}")
        lines.append(f"Tags: {', '.join(finding.tags) if finding.tags else 'None'}")
        lines.append("Indicators:")

        if finding.indicators:
            for indicator in finding.indicators:
                lines.append(f"  - [{indicator.type}] {indicator.value}")
        else:
            lines.append("  - None")

        lines.append("-" * 80)

    return "\n".join(lines)


def save_text_report(content: str, output_path: str = OUTPUT_TXT) -> None:
    Path(output_path).write_text(content, encoding="utf-8")
    print(f"Saved text report to {output_path}")


def save_json_report(findings: List[PulseFinding], output_path: str = OUTPUT_JSON) -> None:
    serializable = [
        {
            "name": finding.name,
            "tags": finding.tags,
            "priority": finding.priority,
            "indicators": [asdict(indicator) for indicator in finding.indicators],
        }
        for finding in findings
    ]

    Path(output_path).write_text(
        json.dumps(serializable, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"Saved JSON report to {output_path}")


def print_summary(findings: List[PulseFinding]) -> None:
    high_count = sum(1 for finding in findings if finding.priority == "HIGH")
    low_count = sum(1 for finding in findings if finding.priority == "LOW")

    print("\nThreat Intelligence Summary")
    print("=" * 40)
    print(f"Total Pulses: {len(findings)}")
    print(f"High Priority: {high_count}")
    print(f"Low Priority: {low_count}")

    for index, finding in enumerate(findings[:5], start=1):
        print(f"\n{index}. {finding.name}")
        print(f"   Priority: {finding.priority}")
        print(f"   Tags: {', '.join(finding.tags) if finding.tags else 'None'}")
        print(f"   Indicators: {len(finding.indicators)}")


def main() -> None:
    api_key = get_otx_api_key()
    if not api_key:
        print("Missing OTX_API_KEY environment variable.")
        print("Set it before running the script, for example:")
        print("  export OTX_API_KEY='your_api_key_here'   # macOS/Linux")
        print("  set OTX_API_KEY=your_api_key_here        # Windows CMD")
        return

    print("Fetching subscribed threat intelligence pulses from AlienVault OTX...")
    raw_data = fetch_threat_intelligence(api_key)
    if raw_data is None:
        return

    findings = parse_threat_intelligence(raw_data)
    if not findings:
        print("No findings were parsed from the response.")
        return

    print_summary(findings)

    text_report = build_text_report(findings)
    save_text_report(text_report)
    save_json_report(findings)


if __name__ == "__main__":
    main()