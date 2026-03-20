# OTX Threat Intelligence Parser

A Python-based threat intelligence utility that retrieves subscribed AlienVault OTX pulses, extracts indicators of compromise, assigns simple priority levels, and exports analyst-friendly reports.

## Overview

This project connects to the AlienVault Open Threat Exchange (OTX) API and pulls subscribed pulse data for threat intelligence review. It parses pulse metadata, extracts indicators, prioritizes likely high-risk threats based on tags, and saves the results in both text and JSON formats.

It is designed as a lightweight threat intelligence ingestion and triage tool that demonstrates:
- API integration
- security data parsing
- rule-based prioritization
- structured reporting
- clean Python project organization

## What the project does

The script:

1. Connects to the AlienVault OTX subscribed pulses endpoint
2. Retrieves threat intelligence pulse data
3. Extracts:
   - pulse names
   - tags
   - indicators of compromise
4. Assigns a simple priority level based on high-risk threat tags
5. Prints a short console summary
6. Exports:
   - a human-readable `.txt` report
   - a structured `.json` report

## Key features

- Fetches threat intelligence from AlienVault OTX
- Parses indicators of compromise from subscribed pulses
- Applies simple priority tagging for faster analyst triage
- Exports reports in both text and JSON formats
- Uses environment variables for safer API key handling
- Built in a modular way for future extension

## Example use case

This project can be positioned as a prototype for:
- cyber threat intelligence ingestion
- analyst triage tooling
- basic security automation workflows
- indicator parsing and reporting
- SOC support utilities

## Priority logic

The script marks a pulse as **HIGH** priority if its tags match known high-risk threat categories such as:

- ransomware
- phishing
- malware
- credential theft
- infostealer
- trojan

Otherwise, it is marked as **LOW** priority.

This rule set is intentionally simple and can be expanded later into a more advanced scoring model.

## Output files

After a successful run, the script creates:

- `otx_intelligence_report.txt`
- `otx_intelligence_report.json`

### Text report
A human-readable report for quick analyst review.

### JSON report
A structured export suitable for:
- downstream parsing
- automation workflows
- dashboards
- enrichment pipelines

## Technologies used

- Python
- Requests
- JSON
- Dataclasses
- REST API integration
- Threat intelligence parsing

## Installation

Clone the repository and install dependencies:

```bash
pip install requests