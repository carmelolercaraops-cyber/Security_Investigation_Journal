
# Scenario 1 – Web Site Defacement

## Overview

This investigation is based on **Splunk Boss of the SOC Version 1 (BOTSv1)**.

The scenario focuses on a potential compromise involving `www.imreallynotbatman.com`, a website hosted within Wayne Enterprises' IP address space.

The objective is to analyze the available security telemetry, identify suspicious activity, and reconstruct the events that may have led to the website defacement.

## Investigation Objectives

The investigation aims to determine:

- Whether suspicious reconnaissance or scanning activity targeted the website.
- Which source IP addresses were involved in the observed activity.
- Whether the website was targeted by brute-force attempts.
- Whether suspicious HTTP POST requests indicate an attempt to compromise the application.
- Whether malicious files were uploaded to the server.
- What evidence can be correlated to reconstruct the suspected attack.

## Investigation Scope

The analysis focuses on the following areas:

| Area | Investigation Focus |
|---|---|
| Network Activity | Source and destination IP addresses, scanning activity, and traffic patterns |
| Web Traffic | HTTP requests, POST methods, URIs, and host information |
| Authentication | Brute-force attempts and password analysis |
| File Uploads | Suspicious executable uploads and file hash investigation |
| Incident Timeline | Correlation of events and reconstruction of the attack sequence |

## Tools & Technologies

- **Splunk Enterprise** – Searching and analyzing the BOTSv1 dataset.
- **SPL** – Filtering, extracting, and correlating relevant events.
- **VirusTotal** – Investigating suspicious files and hashes.
- **MITRE ATT&CK** – Classifying relevant adversary techniques, where applicable.

## Investigation Documentation

The complete investigation is documented in:

[Open Investigation.md](./Investigation.md)

The document includes the investigation questions, SPL queries, analytical reasoning, investigative pivots, and findings.

## Investigation Approach

This write-up emphasizes the reasoning behind the investigation rather than screenshots or step-by-step instructions.

Each investigative step is driven by observations from the available telemetry. Queries are used to narrow the dataset, test hypotheses, and identify relationships between potentially relevant events.

The objective is to demonstrate an evidence-driven approach to security investigation and incident analysis.

## Disclaimer

This investigation is conducted for educational and defensive cybersecurity purposes using the BOTSv1 training dataset.

All findings are limited to the evidence available within the scenario.
