
# Splunk Boss of the SOC – Version 1 (BOTSv1)

This directory contains investigations based on the **Splunk Boss of the SOC Version 1 (BOTSv1)** dataset.

BOTSv1 is a security investigation dataset designed to simulate realistic enterprise security incidents. It provides different types of telemetry that can be analyzed using Splunk to identify suspicious activity, investigate potential compromises, and reconstruct attack scenarios.

The purpose of this section is to document the investigation process, focusing on log analysis, SPL queries, evidence correlation, and analytical reasoning.

## Investigations

### Scenario 1 – Web Site Defacement

<badge color="success">Completed</badge>

Investigation of a potential compromise involving `www.imreallynotbatman.com`, a website hosted within Wayne Enterprises' IP address space.

The investigation examines several aspects of the suspected attack, including:

- Network scanning and reconnaissance activity.
- Suspicious source and destination IP addresses.
- HTTP traffic and POST requests.
- Brute-force attempts against the website.
- Suspicious file uploads.
- Potentially compromised credentials.
- Evidence related to the website defacement.

**Investigation documentation:**

[Scenario 1 – Web Site Defacement](./Scenario_01_Web_Site_Defacement/)

## Investigation Focus

The BOTSv1 investigations provide an opportunity to practice:

- **SIEM Analysis** – Searching and investigating security events in Splunk.
- **SPL** – Filtering, extracting, aggregating, and correlating event data.
- **Network Traffic Analysis** – Examining HTTP activity, IP addresses, and communication patterns.
- **Threat Hunting** – Identifying suspicious behavior and indicators of compromise.
- **Incident Reconstruction** – Establishing timelines and connecting related events.
- **Evidence-Based Analysis** – Supporting findings through available telemetry rather than assumptions.

## Tools & Technologies

- **Splunk Enterprise** – SIEM searches and event analysis.
- **Splunk Processing Language (SPL)** – Investigation and data correlation.
- **BOTSv1 Dataset** – Security telemetry used throughout the scenario.
- **VirusTotal** – External investigation of file hashes and indicators.
- **MITRE ATT&CK** – Mapping relevant adversary behaviors, where applicable.

## Documentation Approach

Each scenario is documented in its own directory.

The investigation notes emphasize:

1. The objective and context of the scenario.
2. The initial observations and working hypotheses.
3. The SPL searches used to investigate the available data.
4. The reasoning behind each investigative pivot.
5. The correlation of relevant events and artifacts.
6. The findings supported by the available evidence.

The focus is on documenting **how and why the investigation progresses**, rather than simply listing answers or providing a step-by-step tutorial.

## Disclaimer

This material is intended for educational and defensive cybersecurity purposes.

All analysis is performed using the BOTSv1 training dataset. Findings and conclusions are limited to the evidence available within the scenario.
