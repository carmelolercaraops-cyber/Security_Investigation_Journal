
# Splunk Boss of the SOC (BOTS)

This section contains security investigations based on the **Splunk Boss of the SOC (BOTS)** datasets.

The goal is to investigate realistic security scenarios using Splunk, analyze available telemetry, identify suspicious activity, and correlate events to reconstruct potential attack activity.

The investigations focus on the analytical process rather than only the final answers. Each write-up documents the reasoning, hypotheses, SPL searches, investigative pivots, and findings developed throughout the analysis.

## Investigations

### BOTS v1

The first dataset covered in this section is Boss of the SOC Version 1 (BOTSv1).

- **Scenario 1 – Web Site Defacement**
  - Investigation of a potential compromise involving `www.imreallynotbatman.com`.
  - Analysis of network traffic, scanning activity, brute-force attempts, suspicious HTTP requests, and uploaded files.
  - Use of Splunk searches to narrow down events and correlate relevant evidence.

[Open the BOTSv1 investigations](./BOTSv1/)

## Investigation Focus

The investigations in this section may involve:

- **Log Analysis** – Searching and filtering events across relevant data sources.
- **Network Investigation** – Examining source and destination IP addresses, HTTP traffic, and suspicious connections.
- **Threat Hunting** – Identifying indicators and patterns associated with potentially malicious activity.
- **Event Correlation** – Connecting related events to establish timelines and investigate attack sequences.
- **SPL** – Using Splunk Processing Language to investigate datasets and extract relevant information.
- **Incident Reconstruction** – Building an evidence-based understanding of the activity observed.

## Tools & Technologies

- **Splunk Enterprise**
- **Splunk Processing Language (SPL)**
- **Splunk Boss of the SOC datasets**
- **VirusTotal**
- **MITRE ATT&CK**, where applicable

## Documentation Approach

Each scenario is documented separately and may include:

1. Investigation overview and objectives.
2. Questions and investigative context.
3. SPL queries used during the analysis.
4. Reasoning behind investigative pivots.
5. Evidence correlation and relevant observations.
6. Findings and conclusions supported by the dataset.

The emphasis is on explaining why each investigative step was taken and how the available evidence helped narrow the scope of the investigation.

## Disclaimer

These investigations are conducted for educational and defensive cybersecurity purposes using publicly available training datasets.

All findings are limited to the evidence available in the corresponding BOTS scenario.
