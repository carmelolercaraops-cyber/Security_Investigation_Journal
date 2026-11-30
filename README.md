
# Security Investigation Journal

A collection of cybersecurity investigations, SOC analysis, threat-hunting exercises, and CTF walkthroughs.

This repository documents my approach to investigating security events, analyzing logs, identifying suspicious activity, correlating evidence, and reconstructing potential attack scenarios.

Rather than focusing only on final answers, each investigation emphasizes the analytical process behind them: the hypotheses considered, the evidence examined, the investigative pivots, and the conclusions supported by the available data.

## Objectives

- Develop practical SOC investigation and threat-hunting skills.
- Analyze security events and identify suspicious patterns.
- Use SIEM platforms and queries to investigate relevant datasets.
- Correlate indicators, events, and artifacts across different log sources.
- Reconstruct attack activity and understand attacker behavior.
- Document investigation workflows and analytical reasoning.
- Map relevant findings to the MITRE ATT&CK framework when applicable.

## Repository Structure

```text
Security_Investigation_Journal/
│
├── README.md
│
├── Splunk_BOTS/
│   └── BOTSv1/
│       ├── README.md
│       └── Scenario_01_Web_Site_Defacement/
│           ├── README.md
│           └── Investigation.md
│
├── TryHackMe/
│
├── CyberDefenders/
│
└── Resources/
    └── References.md
```

Only completed investigations are added to the repository. The structure may evolve as new investigations and platforms are covered.

## Investigation Sources

### Splunk Boss of the SOC (BOTS)

Investigations based on Splunk's Boss of the SOC datasets, focusing on log analysis, event correlation, suspicious activity detection, and incident reconstruction.

### TryHackMe

Practical investigations and security exercises covering different areas of defensive security, threat analysis, and incident investigation.

### CyberDefenders

Blue-team challenges focused on digital forensics, threat hunting, log analysis, and incident response.

## Investigation Methodology

Each investigation follows a structured analytical approach, adapted to the available evidence and the scenario being examined.

1. **Understand the scenario** – Identify the investigation objective and the questions that need to be answered.
2. **Establish context** – Identify relevant systems, users, assets, timestamps, and data sources.
3. **Form hypotheses** – Define possible explanations for the observed activity.
4. **Analyze evidence** – Examine logs, events, network traffic, artifacts, and indicators.
5. **Correlate findings** – Connect related events and narrow down the investigation scope.
6. **Validate hypotheses** – Use additional evidence to support or rule out possible explanations.
7. **Document conclusions** – Record findings, relevant evidence, limitations, and investigative reasoning.

Not every investigation will contain all these steps. The methodology is adapted to the available telemetry and the specific objectives of each scenario.

## Tools & Technologies

Tools and technologies used across the investigations may include:

- **Splunk Enterprise** – SIEM searches, log analysis, and event correlation.
- **SPL** – Searching, filtering, extracting, and aggregating security events.
- **VirusTotal** – Investigating files, hashes, domains, and other indicators.
- **Windows Event Logs** – Analyzing endpoint and authentication activity.
- **Sysmon** – Examining detailed endpoint telemetry.
- **MITRE ATT&CK** – Classifying observed adversary behaviors and techniques.
- **Network analysis tools** – Examining network traffic and communication patterns.

The tools used depend on the dataset and investigation scenario.

## Documentation Approach

The purpose of this journal is to demonstrate the reasoning behind an investigation, not simply to provide a sequence of instructions or final answers.

Investigation notes may include:

- Investigation objectives and relevant context.
- Initial observations and working hypotheses.
- SPL queries and other analytical commands.
- Evidence-driven investigative pivots.
- Correlation between relevant events and artifacts.
- Findings and supported conclusions.
- References and external resources, where applicable.

Screenshots are intentionally not the focus. The emphasis is on analytical reasoning, evidence interpretation, and the decisions made throughout each investigation.

## Relationship to Home_SIEM_Lab

This repository complements my **Home_SIEM_Lab** project, but serves a different purpose.

| Repository | Main Focus |
|---|---|
| `Home_SIEM_Lab` | Building and configuring a SIEM environment, collecting telemetry, simulating attacks, developing detections, and validating alerts. |
| `Security_Investigation_Journal` | Investigating security scenarios, analyzing evidence, correlating events, hunting for threats, and documenting findings. |

Together, these projects demonstrate two complementary areas of defensive security: detection engineering and security investigation.

## Disclaimer

All investigations are conducted for educational and defensive cybersecurity purposes, using intentionally provided datasets, training environments, and authorized platforms.

The findings documented here are limited to the evidence available within each scenario.
