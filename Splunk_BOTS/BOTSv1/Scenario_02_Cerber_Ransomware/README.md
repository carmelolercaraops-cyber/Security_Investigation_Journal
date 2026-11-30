# Scenario 02 – Cerber Ransomware

## Overview

This scenario investigates a ransomware incident involving Bob Smith, an employee of Wayne Enterprises, whose Windows 10 workstation (`we8105desk`) was compromised on August 24, 2016.

The incident began after Bob found a USB drive in the company parking lot, connected it to his workstation, and opened a Microsoft Word document named `Miranda_Tate_unveiled.dotm`.

After returning to his desk, Bob discovered that his speakers were playing an audio message, his desktop wallpaper had changed, and his files were no longer accessible.

The investigation focuses on reconstructing the Cerber ransomware infection and identifying the activity associated with the compromised workstation and the remote file server.

## Investigation Objectives

The investigation aims to:

- Identify the compromised workstation's IP address.
- Analyze Suricata alerts associated with Cerber ransomware.
- Investigate suspicious DNS queries and external domains.
- Examine VBScript execution and Windows process creation events.
- Identify the USB device connected to the workstation.
- Identify the remote file server involved in the incident.
- Investigate file activity associated with ransomware encryption.
- Reconstruct relevant process execution events.
- Identify the downloaded ransomware encryptor.
- Investigate the obfuscation technique used by the encryptor.

## Environment

| Attribute | Value |
|---|---|
| Dataset | Splunk Boss of the SOC (BOTSv1) |
| Scenario | Scenario 02 |
| Threat | Cerber Ransomware |
| Incident date | August 24, 2016 |
| Affected workstation | `we8105desk` |
| Affected user | Bob Smith |
| Initial access vector | USB device |
| Malicious document | `Miranda_Tate_unveiled.dotm` |

## Investigation Scope

The analysis uses Splunk to examine multiple sources of security telemetry, including:

- Sysmon process creation events.
- Windows Registry events.
- Network connection events.
- DNS traffic.
- Suricata alerts.
- File access and file activity records.
- Network traffic associated with SMB file sharing.

The investigation follows the questions provided by the BOTSv1 exercise, correlating endpoint and network evidence to reconstruct the incident.

## Investigation Methodology

The investigation follows a structured approach:

1. Establish the incident timeframe and identify the affected endpoint.
2. Identify the workstation's network address.
3. Examine network and DNS activity associated with the infection.
4. Investigate suspicious process execution and command-line activity.
5. Identify the removable device involved in the initial infection.
6. Analyze SMB connections to identify the remote file server.
7. Examine file access events to determine the impact of the ransomware.
8. Investigate the downloaded encryptor and its obfuscation technique.

All searches and findings are documented in the investigation report.

## Investigation Report

The detailed analysis, including the investigation reasoning, Splunk SPL queries, and findings, is available here:

- [Investigation.md](Investigation.md)

## Key Areas of Analysis

| Area | Focus |
|---|---|
| Network Analysis | Source IP identification, DNS queries, external domains |
| Threat Detection | Suricata signatures associated with Cerber |
| Endpoint Analysis | Sysmon events, process execution, command lines |
| Registry Analysis | USB device identification |
| Lateral Movement / File Sharing | SMB connections and remote file server activity |
| Impact Analysis | PDF and TXT file activity |
| Malware Analysis | Downloaded encryptor and obfuscation technique |

## Purpose

This scenario demonstrates a practical investigation of a ransomware incident using endpoint telemetry, network traffic, and security monitoring data.

The objective is not simply to identify the answers to the challenge questions, but to document the investigative process, explain the reasoning behind each search, and correlate evidence across multiple data sources.

---

**Platform:** Splunk  
**Dataset:** Boss of the SOC – BOTSv1  
**Scenario:** Cerber Ransomware  
**Category:** SOC Investigation / Incident Response
