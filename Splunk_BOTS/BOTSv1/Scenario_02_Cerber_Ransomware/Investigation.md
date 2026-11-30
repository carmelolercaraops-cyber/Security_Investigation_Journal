# BOTSv1 – Scenario 02: Cerber Ransomware

## Investigation Overview

This investigation focuses on the Cerber ransomware incident that occurred on August 24, 2016, involving Bob Smith's workstation (`we8105desk`).

The objective is to investigate the infection, identify suspicious network activity, reconstruct process execution, and examine the ransomware's impact on files stored both locally and on a remote file server.

The investigation follows the questions provided in the BOTSv1 scenario, using Splunk searches to identify relevant events and progressively narrow down the evidence.

---

## Question #200 – Identify the IPv4 Address of `we8105desk`

**Question:**

What was the most likely IPv4 address of we8105desk on 24AUG2016?

The incident rebrief establishes that the ransomware outbreak took place on August 24, 2016. I therefore narrow the time range to that specific day.

I begin by searching the relevant index and filtering events associated with the affected host.

```spl
index=botsv1 host"we8105desk" EventID=3 
|stats count by src_ip
|sort -count
```

Adding `EventID=3` restricts the search to Sysmon network connection events. Without this filter, Splunk would process thousands of local events involving processes, files, and registry activity that do not contain the network information required for this investigation.

By focusing exclusively on network connection events, I can identify the source IP address more efficiently and reliably.

One IP address clearly stands out among the results.

**Status:** Confirmed.

---

## Question #201 – Identify the Least Frequent Cerber Suricata Signature

**Question:**

Amongst the Suricata signatures that detected the Cerber malware, which one alerted the fewest number of times? Submit ONLY the signature ID value as the answer.

I replace the hostname with the source IP address identified in the previous question and specify the required sourcetype.

I then perform a text search for `Cerber` and calculate the number of occurrences for each `alert.signature_id`.

```spl
index=botsv1 src_ip="192.168.250.100" sourcetype=suricata Cerber
|stats count by alert.signature_id
```

The resulting statistics allow me to compare the frequency of each Suricata signature and identify the one that generated the fewest alerts.

**Status:** Confirmed.

---

## Question #202 – Identify the FQDN Used by Cerber

**Question:**

What fully qualified domain name (FQDN) does the Cerber ransomware attempt to direct the user to at the end of its encryption phase?

The first step is to research the malware using external sources and understand how it operates, especially when dealing with an unfamiliar threat.

Without understanding the malware's behavior, the investigation becomes more of a guess than a structured analysis. Once its behavior is understood, the questions become easier to interpret and investigate.

I then switch the sourcetype to `stream:dns` to focus on DNS activity and reduce unrelated events.

The search excludes reverse DNS queries, internal Waynecorp domains, and Microsoft-related domains.

```spl
index=botsv1 src_ip="192.168.250.100" sourcetype=stream:dns query=* NOT query="*.in-addr.arpa" NOT query="*.waynecorpinc.local" NOT query="*.microsoft*"
| stats count by query
```

A domain with unusually high entropy immediately stands out among the results and becomes a strong candidate for the domain being investigated.

**Status:** Confirmed.

---

## Question #203 – Identify the First Suspicious Domain Visited

**Question:**

What was the first suspicious domain visited by we8105desk on 24AUG2016?

The previous search also provides a result relevant to this question.

I use the information already collected in the DNS results to identify the first suspicious domain visited by the affected workstation.

**Status:** Confirmed.

---

## Question #204 – Determine the Length of the Executed VBScript

**Question:**

During the initial Cerber infection a VB script is run. The entire script from this execution, pre-pended by the name of the launching .exe, can be found in a field in Splunk. What is the length of the value of this field?

*Answer guidance: Enter the number of characters (i.e. the "length") of the field.*

I examine the Sysmon logs, focusing on Event ID 1 and the process creation information.

I inspect the command line, image, and parent image fields, while also calculating the length of the command line.

The resulting table makes the process execution sequence easier to understand.

```spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" host="we8105desk" EventCode=1 CommandLine=*vbs*
|eval lung = len(CommandLine)
|table _time ParentImage Image lung CommandLine
```

The `len()` function calculates the length of the `CommandLine` field, allowing me to identify the requested value.

**Status:** Confirmed.

---

## Question #205 – Identify the USB Key

**Question:**

What is the name of the USB key inserted by Bob Smith?

With the limited information available, I can build a search using the `friendlyname` field to identify the USB device.

I then display the timestamp, registry path, and associated data.

```spl
index=botsv1 host="we8105desk" friendlyname
| table _time registry_path data
```

The resulting registry information provides the evidence needed to identify the USB key inserted by Bob Smith.

**Status:** Confirmed.

---

## Question #206 – Identify the Remote File Server

**Question:**

Bob Smith's workstation (we8105desk) was connected to a file server during the ransomware outbreak. What is the IPv4 address of the file server?

I inspect the events originating from the compromised workstation's source IP address and focus on destination ports 445 and 139.

These ports are associated with Windows file-sharing activity.

```spl
index=botsv1 src_ip=192.168.250.100 dest_port=445 OR dest_port=139
|stats count by src_ip dest_ip dest_port
|sort by -count
```

The query returns a single destination IP address, identifying the remote file server involved in the incident.

**Status:** Confirmed.

---

## Question #207 – Count the Encrypted PDFs on the Remote File Server

**Question:**

How many distinct PDFs did the ransomware encrypt on the remote file server?

To isolate the PDFs affected on the remote file server, I begin by filtering the logs for `*.pdf*` and the source IP address of the compromised workstation.

Examining the extracted fields reveals a single destination associated with the file server, confirming that the analysis concerns activity involving the network share.

The key part of the investigation is distinguishing ordinary file access from operations associated with encryption.

By examining `AccessMask` and then the `Accesses` field, I can distinguish two different behaviors:

- `ReadAttributes`, associated with the lower access mask, appears 11 times. This is consistent with reading file attributes without modifying the file.
- `DELETE` and `READ_CONTROL`, associated with the higher access masks, each appear 257 times. These operations indicate control and removal/renaming activity consistent with the ransomware's behavior.

I begin with the following search to examine the distinct access types associated with each target file.

```spl
index=botsv1 *.pdf* Source_Address="192.168.250.100"
| stats dc(Accesses) as num_accesses values(Accesses) as quali_accesses by Relative_Target_Name
```

By correlating each `Relative_Target_Name` with the observed access rights (`Accesses`), a clear distinction emerges.

A small group of 11 files shows all three types of access, while another group of 257 files shows only the operations associated with the ransomware routine.

This supports the conclusion that these are not simply file reads or duplicate log entries, but 257 distinct PDFs affected by the ransomware on the remote file server.

I then run the final search to obtain the count.

```spl
index=botsv1 *.pdf* Source_Address="192.168.250.100"
|stats dc(Accesses) as num_accesses values(Accesses) as quali_accesses by Relative_Target_Name
|stats count(Relative_Target_Name) as tot
```

**Result:** 257 distinct PDF files.

**Status:** Confirmed.

---

## Question #208 – Identify the ParentProcessId of the Initial Launch

**Question:**

The VBscript found in question 204 launches 121214.tmp. What is the ParentProcessId of this initial launch?

I revisit the search used in Question #204 and adapt it to investigate the execution of `121214.tmp`.

I add `ParentProcessId` to the output table and include `121214.tmp` and `cmd.exe` in the command-line search to identify the relevant execution.

```spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" host="we8105desk" EventCode=1 CommandLine=*121214.tmp* *cmd.exe
| table _time ParentImage Image CommandLine ParentProcessId
|sort _time
```

The search returns six events. Sorting them chronologically makes it easier to identify the activity described in the question and its corresponding parent process ID.

**Status:** Confirmed.

---

## Question #209 – Count the Encrypted TXT Files

**Question:**

The Cerber ransomware encrypts files located in Bob Smith's Windows profile. How many .txt files does it encrypt?

I have already investigated a similar file-encryption scenario while examining the PDF files.

I reuse the same analytical approach, adapting the search to include TXT files. I also specify the relevant process and replace `Relative_Target_Name` with `TargetFilename`.

```spl
index=botsv1 *.txt host=we8105desk source="WinEventLog:Microsoft-Windows-Sysmon/Operational" process="osk.exe" TargetFilename="*\\Users\\bob.smith.WAYNECORPINC\\*"
| stats count(TargetFilename)
```

The resulting count provides the number of TXT files matching the investigated activity.

**Status:** Confirmed.

---

## Question #210 – Identify the Downloaded Encryptor File

**Question:**

The malware downloads a file that contains the Cerber ransomware cryptor code. What is the name of that file?

Knowing the malicious website visited by the affected workstation, I can investigate the Suricata events associated with that domain and the workstation's source IP address.

I then display the `url` field to identify the downloaded resource.

```spl
index=botsv1 solidaritedeproximite.org sourcetype=suricata src="192.168.250.100"
|table url
```

The URL information provides the name of the file downloaded by the malware.

**Status:** Confirmed.

---

## Final Question – Identify the Obfuscation Technique

**Question:**

Now that you know the name of the ransomware's encryptor file, what obfuscation technique does it likely use?

Once the encryptor file format is known, identifying the likely obfuscation technique becomes a logical next step.

The original investigation notes do not include the specific technique or its final answer.

**Status:** Requires further documentation.

---

## Investigation Summary

This investigation examines several stages of the Cerber ransomware incident affecting Bob Smith's workstation:

1. Identification of the compromised workstation's IPv4 address.
2. Analysis of Suricata signatures associated with Cerber.
3. Examination of DNS activity and suspicious domains.
4. Investigation of the initial VBScript execution.
5. Identification of the USB key inserted by Bob Smith.
6. Discovery of the remote file server.
7. Analysis of PDF file activity associated with ransomware encryption.
8. Reconstruction of the process execution involving `121214.tmp`.
9. Examination of TXT file activity in Bob Smith's Windows profile.
10. Identification of the downloaded ransomware encryptor file.
11. Investigation of the encryptor's likely obfuscation technique.

The investigation combines endpoint telemetry, network connection events, DNS records, Suricata alerts, registry information, and file-access activity to reconstruct the incident and examine its impact.

The final obfuscation question remains open because the original notes do not document the specific technique.
