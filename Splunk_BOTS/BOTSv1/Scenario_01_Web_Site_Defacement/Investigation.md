
# BOTSv1 – Scenario 1: Web Site Defacement

## Investigation Overview

This investigation documents my analysis of Scenario 1 from Splunk's Boss of the SOC (BOTSv1).

The objective is to determine whether `www.imreallynotbatman.com`, hosted within Wayne Enterprises' IP address space, was compromised by the Po1s0n1vy group.

Rather than presenting a step-by-step tutorial, this journal focuses on my investigative reasoning: the decisions I make, the hypotheses I consider, the data I narrow down, and the pivots I use to follow the evidence.

**Tools:** Splunk, VirusTotal and external research sources.

---

## #101 – Identify the Vulnerability Scanner

**Question:**

What is the likely IPv4 address of someone from the Po1s0n1vy group scanning imreallynotbatman.com for web application vulnerabilities?

My first step is to narrow down the traffic to the information relevant to the incident.

```spl
index=botsv1 imreallynotbatman.com
```

The first thing I notice is that all events related to the incident occurred during August 2016. As a best practice, I narrow the time range to this period.

This query reduces the dataset to 72,856 events, which is still too many to reach a reliable conclusion. I run a statistical query to get an overview of the event distribution.

```spl
index=botsv1 imreallynotbatman.com
|stats count by src_ip dest_ip
|sort -count
```

I now have a table with five rows. One external IP address clearly stands out: it contacted an internal IP address that, at first glance, appears to be the IP address of our website.

This gives me an important initial overview of what happened, but I still do not have sufficient evidence to identify the activity I am looking for. I narrow the search further by simply adding the keyword `scan*`.

```spl
index=botsv1 imreallynotbatman.com scan*
|stats count by src_ip dest_ip
|sort -count
```

The results confirm the scanner's IP address and the website's IP address. I check the individual events for further verification.

**Investigative finding:** The scanner's IP address emerges from the correlation between source and destination IP addresses and the events associated with the scanning activity.

---

## #102 – Identify the Scanner Vendor

**Question:**

What company created the web vulnerability scanner used by Po1s0n1vy? Type the company name.

The answer can be found in the events already under investigation, specifically in the `src_headers` field.

---

## #103 – Identify the Content Management System

**Question:**

What content management system is imreallynotbatman.com likely using?

Answer guidance: Please do not include punctuation such as . , ! ? in your answer. We are looking for alpha characters only.

The answer can be found in the events already under investigation, specifically in the `uri` field. If you have some experience with these technologies, you will recognize it immediately: it is a good content management system.

---

## #104 – Identify the Defacement File

**Question:**

What is the name of the file that defaced the imreallynotbatman.com website? Please submit only the name of the file with extension?

Answer guidance: For example "notepad.exe" or "favicon.ico"

This question is particularly tricky, but once the answer is identified, the sequence of events becomes much clearer.

I decided to go back to the initial query. At this point, I want to obtain a visual and chronological overview of the activity.

```spl
index=botsv1 imreallynotbatman.com 
|table _time src_ip dest_ip
|timechart count(dest_ip) by src_ip
```

This query creates a time series counting events with a value present in the `dest_ip` field, breaking down the count by each source IP address (`src_ip`) over time. I then visualize the results using a line chart.

At this point, I know that the relevant events took place on August 10. As a best practice, I narrow the time range even further.

Three actors clearly stand out as having performed actions. The second external IP address appears to be the most suspicious, as it shows a spike a few minutes after the scanning activity. I decide to inspect its `http-method=post` events.

```spl
index=botsv1 imreallynotbatman.com src_ip=#SUSPICIOUS_IP# http_method=POST
```

By examining the events, I identify a brute force attack. This indicates that the defacement was carried out from inside the network, using the internal IP address, after the compromise.

I repeat the search, changing the `src_ip`.

The results now contain 5,196 events, which is still too many. I remove the website's text search, since it no longer makes sense when investigating activity originating from inside the server. I also remove `http-method`, as the external injection logic no longer applies, and search by `sourcetype`.

```spl
index=botsv1 src_ip=#SUSPICIOUS_IP# sourcetype="stream:http"
```

I have narrowed the dataset down to eight events. I make them easier to read with a table.

```spl
index=botsv1 src_ip=#SUSPICIOUS_IP# sourcetype="stream:http"
|table _time uri site
```

---

## #105 – Identify the Dynamic DNS Domain

**Question:**

This attack used dynamic DNS to resolve to the malicious IP. What fully qualified domain name (FQDN) is associated with this attack?

The answer can be found in the `site` field of the table created during the previous investigation step.

---

## #106 – Identify the Pre-staged Attack Infrastructure

**Question:**

What IPv4 address has Po1s0n1vy tied to domains that are pre-staged to attack Wayne Enterprises?

The previous searches and investigative pivots have already provided the answer to this question.

---

## #108 – Identify the Brute Force Source

**Question:**

What IPv4 address is likely attempting a brute force password attack against imreallynotbatman.com?

The previous searches and investigative pivots have already provided the answer to this question.

---

## #109 – Identify the Uploaded Executable

**Question:**

What is the name of the executable uploaded by Po1s0n1vy?

Answer guidance: Please include file extension. (For example, "notepad.exe" or "favicon.ico")

```spl
index=botsv1 *.exe http_method=POST
```

This search returns eight events, and the malicious one is clearly identifiable.

---

## #110 – Identify the Executable MD5

**Question:**

What is the MD5 hash of the executable uploaded?

I searched for the filename on VirusTotal to retrieve the corresponding hash.

---

## #111 – Research the Spear Phishing Malware

**Question:**

GCPD reported that common TTPs (Tactics, Techniques, Procedures) for the Po1s0n1vy APT group, if initial compromise fails, is to send a spear phishing email with custom malware attached to their intended target. This malware is usually connected to Po1s0n1vys initial attack infrastructure. Using research techniques, provide the SHA256 hash of this malware.

Unfortunately, this version of Boss of the SOC is old and has been discontinued. I could not find the required information using the available sources, so I relied on external research.

---

## #112 – Identify the Malware Hex Code

**Question:**

What special hex code is associated with the customized malware discussed in question 111?

Answer guidance: It's not in Splunk!!

I found the information I was looking for on VirusTotal.

---

## #114 – Identify the First Brute Force Password

**Question:**

What was the first brute force password used?

Brute force investigations remain among my favorite types of analysis.

Since I already know the source and destination IP addresses, I can build a readable table of the activity.

```spl
index=botsv1 dest_ip=192.168.* sourcetype="stream:http" http_method=POST form_data="*passwd*" 
```

I extract the fields I am interested in using `rex` and create a table.

```spl
index=botsv1 dest_ip=192.168.* sourcetype="stream:http" http_method=POST form_data="*passwd*"
|rex field=form_data "passwd=(?<password>[\w]+)"
|rex field=form_data "username=(?<user>[\w]+)"
|table _time password user
|sort _time
```

---

## #115 – Identify the Coldplay Password

**Question:**

One of the passwords in the brute force attack is James Brodsky's favorite Coldplay song. We are looking for a six character word on this one. Which is it?

I need to use external sources to look up Coldplay song titles containing six letters. The result seems fairly obvious.

For demonstration purposes, I create a query to search for the password.

```spl
index=botsv1 dest_ip=192.168.* sourcetype="stream:http" http_method=POST form_data="*passwd*" 
|rex field=form_data "passwd=(?<password>[\w]+)"
|rex field=form_data "username=(?<user>[\w]+)"
|eval lung=len(password)
|search password = "yellow" AND  lung=6
|table _time password user lung
|sort _time
```

The `lung = 6` condition was entirely unnecessary.

---

## #116 – Identify the Correct Admin Password

**Question:**

What was the correct password for admin access to the content management system running "imreallynotbatman.com"?

I perform a quick check for possible password spraying by counting the usernames used.

```spl
index=botsv1 dest_ip=192.168.* sourcetype="stream:http" http_method=POST form_data="*passwd*" 
|rex field=form_data "passwd=(?<password>[\w]+)"
|rex field=form_data "username=(?<user>[\w]+)"
|eval lung=len(password)
|table _time password user lung
|stats count by user
```

I confirm that no other username was used. Therefore, I check whether any password appears twice: once during the brute force attempt and once during the successful access.

Using the same password twice during a brute force attack would be a mistake and a waste of time.

```spl
index=botsv1 dest_ip=192.168.* sourcetype="stream:http" http_method=POST form_data="*passwd*" 
|rex field=form_data "passwd=(?<password>[\w]+)"
|rex field=form_data "username=(?<user>[\w]+)"
|eval lung=len(password)
|table _time password user lung
|stats count by password
|sort -count
```

---

## #117 – Calculate the Average Password Length

**Question:**

What was the average password length used in the password brute forcing attempt?

Answer guidance: Round to closest whole integer. For example "5" not "5.23213"

```spl
index=botsv1 dest_ip=192.168.* sourcetype="stream:http" http_method=POST form_data="*passwd*" 
|rex field=form_data "passwd=(?<password>[\w]+)"
|rex field=form_data "username=(?<user>[\w]+)"
|eval lung=len(password)
|table _time password user lung
|stats avg(lung) as media
|eval media = round(media, 0)
```

This is a small adjustment to the previous statistical query: the rounding could have been done mentally, but I used the `round` function for demonstration purposes.

---

## #118 – Calculate the Time Between Discovery and Compromise

**Question:**

How many seconds elapsed between the time the brute force password scan identified the correct password and the compromised login?

Answer guidance: Round to 2 decimal places.

```spl
index=botsv1 dest_ip=192.168.* sourcetype="stream:http" http_method=POST form_data="*passwd*" 
|rex field=form_data "passwd=(?<password>[\w]+)"
|rex field=form_data "username=(?<user>[\w]+)"
|table _time password user
|search password = #PASSWORD#
|transaction password
|eval duration = round(duration, 2)
```

---

## #119 – Count the Unique Passwords

**Question:**

How many unique passwords were attempted in the brute force attempt?

The answer has already emerged throughout the previous investigation steps. I write a query here for completeness.

```spl
index=botsv1 dest_ip=192.168.* sourcetype="stream:http" http_method=POST form_data="*passwd*" 
|rex field=form_data "passwd=(?<password>[\w]+)"
|rex field=form_data "username=(?<user>[\w]+)"
|table _time password user
|dedup password
|stats count(password) as n
|stats sum(n) as total
```

---

## Final Thoughts

The investigation follows the evidence from the initial web vulnerability scan to the brute force activity and the subsequent compromise.

The focus of this journal is not simply the final answers, but the reasoning behind each investigative pivot: starting with a broad view of the traffic, identifying suspicious activity, narrowing the time range and source addresses, and then examining the HTTP events and credentials involved.

**End of investigation.**
