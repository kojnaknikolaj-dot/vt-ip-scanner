🔍 Threat Intel Scanner (VirusTotal API)

📋 Project Overview

This project is an automated Threat Intelligence tool designed to help SOC analysts quickly verify the reputation of suspicious IP addresses. Instead of manual lookups, it uses the VirusTotal V3 API to provide instant feedback on whether an IP is malicious, suspicious, or clean.

This is Project #4 in my Security Automation portfolio, showcasing integration with external cloud-based security services.

🛠️ Technical Features

External API Integration: Uses Python requests to interact with RESTful API endpoints.

JSON Transformation: Efficiently parses complex, nested JSON objects into actionable security reports.

Error Handling: Comprehensive management of HTTP status codes (401 Unauthorized, 429 Rate Limit, etc.).

Rate Limit Management: Implements timing logic (time.sleep) to comply with free-tier API restrictions.

💡 Why this matters for Red Hat / Honeywell

Modern SOCs rely on Enrichment. A raw IP in a log tells you nothing; knowing that 20 antivirus vendors flag it as a botnet C2 is actionable intelligence. This script proves the ability to:

Build tools that enrich raw security events.

Automate the "investigation" phase of incident response.

Work with industry-standard threat intelligence providers.

🚀 Getting Started

Requirements:

pip install requests


API Key: (everyone has his own key after registration, for free acc 15 seconds delay (```python time.sleep(15)```))

Register at VirusTotal.

Copy your API key and paste it into the API_KEY variable in the script.

Run:

```python python threat_intel_scanner.py```


Author: Coinac Nicolai

Focus: SOC Automation & Threat Hunting