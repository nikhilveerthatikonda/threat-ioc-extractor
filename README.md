# 🕵️‍♂️ Threat Intelligence IoC Extractor & Enricher

A lightweight Cyber Threat Intelligence (CTI) automation tool written in Python. This script parses unstructured text (such as threat advisories, blog posts, or incident reports), extracts Indicators of Compromise (IoCs) using Regular Expressions (Regex), and enriches IP indicators with real-time OSINT geolocation data.

---

## 🎯 Features

* **Automated IoC Mining:** Uses Regular Expression patterns to automatically identify and extract:
  * IPv4 Addresses
  * MD5 and SHA-256 Malware Hashes
  * Malicious Email Addresses
* **OSINT Data Enrichment:** Queries public IP geolocation APIs (`ip-api.com`) to enrich network indicators with Country, City, and ISP metadata.
* **Structured JSON Export:** Converts unstructured plain text into a categorized, machine-readable JSON format suitable for SIEM ingestion or threat hunting workflows.
* **Deduplication:** Automatically deduplicates extracted indicators to keep intelligence reports clean and concise.

---

## 📁 Repository Structure

```text
threat-ioc-extractor/
├── main.py              # Main extraction and API enrichment script
├── threat_report.txt    # Sample unstructured threat intelligence report
├── ioc_export.json      # Structured JSON intelligence output
└── README.md            # Project documentation
