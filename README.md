# ⚡ ZAP-Lite

*ZAP-Lite* is a Python-based, educational Dynamic Application Security Testing (DAST) scanner. It was built as a course project to demonstrate the core architecture of industry-standard security tools like OWASP ZAP. 

This project is divided into two distinct halves that map directly to the Network and Information Security syllabus:
1. *Automated Vulnerability Detection* (SQL Injection)
2. *Programming Flaws & Secure Coding* (Cross-Site Scripting via insecure report generation)

---

## 🏗️ Architecture

ZAP-Lite is powered by a Flask backend orchestrated into three independent security modules:

### Half 1: Automated Scanning
- *🕷️ Crawler (Spider):* A BFS-based web crawler that navigates the target site (up to 2 levels deep). It extracts URLs, query parameters, and POST forms, identifying potential "injectable points."
- *🎯 Fuzzer (Active Scanner):* Takes the points found by the crawler and automatically injects an array of 26 SQL Injection payloads (including blind, time-based, and error-based attacks). It analyzes the server's HTTP responses in real-time to detect vulnerabilities.

### Half 2: Programming Flaws
- *📄 Reporter (Report Generator):* Illustrates that security tools themselves can contain vulnerabilities. It takes the scanner's raw findings and embeds them into a self-contained HTML report. This module features two distinct modes to demonstrate insecure vs. secure coding practices (Stored XSS).

---

## 🚀 How to Run

1. *Install Dependencies:*
   bash
   pip install -r requirements.txt
   

2. *Start the Vulnerable Test Server (DVWA-Lite):*
   (This provides a safe, offline sandbox to scan)
   bash
   python test_server.py
   
   Runs on http://localhost:9090

3. *Start the ZAP-Lite Scanner:*
   bash
   python app.py
   
   Runs on http://localhost:5001

4. Open http://localhost:5001 in your browser and enter http://localhost:9090 as the Target URL to begin the demonstration.

---
