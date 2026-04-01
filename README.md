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

## 🛡️ Demonstration Breakdown

### 1. SQL Injection (Error-Based & UNION)
When you scan the test server, ZAP-Lite will flag multiple *High-Severity Error-Based SQL Injections*. The fuzzer successfully triggers database syntax errors (by injecting characters like '), proving the server does not sanitize input.

* *Manual Exploitation (Data Dumping):* You can prove the severity of the scanner's finding by performing a UNION injection in your browser. Navigating to http://localhost:9090/products?category=-1 UNION SELECT id, name, email FROM users forces the server to dump the entire hidden users table directly onto the screen.

### 2. Stored Cross-Site Scripting (XSS)
After a scan completes, look at the *Report Generator* section. It contains two buttons:
* ❌ *Generate Vulnerable Report:* Takes raw database error traces (extracted by the Fuzzer) and writes them directly into the HTML structure. If a malicious server returned a <script> tag instead of an error, this report would execute that script on the security analyst's computer.
* ✅ *Generate Secure Report:* Demonstrates the patch. Before writing the HTML, all data is passed through Python's html.escape() function. This neutralizes the attack by converting dangerous HTML characters into harmless text, securing the scanning pipeline.

---
Disclaimer: ZAP-Lite is an educational tool. Only scan applications you have explicit, documented permission to test.
