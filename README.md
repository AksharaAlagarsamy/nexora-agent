# Nexora DLP — Agent

Runs on every monitored PC. Detects USB activity, scans files,
blocks sensitive transfers, and ships all events to the Nexora Server.

## Setup

1. Create virtual environment:
   python -m venv venv
   venv\Scripts\activate

2. Install dependencies:
   pip install -r requirements.txt

3. Edit .env — set your server IP:
   NEXORA_SERVER_URL=http://YOUR_SERVER_IP:5050

4. Run:
   python -m agent.main

## What it does
- Detects USB insert/remove
- Monitors file copy/modify/delete
- Scans for PAN, Aadhaar, credit card data
- Blocks and deletes sensitive files from USB
- Shows Windows popup notification
- Ships all events to Nexora Server
