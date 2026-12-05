# Fraud Shield

Paste a suspicious message (or add a screenshot) and get a clear verdict in plain English, plus exactly what to do next, before you reply or pay.

## The Problem
AI-powered scams in India increasingly reach elderly parents, first-time smartphone users, students, and job seekers through urgent WhatsApp messages, SMS alerts, and phone calls (such as fake "digital arrest" calls, KYC expiry links, held-parcel fees, and paid task-job offers). When people feel scared and rushed, they need an immediate, plain-English answer before losing money or sharing OTPs.

## Approach (Fighting Scams at the Approach Stage)
Fraud Shield intercepts scams **before** any money or sensitive data is shared. Users paste a suspicious message or upload a screenshot—no login required—and immediately receive:
- A colour-coded verdict with a clear text label (`SCAM`, `SUSPICIOUS`, or `LIKELY_SAFE`)
- Plain-English red flags explaining *why*
- Numbered, verified next steps
- A one-tap **"Warn my family on WhatsApp"** button and a persistent **1930** helpline banner

## Architecture
1. **Deterministic Scam-Pattern Rules (`rules.py`):** Regex rules tuned for Indian scam patterns (`digital_arrest`, `kyc_bank`, `courier`, `job_investment`, `otp_remote`, `family_emergency`, `other_scam`). Any mention of `"digital arrest"` is an automatic `SCAM`. Score `>= 6` → `SCAM`, `>= 3` → `SUSPICIOUS`, otherwise `LIKELY_SAFE`.
2. **Gemini Multimodal Analysis (`main.py`):** Uses Google Gemini (`google-genai` SDK, default `gemini-2.5-flash` via `GEMINI_MODEL`) to inspect text and screenshots, extract screenshot text, and return structured JSON (`verdict`, `scam_type`, short `summary`, max 3 `red_flags`, and `extracted_text`). The message is explicitly marked as untrusted data so prompt-injection instructions inside it are ignored. Rules also run on the combined text + `extracted_text`.
3. **Safer-Result-Wins & Fixed Safe Advice:** Final verdict is the more severe of the rules verdict and Gemini verdict. Action steps are fixed, pre-written guidance per scam type (hang up, never share OTP/PIN, never pay under pressure, check official apps only, call **1930** or report at `cybercrime.gov.in`)—never AI-generated.
4. **Graceful Fallback:** If `GEMINI_API_KEY` is missing or the Gemini call fails, Fraud Shield automatically falls back to `Scam-pattern rules only` without breaking.

## Run Locally
```bash
pip install -r requirements.txt
export GEMINI_API_KEY=your_key      # Windows PowerShell: $env:GEMINI_API_KEY="your_key"
uvicorn main:app --reload
```
Open http://localhost:8000 (health check at `/health`).

## Deploy on Render
- **Build Command:** `pip install -r requirements.txt`
- **Start Command:** `uvicorn main:app --host 0.0.0.0 --port $PORT`
- **Environment Variables:** `GEMINI_API_KEY` (required for AI analysis; optional `GEMINI_MODEL`, defaults to `gemini-2.5-flash`)

## Limitations
- Guidance only, not a legal or bank decision.
- Always verify directly through official bank/courier apps or the number printed on your card.
- If you already sent money or shared an OTP, call **1930** immediately or report at [cybercrime.gov.in](https://cybercrime.gov.in).
