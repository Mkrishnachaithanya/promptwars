"""Deterministic scam-pattern rules for Indian scams. Runs before and alongside the AI."""
import re
from collections import defaultdict

# (category, regex, weight, plain-English reason, hard_scam)
RULES = [
    ("digital_arrest", r"digital(ly)?\s+arrest", 10, "Mentions a 'digital arrest'. This does not exist in Indian law.", True),
    ("digital_arrest", r"\b(cbi|enforcement directorate|narcotics|customs officer|cyber ?crime (branch|cell)|arrest warrant|money laundering)\b", 3, "Claims to be police or a government agency.", False),
    ("digital_arrest", r"safe account|rbi account|verification (amount|fee)", 5, "Asks you to move money to a 'safe' or 'verification' account.", False),
    ("digital_arrest", r"(do not|don'?t) (tell|inform|disconnect)|stay on the (line|call)|keep this (a )?(secret|confidential)", 4, "Tells you to keep it secret or stay on the call.", False),
    ("kyc_bank", r"kyc.{0,40}(expire|update|pending|suspend|block)|(account|card|sim).{0,30}(blocked|suspended|freeze|frozen|deactivat)|pan.{0,20}(update|expire|block)", 4, "Threatens to block your account or card unless you act.", False),
    ("otp_remote", r"(share|send|tell|give|provide).{0,25}(otp|upi pin|cvv|pin)|\b(anydesk|teamviewer|quicksupport|screen ?share)\b", 5, "Asks for an OTP or PIN, or for remote access to your phone.", False),
    ("courier", r"(fedex|dhl|blue ?dart|india post|courier|parcel|package).{0,60}(customs|seized|held|illegal|drugs|fee|undelivered)", 4, "Says a parcel is stuck or illegal and asks for money.", False),
    ("job_investment", r"(registration|training|kit|security|joining) (fee|deposit|charges)", 4, "Job offer that asks you to pay a fee first.", False),
    ("job_investment", r"work from home.{0,60}(per day|daily|salary)|earn.{0,25}(daily|per day)|telegram.{0,40}(task|job|group)|like.{0,20}(video|youtube).{0,30}earn", 4, "Job offer that asks for a fee or promises easy daily money.", False),
    ("job_investment", r"guaranteed (returns?|profit)|double your money|insider tip|vip (group|trading)|100% profit|risk[- ]free", 4, "Promises guaranteed profit.", False),
    ("family_emergency", r"(new|changed) number.{0,60}(send|transfer|pay|urgent)|(mom|dad|papa|mummy|beta|bhai).{0,40}(accident|hospital|arrested|jail).{0,60}(money|pay|send|transfer)", 4, "Pretends to be a relative in an emergency and asks for money.", False),
    ("other_scam", r"you (have )?won|lottery|lucky draw|\bkbc\b|claim your (prize|reward|refund)", 3, "Claims you won a prize or refund.", False),
    ("other_scam", r"bit\.ly|tinyurl|cutt\.ly|is\.gd|\bt\.co/|\.apk\b", 3, "Contains a shortened link or an app file (.apk).", False),
    ("other_scam", r"within \d+ ?(hours?|minutes?|mins?)|immediately|urgent|last chance|final notice|today only", 1, "Creates false urgency.", False),
]

def scan(text: str) -> dict:
    flags, by_type, score, hard = [], defaultdict(int), 0, False
    for cat, pattern, weight, reason, is_hard in RULES:
        if re.search(pattern, text or "", re.I):
            flags.append(reason)
            by_type[cat] += weight
            score += weight
            hard = hard or is_hard
    top = max(by_type, key=by_type.get) if by_type else "none"
    if score >= 6 or hard:
        verdict = "SCAM"
    elif score >= 3:
        verdict = "SUSPICIOUS"
    else:
        verdict = "LIKELY_SAFE"
    return {"verdict": verdict, "score": score, "flags": flags, "scam_type": top}
