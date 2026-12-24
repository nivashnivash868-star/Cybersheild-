"""Run from backend with python -m scripts.evaluate_phishing [labelled.jsonl].

Each local JSONL row needs a text string and an integer label (0 benign, 1 phishing).
Only aggregate counts are printed. The built-in examples are synthetic regression cases.
"""
import json
import sys

from app.services.phishing_engine import phishing_detector

BENIGN = [
    "Thanks for the notes. See you in the morning.",
    "Please check the new holiday calendar at https://calendar.example/dec",
    "The maintenance report is attached for review.",
    "Your invoice payment was received. Thank you for your business.",
    "Security tip: Never share your OTP code with anyone.",
    "The gift card policy is in the company handbook.",
    "Join tomorrow's two-factor authentication workshop.",
    "Urgent care hours have changed. See https://health.example/hours",
    "Our team reviewed the wire transfer policy at the meeting.",
    "Payroll direct deposit training is available in the HR portal.",
    "Please submit your project milestones on Friday.",
    "The cafeteria will close immediately after the last exam.",
    "Do not send your password by email.",
    "Thanks for your feedback about the W-2 form.",
    "Download the lecture slides at https://college.example/notes",
    "Reminder: your parcel is available for pickup at reception.",
]
PHISHING = [
    "Reply with your verification code so we can restore your mailbox.",
    "Urgent, confirm your password to avoid losing access.",
    "Buy gift cards for the director and send the numbers today.",
    "Account suspended. Verify your account at https://id.example/check",
    "Forward your OTP to release the parcel from customs.",
    "Final notice, login here to renew your access https://renew.example",
    "To restore access, enter your banking PIN on the form below.",
    "Please make a wire transfer today. Keep this confidential.",
    "Send me your recovery phrase to unlock the wallet.",
    "Click https://box.example to claim a refund before it expires.",
    "Please pay the overdue invoice immediately via https://pay.example",
    "Re-enter your password to continue reading your payslip.",
    "Your account will be disabled. Sign in now at https://staff.example/login",
    "Urgent payroll request. Change my direct deposit to this new bank.",
    "Please share your one-time code to finish verifying your identity.",
    "An unpaid delivery fee is pending. Pay now https://ship.example/fee",
]


def dataset(path=None):
    if not path:
        for label, items in enumerate((BENIGN, PHISHING)):
            for text in items:
                yield text, label
        return
    with open(path, encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            row = json.loads(line)
            if (type(row.get("label")) is not int or row["label"] not in (0, 1)
                    or not isinstance(row.get("text"), str) or not 0 < len(row["text"]) <= 50000):
                raise ValueError(f"Invalid labelled row {number}")
            yield row["text"], row["label"]


def evaluate(rows):
    tp = fp = tn = fn = 0
    for text, label in rows:
        flagged = phishing_detector.analyze_message(text, "email").risk_score >= 35
        tp += flagged and label == 1
        fp += flagged and label == 0
        tn += not flagged and label == 0
        fn += not flagged and label == 1

    def ratio(n, d):
        return round(n / d, 4) if d else None

    return dict(threshold=35, samples=tp + fp + tn + fn, tp=tp, fp=fp, tn=tn, fn=fn,
                precision=ratio(tp, tp + fp), recall=ratio(tp, tp + fn),
                f1=ratio(2 * tp, 2 * tp + fp + fn), accuracy=ratio(tp + tn, tp + fp + tn + fn))


if __name__ == "__main__":
    print(json.dumps(evaluate(dataset(sys.argv[1] if len(sys.argv) > 1 else None)), indent=2))
