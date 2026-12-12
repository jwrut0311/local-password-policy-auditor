import csv
from datetime import datetime, timezone

MAX_AGE_DAYS = 120
INPUT_FILE = "raw_users.csv"
OUTPUT_FILE = "poam_password_findings.csv"

def parse_date(raw):
    for fmt in ("%m/%d/%Y %H:%M:%S", "%m/%d/%Y %I:%M:%S %p"):
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return datetime.fromisoformat(raw.replace("Z", "+00:00"))

def main():
    now = datetime.now(timezone.utc)
    findings = []
    with open(INPUT_FILE, mode="r", encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            if row.get("Enabled", "").strip().lower() != "true":
                continue
            last_set_raw = (row.get("PasswordLastSet") or "").strip()
            if not last_set_raw:
                findings.append({**row, "PasswordAgeDays": "NEVER_SET", "Finding": "No PasswordLastSet recorded (IA-5)"})
                continue
            last_set = parse_date(last_set_raw)
            if last_set.tzinfo is None:
                last_set = last_set.replace(tzinfo=timezone.utc)
            age_days = (now - last_set).days
            if age_days > MAX_AGE_DAYS:
                findings.append({**row, "PasswordAgeDays": age_days, "Finding": f"Password age {age_days}d exceeds {MAX_AGE_DAYS}d policy (IA-5)"})
    print(f"Audit complete. Non-compliant active accounts: {len(findings)}")
    for item in findings:
        acct = item.get("Name")
        msg = item.get("Finding")
        print(f" - {acct}: {msg}")
    if findings:
        fieldnames = list(findings[0].keys())
        with open(OUTPUT_FILE, mode="w", encoding="utf-8", newline="") as out:
            writer = csv.DictWriter(out, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(findings)

if __name__ == "__main__":
    main()
