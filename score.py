"""Score shell-command-triage outputs.

Three numbers per model, per split:
  valid_json  - output parses as JSON with exactly summary, risk, technique, reason
  risk        - risk label matches the reference (benign / suspicious / malicious)
  technique   - ATT&CK ID matches exactly (null must stay null)
Plus the false-alarm count: benign commands the model called malicious, the error
that makes analysts stop trusting a tool.

Usage:  python score.py comparison.json   (records from the notebook)
"""

import json
import sys
from collections import defaultdict

KEYS = {"summary", "risk", "technique", "reason"}


def parse(text):
    try:
        out = json.loads(text)
    except (ValueError, TypeError):
        return None
    return out if isinstance(out, dict) and set(out) == KEYS else None


def score(records, fields=("base_output", "finetuned_output")):
    table = {}
    for field in fields:
        per = defaultdict(lambda: defaultdict(int))
        for rec in records:
            if field not in rec:
                continue
            ref = json.loads(rec["reference"])
            out = parse(rec[field])
            for split in (rec.get("split", "eval"), "all"):
                s = per[split]
                s["n"] += 1
                s["valid_json"] += out is not None
                s["risk"] += bool(out) and out["risk"] == ref["risk"]
                s["technique"] += bool(out) and out["technique"] == ref["technique"]
                s["false_alarm"] += ref["risk"] == "benign" and bool(out) and out["risk"] == "malicious"
        table[field] = {k: dict(v) for k, v in per.items()}
    return table


def markdown(table):
    lines = ["| Model | Split | n | Valid JSON | Risk correct | ATT&CK ID correct | Benign flagged malicious |",
             "| --- | --- | --- | --- | --- | --- | --- |"]
    for field, splits in table.items():
        for split, s in sorted(splits.items()):
            n = s["n"]
            pct = lambda k: f"{s[k]}/{n} ({100 * s[k] / n:.0f}%)"
            lines.append(f"| {field.replace('_output', '')} | {split} | {n} | {pct('valid_json')} | "
                         f"{pct('risk')} | {pct('technique')} | {s['false_alarm']} |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    records = json.load(open(sys.argv[1]))
    fields = [f for f in records[0] if f.endswith("_output")]
    print(markdown(score(records, fields)))
