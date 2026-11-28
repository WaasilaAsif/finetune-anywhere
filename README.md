# Shell command triage

Paste one bash, cmd or PowerShell command; get back JSON an analyst can act on, without sending the command to a cloud API:

```json
{"summary": "Silently deletes all Volume Shadow Copy backups.", "risk": "malicious", "technique": "T1490", "reason": "Deleting shadow copies prevents recovery and is a hallmark of ransomware."}
```

**User:** a SOC analyst or student triaging commands from logs or incident data that cannot leave the machine.

## Data

60 original MIT-licensed scenarios (40 train / 10 validation / 10 held-out eval) plus a 30-command `challenge.jsonl` held out for harder cases: caret and string-split obfuscation, base64 payloads (including encoded *benign* commands), official installers piped to `sh`, and a prompt-injection note inside a command. IPs are TEST-NET documentation ranges. `build_dataset.py` regenerates every file and computes base64 payloads so labels always match what the payload decodes to.

Labels: `risk` is benign / suspicious / malicious; `technique` is one MITRE ATT&CK ID or `null` when benign.

## Measure

`score.py` reports, per split: valid JSON with exact keys, risk label accuracy, exact ATT&CK ID accuracy, and how many benign commands were flagged malicious.

## Limitations

40 training examples cannot teach every ATT&CK ID; expect risk accuracy to improve far more than exact technique IDs on unseen techniques. Labels are one author's judgement; "suspicious" depends on context the model never sees.
