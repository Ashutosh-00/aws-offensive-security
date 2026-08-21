# <Target> — <Scenario / Level>

**Target:** <flaws.cloud level N / CloudGoat scenario / IAM Vulnerable path>
**Date:** <YYYY-MM-DD>
**Starting position:** <what access you begin with — anonymous, low-priv IAM user, EC2 SSRF, …>
**Goal:** <what "win" means for this scenario>

---

## 1. Recon

What you enumerated and how. Commands and their meaningful output (redact account IDs / ARNs
where sensible). Note what the automated baseline would have found versus what needed a human.

```bash
# commands
```

## 2. The weakness

**What's wrong.** The specific misconfiguration or vulnerable permission, named precisely
(e.g. `iam:PassRole` + `lambda:CreateFunction`, a wildcard `Resource: *`, a public S3 ACL,
an over-broad AssumeRole trust policy). Link the IAM policy / config snippet.

## 3. Exploitation (proof of concept)

**Provable, reproducible impact.** The exact steps, and the PoC that demonstrates it — not a
raw alert but a working exploit. Include the command sequence and the evidence of success.

```bash
# PoC
```

## 4. Why it matters

The real-world impact in service terms: what an attacker gains, what data or control is
exposed, how it chains further. This is the part that turns a finding into a priority.

## 5. Remediation

**What to do about it.** The concrete fix, and how you'd validate the fix actually closes the
path ("resolved" is unproven until confirmed).

## 6. Notes

MITRE ATT&CK technique(s), the automation gap this exercised, and anything you'd feed back to
tooling so the human-only frontier narrows.
