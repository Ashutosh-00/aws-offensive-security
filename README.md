# AWS Offensive Security

Cloud penetration testing portfolio — AWS attack writeups and IAM tooling, focused on the
part automation misses: turning candidate weaknesses into demonstrated, reproducible exploits.

> **Status: building.** Started 2026-08-20. This repo is the flagship artifact behind an
> application for an AWS-security penetration-testing role. Every writeup is real work I ran
> myself against intentionally-vulnerable targets; the status table below is honest about
> what is done versus in progress. **Nothing is claimed as complete until its writeup lands.**

---

## Why this repo exists

My AWS background so far is *defensive* — I traced an IAM privilege-escalation breach from
CloudTrail logs and hardened the environment (ENPM665). This repo is the offensive
counterpart: showing I can find and exploit the same class of misconfiguration, not just
detect it after the fact.

The format of each writeup mirrors how a finding should actually be delivered:
**what's wrong → why it matters → what to do about it**, with a reproducible proof of concept.

---

## Contents

| Area | What | Status |
|---|---|---|
| `writeups/flaws-cloud/` | flaws.cloud — level-by-level (S3, IAM, metadata) | [ ] in progress |
| `writeups/flaws2-cloud/` | flaws2.cloud — attacker + defender tracks | [ ] planned |
| `writeups/cloudgoat/` | CloudGoat scenarios (iam_privesc, cloud_breach_s3, …) | [ ] planned |
| `iam-privesc-tool/` | boto3 permission enumerator + privesc-path flagger | [ ] skeleton |

Ordered fastest-real-content-first: flaws.cloud is free and level-based, so it produces
genuine writeups quickly; CloudGoat and the tooling build depth afterward.

---

## Scope & safety

Every target here is intentionally vulnerable and either public training infrastructure
(flaws.cloud / flaws2.cloud) or self-deployed in my own AWS account (CloudGoat, IAM
Vulnerable). Nothing in this repo touches systems I do not own or am not explicitly invited
to test. No live credentials, keys, or loot are committed (see `.gitignore`).

---

## Reference

- HackTricks Cloud — AWS pentesting
- CloudGoat (Rhino Security Labs), flaws.cloud / flaws2.cloud (Summit Route)
- IAM Vulnerable (BishopFox) — Terraform, 31 privesc pathways
- Prior art acknowledged in the tool: Pacu, PMapper, Cloudsplaining

## Related work

- [`ad-attack-detection`](../ad-attack-detection) — AD attack techniques paired with detections
- [`decode-ai-security`](../decode-ai-security) — threat model of a GenAI clinical platform
- [`splunk-detection-lab`](../splunk-detection-lab) — detection-as-code

---

Ashutosh Paikaray · M.Eng Cybersecurity Engineering, University of Maryland
