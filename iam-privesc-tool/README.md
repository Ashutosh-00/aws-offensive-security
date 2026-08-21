# iam-privesc-tool

A small, readable boto3 tool that enumerates an AWS principal's IAM permissions and flags a
documented subset of known privilege-escalation methods.

> **This is deliberately not a better Pacu.** Pacu's `iam_privesc_scan`, PMapper (graph-based,
> ~77% detection on IAM Vulnerable), and Cloudsplaining already own automated scanning. The
> point of this tool is to *demonstrate understanding* — each detected method links to the
> policy statements that enable it and to a writeup of how the escalation actually works.
> Benchmarked honestly against [IAM Vulnerable](https://github.com/BishopFox/iam-vulnerable)'s
> 31 pathways, with the gaps versus the incumbents documented rather than hidden.

## What it does (current)

- Resolves the calling identity (`sts:GetCallerIdentity`).
- Pulls attached + inline managed policies for a user/role.
- Flattens allowed actions and checks them against a table of privesc **method signatures**
  (e.g. `iam:CreatePolicyVersion`, `iam:PassRole` + a compute-create action, `sts:AssumeRole`
  against an over-broad trust policy).
- Prints each candidate method with the enabling permissions and a one-line "why".

## What it does not do (yet)

- Resource/condition-aware evaluation (a wildcard-vs-scoped `Resource` changes exploitability).
- Cross-account trust-graph traversal (PMapper territory).
- Actually performing the escalation — this only *flags* paths.

## Usage

```bash
python enumerate.py --profile <aws-profile>        # against a scoped, disposable lab account
```

Run only against accounts you own (IAM Vulnerable / CloudGoat). Never against production.

## Roadmap

- [ ] Expand the method table toward the full 21–31 documented pathways.
- [ ] Add condition/resource awareness to cut false positives.
- [ ] Emit a Markdown report per principal for the writeups folder.
- [ ] Benchmark run against IAM Vulnerable with a scored comparison to Pacu/PMapper.
