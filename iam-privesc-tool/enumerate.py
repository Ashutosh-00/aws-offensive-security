#!/usr/bin/env python3
"""Enumerate an AWS principal's IAM permissions and flag candidate privilege-escalation paths.

Permission-only analysis (no resource/condition evaluation yet). Run ONLY against disposable
lab accounts you own (IAM Vulnerable, CloudGoat). See README for scope and honest limitations.

Usage:
    python enumerate.py [--profile NAME] [--region REGION]
"""
import argparse
import json
import sys

try:
    import boto3
    from botocore.exceptions import ClientError, NoCredentialsError
except ImportError:
    sys.exit("boto3 required:  pip install boto3")

from privesc_methods import flag_methods


def statements(policy_doc):
    """Yield statements from a policy document, tolerating single-statement dicts."""
    stmts = policy_doc.get("Statement", [])
    return stmts if isinstance(stmts, list) else [stmts]


def allowed_actions_from(policy_doc):
    """Collect Allow actions from a policy document into a set (wildcards kept verbatim)."""
    actions = set()
    for st in statements(policy_doc):
        if st.get("Effect") != "Allow":
            continue
        acts = st.get("Action", [])
        actions.update(acts if isinstance(acts, list) else [acts])
    return actions


def user_allowed_actions(iam, user):
    """Union of allowed actions across a user's attached-managed and inline policies."""
    actions = set()
    for pol in iam.list_attached_user_policies(UserName=user)["AttachedPolicies"]:
        meta = iam.get_policy(PolicyArn=pol["PolicyArn"])["Policy"]
        ver = iam.get_policy_version(
            PolicyArn=pol["PolicyArn"], VersionId=meta["DefaultVersionId"]
        )["PolicyVersion"]
        actions |= allowed_actions_from(ver["Document"])
    for name in iam.list_user_policies(UserName=user)["PolicyNames"]:
        doc = iam.get_user_policy(UserName=user, PolicyName=name)["PolicyDocument"]
        actions |= allowed_actions_from(doc)
    return actions


def expand_wildcards(actions):
    """Best-effort: if a broad wildcard is present, treat all method-required actions as allowed.

    Intentionally coarse — a real evaluator would resolve iam:* against the IAM action list.
    Documented as a limitation rather than silently over/under-reporting.
    """
    if "*" in actions or "iam:*" in actions:
        actions = set(actions)
        actions.add("_wildcard_note")
    return actions


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--profile", help="AWS profile (a disposable lab account)")
    ap.add_argument("--region", default="us-east-1")
    args = ap.parse_args()

    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    sts, iam = session.client("sts"), session.client("iam")

    try:
        ident = sts.get_caller_identity()
    except (NoCredentialsError, ClientError) as e:
        sys.exit(f"Could not resolve identity: {e}")

    arn = ident["Arn"]
    print(f"[*] Caller: {arn}")
    print(f"[*] Account: {ident['Account']}\n")

    if ":user/" not in arn:
        print("[!] Starter supports IAM users only for now (roles/assumed-roles: TODO).")
        return
    user = arn.split("/")[-1]

    try:
        actions = expand_wildcards(user_allowed_actions(iam, user))
    except ClientError as e:
        sys.exit(f"[!] Enumeration blocked (expected on low-priv principals): {e}")

    print(f"[*] Allowed actions observed ({len(actions)}):")
    print("    " + ", ".join(sorted(a for a in actions if a != "_wildcard_note")) or "    (none)")

    hits = flag_methods(actions)
    print(f"\n[*] Candidate privesc methods: {len(hits)}")
    for method_id, why in hits:
        print(f"  - {method_id}: {why}")
    if not hits:
        print("  (none flagged — or permissions are hidden behind wildcards/conditions)")

    print("\n[i] Permission-only analysis. Confirm each path against the target before "
          "claiming it — 'flagged' is not 'proven'.")


if __name__ == "__main__":
    main()
