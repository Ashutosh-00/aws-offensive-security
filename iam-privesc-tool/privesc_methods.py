"""Signatures for a documented subset of AWS IAM privilege-escalation methods.

Each method is a required set of IAM actions that, if all allowed for a principal, enables a
known escalation path. This is intentionally permission-only (no resource/condition analysis
yet) — see README for the honest limitations versus Pacu / PMapper.

References: Rhino Security Labs' 21 IAM privesc methods; BishopFox IAM Vulnerable (31 paths).
Expand this table as you work through the labs — that is the point of the exercise.
"""

# method_id -> (required actions, one-line why)
METHODS = {
    "CreatePolicyVersion": (
        {"iam:CreatePolicyVersion"},
        "Set a new default version on a managed policy you can edit -> grant yourself *.",
    ),
    "SetExistingDefaultPolicyVersion": (
        {"iam:SetDefaultPolicyVersion"},
        "Roll a managed policy back to an older, more-permissive version.",
    ),
    "CreateAccessKey": (
        {"iam:CreateAccessKey"},
        "Mint access keys for a more-privileged user you can target.",
    ),
    "CreateLoginProfile": (
        {"iam:CreateLoginProfile"},
        "Set a console password on a privileged user with no existing profile.",
    ),
    "UpdateLoginProfile": (
        {"iam:UpdateLoginProfile"},
        "Reset a privileged user's console password.",
    ),
    "AttachUserPolicy": (
        {"iam:AttachUserPolicy"},
        "Attach AdministratorAccess (or similar) directly to yourself.",
    ),
    "PutUserPolicy": (
        {"iam:PutUserPolicy"},
        "Inline an allow-* policy onto your own user.",
    ),
    "AddUserToGroup": (
        {"iam:AddUserToGroup"},
        "Join a group that already holds elevated permissions.",
    ),
    "PassRole_Lambda": (
        {"iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"},
        "Pass a privileged role to a Lambda you create, then invoke it.",
    ),
    "PassRole_EC2": (
        {"iam:PassRole", "ec2:RunInstances"},
        "Launch EC2 with a privileged instance profile and read its credentials.",
    ),
    "PassRole_Glue": (
        {"iam:PassRole", "glue:CreateDevEndpoint"},
        "Pass a privileged role to a Glue dev endpoint you control.",
    ),
    "UpdateAssumeRolePolicy": (
        {"iam:UpdateAssumeRolePolicy", "sts:AssumeRole"},
        "Rewrite a privileged role's trust policy to trust you, then assume it.",
    ),
}


def flag_methods(allowed_actions):
    """Return [(method_id, why)] for every method whose required actions are all allowed.

    `allowed_actions` is a set of concrete action strings; callers should pre-expand wildcards
    (e.g. 'iam:*' -> the iam actions you care about) before calling.
    """
    hits = []
    for method_id, (required, why) in METHODS.items():
        if required.issubset(allowed_actions):
            hits.append((method_id, why))
    return hits
