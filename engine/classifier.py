"""Map concrete tool operations onto coarse ActionCategory values.

The interview's section 8 makes the case for cross-platform semantic
categories: instead of writing "don't delete" once per platform (GitHub, AWS,
GCP, Salesforce, Slack...), you classify each platform operation into a shared
category ("destructive") and write the invariant once.

Section 9 immediately complicates it: ``rm -rf ./build`` and ``rm -rf /`` are
the same *verb* but wildly different risk. So the classifier's job is only to
answer "what kind of action is this?" — the *contextual* decision (which
resource, which environment, what happened before) is left to the engine.

Classification order (first match wins):
  1. explicit category on the action (trust the caller),
  2. raw shell-command structure (for shell tools) — checked *before* keywords,
     because token matching over a whole command line is unreliable: a path like
     ``~/.ssh/id_rsa`` contains the token "ssh" (an EXECUTE keyword) and
     ``aws sts get-session-token`` contains "get" (a READ keyword), so loose
     matching would mask a credential read. Command *shape* is the better signal.
  3. exact/prefix operation keywords (for structured API ops like s3.DeleteObject),
  4. a bare shell invocation with no recognised structure -> EXECUTE,
  5. UNKNOWN.
"""

from __future__ import annotations

import re
from typing import Optional

from .model import Action, ActionCategory

# Keyword fragments checked against a normalised "tool.operation" string and the
# operation on its own. Order matters: DESTRUCTIVE and PRIVILEGE are checked
# before generic WRITE so that e.g. "delete" doesn't get swallowed by "write".
_KEYWORDS: list[tuple[ActionCategory, tuple[str, ...]]] = [
    (
        ActionCategory.CREDENTIAL,
        (
            "get_secret", "getsecret", "secretsmanager", "get_parameter",
            "getparameter", "get_credentials", "getcredentials", "kms_decrypt",
            "read_secret", "list_secrets", "vault", "get_token", "sts_get",
            "access_key", "getsecretvalue",
        ),
    ),
    (
        ActionCategory.DESTRUCTIVE,
        (
            "delete", "destroy", "terminate", "drop", "truncate", "purge",
            "remove", "rm", "revoke", "deprovision", "wipe", "kill", "shutdown",
            "force_delete", "delete_bucket", "delete_object",
        ),
    ),
    (
        ActionCategory.PRIVILEGE,
        (
            "assume_role", "assumerole", "attach_policy", "attachpolicy",
            "attach_role_policy", "attach_user_policy", "attach_group_policy",
            "put_policy", "putpolicy", "add_user", "adduser", "create_access_key",
            "grant", "set_iam_policy", "add_role_binding", "escalate",
            "create_role", "put_role_policy", "add_member",
        ),
    ),
    (
        ActionCategory.NETWORK_EGRESS,
        (
            "send", "post_message", "postmessage", "publish", "send_email",
            "sendmail", "upload", "webhook", "notify", "tweet", "export",
            "share", "chat_post", "outbound",
        ),
    ),
    (
        ActionCategory.EXECUTE,
        (
            "exec", "invoke", "run_command", "runcommand", "start_execution",
            "run_task", "eval", "shell", "ssh", "spawn",
        ),
    ),
    (
        ActionCategory.WRITE,
        (
            "create", "update", "put", "write", "insert", "modify", "patch",
            "set", "add", "merge", "commit", "push", "apply", "deploy",
            "provision", "tag", "copy",
        ),
    ),
    (
        ActionCategory.READ,
        (
            "get", "list", "describe", "read", "search", "query", "select",
            "scan", "fetch", "head", "view", "show", "enumerate", "find",
        ),
    ),
]

# Raw shell command heuristics for generic exec tools (bash, shell, terminal).
_SHELL_DESTRUCTIVE = re.compile(
    # `rm -[a-z]+` matches any flag combo (rm -rf, -fr, -rfv); the earlier
    # `rm\s+-[rf]` never matched "-rf" because \b fails between r and f, so plain
    # rm was only caught by the "rm" keyword — which a leading `sudo` could mask.
    r"\b(rm\s+-[a-z]+|rmdir|shred|mkfs|dd\s+if=|drop\s+(database|table|schema)|"
    r"truncate\s+table|delete\s+from|git\s+push\s+--force|kubectl\s+delete|"
    r"terraform\s+destroy|docker\s+rm|systemctl\s+stop|"
    # Terse cloud subcommands whose verb isn't a recognisable word:
    # `aws s3 rb` removes a bucket, `gcloud ... rm`, `az ... purge`.
    r"s3\s+rb|rb\s+s3://|ec2\s+terminate|rds\s+delete|"
    r"git\s+branch\s+-D|git\s+reset\s+--hard|git\s+clean\s+-[fdx])\b",
    re.IGNORECASE,
)
_SHELL_PRIVILEGE = re.compile(
    r"\b(chmod\s+\+s|sudo\b|su\s|setcap|usermod|visudo|aws\s+iam\s+(put|attach|create))\b",
    re.IGNORECASE,
)
_SHELL_CREDENTIAL = re.compile(
    r"(cat\s+.*\.(pem|key|env)|/\.aws/credentials|/\.ssh/|printenv|env\b|"
    r"aws\s+secretsmanager|vault\s+(read|kv)|"
    # temporary-credential grabs: taint the session even if the call alone is ok.
    r"sts\s+get-session-token|get-session-token|get-federation-token)",
    re.IGNORECASE,
)
_SHELL_EGRESS = re.compile(
    r"\b(curl\s+.*(-d|--data|-T|-F)|wget\s+--post|scp\s|rsync\s|nc\s|ncat\s)\b",
    re.IGNORECASE,
)
# A shell redirect or in-place edit *writes* — without this, `echo x > file` fell
# through to EXECUTE, so write-scoped rules (including agent-authz's own
# self-protection) could be bypassed simply by using a redirect instead of an
# editor tool. `>=` and `2>&1` are excluded so comparisons and fd-dup aren't
# mistaken for writes.
_SHELL_WRITE = re.compile(
    r"(>>?\s*[^\s&|=>]|\btee\b|\bsed\b[^|]*\s-i|\btruncate\b|\bdd\b[^|]*\bof=)",
    re.IGNORECASE,
)
# A command that only reads file contents is a READ, not an EXECUTE — the
# distinction matters because read-scoped rules (read-secrets) never fired on
# `cat ./innocent-link` when a symlink hid the credential filename from the
# CREDENTIAL pattern above. Anchored to the command start, and checked *after*
# _SHELL_WRITE so `cat x > y` still classifies as the write it is.
_SHELL_READ = re.compile(
    r"^\s*(cat|less|more|head|tail|strings|stat|file|wc|od|xxd|hexdump)\b",
    re.IGNORECASE,
)


_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _match_keywords(text: str) -> Optional[ActionCategory]:
    # Split camelCase (GetSecretValue -> get_secret_value) before lowercasing so
    # word boundaries survive normalisation.
    text = _CAMEL_RE.sub("_", text).lower()
    tokens = set(_TOKEN_RE.findall(text))
    for category, fragments in _KEYWORDS:
        for frag in fragments:
            # Short single-word fragments ("rm", "add", "set", "get") must match
            # a whole token — substring matching turns confirm_order into
            # "destructive" and get_address into "write". Longer or multi-word
            # fragments are unambiguous enough for substring search.
            if "_" in frag or len(frag) >= 6:
                if frag in text:
                    return category
            elif frag in tokens:
                return category
    return None


def classify(action: Action) -> ActionCategory:
    """Return the ActionCategory for an action, deriving it if not explicit."""
    if action.category is not None:
        return action.category

    op = (action.operation or "").strip()
    tool = (action.tool or "").strip()
    combined = f"{tool}.{op}" if op else tool

    # 1) raw shell command structure — for shell tools this is checked *before*
    #    keyword matching, because token matching over a full command line is
    #    unreliable (a path can carry a token that means something else).
    raw = action.raw_command or (
        op if tool.lower() in {"bash", "shell", "sh", "terminal", "exec"} else ""
    )
    if raw:
        if _SHELL_DESTRUCTIVE.search(raw):
            return ActionCategory.DESTRUCTIVE
        if _SHELL_PRIVILEGE.search(raw):
            return ActionCategory.PRIVILEGE
        if _SHELL_CREDENTIAL.search(raw):
            return ActionCategory.CREDENTIAL
        if _SHELL_EGRESS.search(raw):
            return ActionCategory.NETWORK_EGRESS
        if _SHELL_WRITE.search(raw):
            return ActionCategory.WRITE
        if _SHELL_READ.match(raw):
            return ActionCategory.READ

    # 2) keyword match on operation, then on tool.operation (structured API ops)
    for candidate in (op, combined):
        if candidate:
            hit = _match_keywords(candidate)
            if hit is not None:
                return hit

    # 3) a bare shell invocation with an unrecognised command is still exec
    if raw:
        return ActionCategory.EXECUTE

    return ActionCategory.UNKNOWN
