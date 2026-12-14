# SPDX-License-Identifier: Apache-2.0
"""The checks a command prefix cannot express.

evaluate() returns the single worst Finding for a command line, or None.
Every Finding carries a severity from the scale in docs/POLICY.md; the
decision (allow, ask, deny) follows from it. The guard never emits allow
findings, so in practice a finding is moderate or high (ask) or severe or
critical (deny, a hand-off to the user).

approve() is the one place the guard allows: a command the static rules
would allow but for an option before the subcommand (`git -C <dir> status`)
or a read verb after an unknown service (`aws ec2 describe-instances`),
or an AWS profile or region set in front of an infrastructure tool
(`AWS_PROFILE=x kubectl get pods`). A static rule for those needs a `*`
before the subcommand (or before the tool), which also
matches any option inserted there, so Claude Code warns about it at every
start. The guard reads the option instead, and allows only what it can
see. Claude Code still applies every deny and ask rule over an allow from
a hook.
"""

import fnmatch
import glob
import os
import re
from dataclasses import dataclass

from . import containers
from .shell import (
    ANYTHING_SETTERS,
    CONTINUATION,
    DIR_CHANGERS,
    SETTERS,
    ParseError,
    lines,
    segments,
)

# severity -> (decision, rank). Higher rank wins when several fire. Kept in
# step with tools/render.py's SEVERITY map and docs/POLICY.md.
SEVERITY = {
    "read": ("allow", 0),
    "low": ("allow", 1),
    "moderate": ("ask", 2),
    "high": ("ask", 3),
    "severe": ("deny", 4),
    "critical": ("deny", 5),
}
HOOK_BYPASS_ENV = {"HUSKY": "0", "PRE_COMMIT_ALLOW_NO_CONFIG": None, "SKIP": None}

# Modes (docs/POLICY.md, "Modes"), named for who is there. hardened is the
# policy as written. supervised has the user driving, and asks only for what
# needs a judgment: what the guard cannot judge, and an AWS write, are no
# opinion, so the static rules and then Claude Code's auto mode classifier
# decide; the review flow's GitHub writes are allowed, as the gh broker limits
# them. unattended has nobody to answer a prompt, so whatever would ask is
# denied there, except the findings named below, which it allows. A finding is
# named by its key; the same table for the static rules is each rule's `modes`
# (tools/render.py). Every mode but hardened assumes the environment
# docs/POLICY.md describes around the agent (a broker that limits GitHub
# writes, an installed sandbox, no credentials), and the guard refuses
# supervised outside one (hooks/guard, held_mode()).
MODES = ("hardened", "supervised", "unattended")
MODE_SEVERITY = {
    "supervised": {
        # What the guard raises only because it cannot judge the line: a path
        # it cannot resolve (the sandbox confines writes and denies credential
        # reads), a line or a part of one it cannot read, and a yq expression
        # that names its own file. Nothing here is a judgment, so each is left
        # to the classifier.
        "unresolved-read": "low",
        "unresolved-write": "low",
        "parse": "low",
        "yq-load": "low",
        # No static rule allows an AWS write, so it reaches the classifier;
        # the static rules that ask for one (aws s3 cp...) still ask.
        "aws-write": "low",
        # A static rule allows gh api as a read, so a write the guard lets go
        # is allowed, not left to the classifier: the review flow's replies
        # and resolved threads, the only ones the gh broker passes.
        "graphql-mutation": "low",
        "gh-api-write": "low",
        # A repository named through an expansion: the gh broker holds writes
        # to the owners, and checks an upstream issue post itself. An upstream
        # write the guard can read still asks: what goes out under the user's
        # name is a judgment.
        "gh-repo-unresolved": "low",
    },
    "unattended": {
        "unresolved-read": "low",
        # The sandbox confines writes to the session's own folders.
        "unresolved-write": "low",
        # The development cycle: tags and releases, deleting a merged branch,
        # replying to and resolving review threads.
        "push-tags": "low",
        "branch-delete": "low",
        "graphql-mutation": "low",
        "gh-api-write": "low",
        # Opening, commenting on or editing an issue in a public repository
        # outside the user's owners, which the gh broker checks for anything
        # private and caps per day; any other upstream write stays denied.
        "gh-upstream-issue": "low",
        "gh-repo-unresolved": "low",
    },
}


@dataclass
class Finding:
    severity: str
    reason: str
    # Names the finding for MODE_SEVERITY; empty for one no mode changes.
    key: str = ""
    # The check that found it (`git`, `redirects`, `reader`...), set by
    # _check. A fixed word, never a path or a value from the line, so the ask
    # log (lib/agent_policy/asklog.py) can record it.
    check: str = ""
    # What the agent should do instead, where the guard knows a tool that
    # makes the same change safely; it replaces the hand-off to the user.
    instead: str = ""

    @property
    def decision(self):
        return SEVERITY[self.severity][0]

    @property
    def rank(self):
        return SEVERITY[self.severity][1]


def for_mode(finding, mode):
    """`finding` as `mode` sees it: moved to the severity MODE_SEVERITY gives
    its key, or, unattended, denied where it would ask."""
    severity = MODE_SEVERITY.get(mode, {}).get(finding.key)
    if severity:
        return Finding(severity, finding.reason, finding.key, finding.check, finding.instead)
    if mode == "unattended" and finding.decision == "ask":
        return Finding(
            "severe",
            f"{finding.reason} (unattended: nobody to ask)",
            finding.key,
            finding.check,
            finding.instead,
        )
    return finding


LINE_EXPORTERS = {"export", "declare", "typeset", "readonly", "local"}
NAMEREF_DECLARERS = {"declare", "typeset", "local"}
# Shell text that can assign a variable while it is expanded, in any word of
# any command. The guard does not take these apart (a name can be spelled
# with quotes, `HO""ME`, or nested, `a[HOME[b[0]]=1]`), so the form alone
# counts:
# - arithmetic: `$((...))`, `((...))`, the old `$[...]`;
# - a subscript, which is arithmetic too: `${a[...]}`, `a[...]=v`,
#   `([...]=v)`, `-v a[...]`;
# - a default that assigns: `${X:=v}`, `${X=v}`, or an offset that is
#   arithmetic, `${X:${Y:-0}+(HOME=1)}`. A `${` with any `=`, `[` or `(`
#   after it on its line counts, since a nested `}` can end a match early;
# - an arithmetic test inside `[[ ]]` (`-eq` and the like).
# It is matched on the line as the shell joins it, line continuations
# removed, so `$\<newline>{` is a `${`. The two forms that look past their
# opener do so once, from the first opener, so a long line costs a single
# pass rather than one per opener.
EXPANSION_SETTER = re.compile(r"\(\(|\$\[|\]\+?=|-v\s+\S*\[")
ARITHMETIC_TEST = re.compile(r"-(?:eq|ne|lt|le|gt|ge)\b")


def _expansion_sets(text):
    """Whether `text` holds an expansion that can assign a variable (see
    EXPANSION_SETTER above), in time linear in its length."""
    text = CONTINUATION.sub(r"\1", text)
    if EXPANSION_SETTER.search(text):
        return True
    test = text.find("[[")
    if test >= 0 and ARITHMETIC_TEST.search(text, test):
        return True
    for line in text.split("\n"):
        opener = line.find("${")
        if opener >= 0 and any(c in "[=(" for c in line[opener + 2 :]):
            return True
    return False


def _declares_untracked(seg):
    """Whether a declaration gives a name an attribute that makes a later
    assignment set something the guard does not follow: a nameref (`-n`) or
    an integer (`-i`, whose value is evaluated as arithmetic), alone or in a
    cluster such as `-rn`. Or may: an option or name the shell expands first
    (`declare "$N" H=HOME`) could be either. A value after `=` is only a
    value."""
    return seg.name in NAMEREF_DECLARERS and any(
        _expands([word.split("=", 1)[0]])
        or (word.startswith("-") and not word.startswith("--") and any(c in word[1:] for c in "ni"))
        for word in seg.words[1:]
    )


def evaluate(
    command, cwd, env=None, inspector=containers.inspect, mode="hardened", transcript=None
):
    """The worst finding on `command`, or None. `transcript` is the current
    session's own transcript, as the hook payload names it: the one file of
    its kind a command may read."""
    env = os.environ if env is None else env
    home = env.get("HOME", os.path.expanduser("~"))
    ctx = {
        "cwd": cwd or os.getcwd(),
        "home": home,
        "env": env,
        "inspect": inspector,
        "protected": containers.protected_paths(env),
        "gh_owners": gh_owners(env),
        "settings": policy_settings(env),
        "transcript": transcript if isinstance(transcript, str) and transcript else None,
    }
    unparsed = Finding(
        "high", "the command line could not be parsed, so it was not checked", "parse", "parse"
    )
    # A mode that leaves an unreadable line to the classifier still checks
    # every part of it the guard can read, so a deny written beside a part it
    # cannot read stays a deny.
    partial = for_mode(unparsed, mode).decision == "allow"
    try:
        segs = list(segments(command, cwd=ctx["cwd"], partial=partial))
    except ParseError:
        if not partial:
            return for_mode(unparsed, mode)
        segs = _by_line(command, ctx["cwd"])
    # The guard reads every path against the hook's cwd; a line that changes
    # directory leaves it unable to say where a relative path points.
    # A wrapper the parser peeled off (`env -C`, `sudo -D`) can change it too.
    ctx["moved"] = any(seg.name in DIR_CHANGERS or seg.wrapped for seg in segs)
    # A command that sets variables by a means this guard does not track
    # (set -a, printf -v, read, eval, source...).
    # A nameref (`declare -n H=HOME`) makes a later `H=...` set the variable
    # it names, which this guard does not follow either; nor does it follow
    # an expansion that assigns (`${a[HOME=1]}`, `$((HOME=1))`).
    ctx["sets_variables"] = _expansion_sets(command) or any(
        _declares_untracked(seg)
        if seg.name in LINE_EXPORTERS
        else seg.name in SETTERS or seg.name in ANYTHING_SETTERS or seg.name == "set"
        for seg in segs
    )
    # Variable names any command on the line assigns or exports, which a later
    # command on it may inherit.
    ctx["line_env"] = {
        # `NAME+=value` exports NAME too.
        word.split("=", 1)[0].rstrip("+")
        for seg in segs
        for word in (list(seg.env) + (seg.words[1:] if seg.name in LINE_EXPORTERS else []))
    }
    # Every value the line assigns to each name, in any of those forms.
    ctx["line_values"] = {}
    for seg in segs:
        assigned = list(seg.env.items()) + [
            tuple(word.split("=", 1))
            for word in (seg.words[1:] if seg.name in LINE_EXPORTERS else [])
            if "=" in word
        ]
        for name, value in assigned:
            ctx["line_values"].setdefault(name.rstrip("+"), []).append(value)
    # A line that sets HOME moves `~` for the shell but not for this guard,
    # which reads it with the hook's HOME, so it is no better than a cd.
    ctx["moved"] = ctx["moved"] or "HOME" in ctx["line_env"]
    # A setter this guard does not track (`printf -v HOME`, `read HOME`, a
    # nameref, an assigning expansion) can move `~` the same way, so neither
    # where a relative name nor where `~` points is known.
    ctx["home_unknown"] = ctx["moved"] or ctx["sets_variables"]
    if ctx["home_unknown"]:
        # A path could then be another session's transcript.
        ctx["transcript"] = None
    worst = None
    refused = 0
    for seg in segs:
        for finding in _check(seg, ctx):
            finding = for_mode(finding, mode)
            # A finding the mode allows is no opinion: the static rules decide.
            if finding.decision == "allow":
                continue
            refused += 1
            if worst is None or finding.rank > worst.rank:
                worst = finding
    # A safer tool makes only the change it names: with anything else on the
    # line refused too (an `mv` also removes its source), the hand-off stays.
    if worst is not None and worst.instead and refused > 1:
        worst = Finding(worst.severity, worst.reason, worst.key, worst.check)
    return worst


def _by_line(command, cwd):
    """The segments of every line of `command` that can be read, for a line
    that cannot be read whole. The shell runs each line before it
    reads the next, so a line before an unbalanced quote still runs."""
    # Each line is read after the readable ones before it, so a variable an
    # earlier line sets (`F=--force`) still reaches the line that uses it.
    readable = []
    for line in lines(command):
        try:
            list(segments("\n".join([*readable, line]), cwd=cwd, partial=True))
        except ParseError:
            continue
        readable.append(line)
    return list(segments("\n".join(readable), cwd=cwd, partial=True))


# Variables a command may set and still be approved: each only picks which
# AWS account or region a read goes to, for aws itself and for the tools that
# reach AWS through it (an EKS cluster's credentials, a Terraform backend).
# Nothing else, however harmless it looks:
#   AWS_PAGER names a program to run;
#   KUBECONFIG names a file whose exec plugin runs a program of its choosing;
#   ATMOS_IDENTITY=false switches atmos from the identity it was configured
#   with to whatever credentials the AWS SDK finds around it;
#   TF_* passes options (TF_CLI_ARGS_plan), plugin folders and providers'
#   own settings that a prefix rule never sees.
AWS_ENV = frozenset({"AWS_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION"})
APPROVE_ENV = dict.fromkeys(
    (
        "aws",
        "atmos",
        "terraform",
        "tofu",
        "kubectl",
        "helm",
        "eksctl",
        "helmfile",
        "kubeseal",
        "pluto",
    ),
    AWS_ENV,
)
# Options that run another program, swap the kubeconfig (for the same reason
# as KUBECONFIG above) or write a file the guard does not judge (a Terraform
# plan's -out). A line with a variable in front and one of these is left to
# the static rules.
EXEC_OPTIONS = (
    "--kubeconfig",
    "--helm-binary",
    "--kustomize-binary",
    "--post-renderer",
    "-out",
    "--out",
    "-generate-config-out",
)
# helmfile's short forms of --helm-binary and --kustomize-binary, which also
# take their value joined (`-b/tmp/x`).
HELMFILE_EXEC_SHORT = ("-b", "-k")
# aws options that change whom a read trusts, so a read carrying one is left
# to the static rules: --no-verify-ssl turns off certificate checks,
# --ca-bundle swaps the certificates they check against, and --endpoint-url
# sends the signed request to another host.
AWS_TRUST_OPTIONS = ("--no-verify-ssl", "--ca-bundle", "--endpoint-url")
# aws options that take no value, besides every --no-* one. A word after one
# is a positional argument, not its value.
AWS_FLAGS = {"--debug", "--dry-run", "--cli-auto-prompt"}
# aws read verbs that still write: each saves what it reads to a local path,
# its outfile, which the guard does not check. Any bare word after the verb
# also stops an approval (see _aws_positional), so this list is a backstop
# for the outfile written after a flag that takes no value.
AWS_READS_THAT_WRITE = {
    "get-object",
    "get-object-torrent",
    "get-job-output",
    "get-media",
    "get-media-for-fragment-list",
    "get-export",
    "get-sdk",
    "get-snapshot-block",
    "get-package-version-asset",
    "get-raw-message-content",
    "get-work-unit-results",
    "get-configuration",
    "get-latest-configuration",
    "get-thing-shadow",
    "get-clip",
    "get-profile",
    "get-connection-function",
    "get-resource-position",
}
QUIET_REDIRECTS = ("/dev/null", "/dev/stdout", "/dev/stderr")


def approve(command, cwd, allowed, env=None, inspector=containers.inspect, transcript=None):
    """True when the guard itself allows `command` (see the module docstring).

    `allowed` is the list of command prefixes, as word lists, that the static
    rules allow. The line is approved only if the guard finds nothing in it,
    every simple command on it is one the static rules allow, once the guard
    has read past `git -C <dir>` or an aws read verb, and at least one of them
    needed that reading. Anything else is left to the static rules, so a
    line they would not allow on their own still prompts."""
    env = os.environ if env is None else env
    if not allowed:
        return False
    try:
        segs = list(segments(command, cwd=cwd))
    except ParseError:
        return False
    prefixes = {tuple(p) for p in allowed}
    home = env.get("HOME", os.path.expanduser("~"))
    verdicts = [_approval(seg, prefixes, cwd, home) for seg in segs]
    if None in verdicts or "read" not in verdicts:
        return False
    return evaluate(command, cwd, env, inspector, transcript=transcript) is None


def _approval(seg, prefixes, cwd, home):
    """'static' when the static rules allow the simple command as written,
    'read' when only the guard's reading allows it, None when neither does."""
    if seg.wrapped or not seg.words or seg.words[0] != seg.name:
        return None
    if set(seg.env) - APPROVE_ENV.get(seg.name, set()):
        return None
    if any(t not in QUIET_REDIRECTS and not t.startswith("&") for _, t in seg.redirects):
        return None
    if _allowed_prefix(seg.words, prefixes):
        if not seg.env:
            return "static"
        # A static rule cannot match a command with a variable in front
        # (`AWS_PROFILE=x kubectl get pods`), so the guard allows it, unless
        # an option changes what runs, what it writes or whom it trusts.
        refused = EXEC_OPTIONS + AWS_TRUST_OPTIONS
        if any(w.split("=", 1)[0] in refused for w in seg.words):
            return None
        if seg.name == "helmfile" and any(w[:2] in HELMFILE_EXEC_SHORT for w in seg.words):
            return None
        return "read"
    if seg.name == "git":
        words, dirs = _without_git_dirs(seg.words)
        if not dirs or any(_unresolved(d) for d in dirs):
            return None
        if any(containers.credential_target(containers.expand(d, cwd, home), home) for d in dirs):
            return None
        return "read" if _allowed_prefix(words, prefixes) else None
    if seg.name == "aws":
        _, op = _aws_service_op(seg.words[1:])
        if (
            op
            and op.startswith(AWS_READ_PREFIXES)
            and op not in AWS_READS_THAT_WRITE
            and not _aws_positional(seg.words, op)
            and not any(w.split("=", 1)[0] in AWS_TRUST_OPTIONS for w in seg.words)
        ):
            return "read"
    return None


def _aws_positional(words, op):
    """True when a bare word follows the aws verb. An aws option is
    `--name value` unless it is a flag (AWS_FLAGS or --no-*), so a word that
    is not an option's value is a positional argument, which for a read verb
    is an outfile."""
    rest = words[words.index(op) + 1 :]
    return any(
        not word.startswith("-") and (i == 0 or not _aws_takes_value(rest[i - 1]))
        for i, word in enumerate(rest)
    )


def _aws_takes_value(word):
    return (
        word.startswith("--")
        and "=" not in word
        and not word.startswith("--no-")
        and word not in AWS_FLAGS
    )


def _allowed_prefix(words, prefixes):
    return any(tuple(words[:n]) in prefixes for n in range(1, len(words) + 1))


def _without_git_dirs(words):
    """`git -C a -C b status` as (['git', 'status'], ['a', 'b'])."""
    rest, dirs = list(words[1:]), []
    while len(rest) > 1 and rest[0] == "-C":
        dirs.append(rest[1])
        rest = rest[2:]
    return ["git", *rest], dirs


# Commands whose path arguments are read. Copy, move, sync and archive tools
# are here too: their source is read, so a credential path anywhere among
# their arguments is caught, not only the destination _writer checks.
# The readers that print or search a file and leave it in place, the only
# ones the current session's transcript is exempt for (#191).
# None of them can run a command on the file: rg --pre, awk's system(),
# bat's and less's pagers and sed's in-place write can, so they are left out.
TRANSCRIPT_READERS = {
    "cat",
    "head",
    "tail",
    "grep",
    "egrep",
    "fgrep",
    "wc",
    "jq",
    "cut",
    "tac",
    "nl",
}

READERS = {
    "cp",
    "mv",
    "install",
    "rsync",
    "scp",
    "ln",
    "dd",
    "tar",
    "zip",
    "gzip",
    "bzip2",
    "xz",
    "zstd",
    "7z",
    "7za",
    "cpio",
    "split",
    "cat",
    "bat",
    "base64",
    "base32",
    "head",
    "tail",
    "xxd",
    "od",
    "hexdump",
    "strings",
    "openssl",
    "less",
    "more",
    "nl",
    "tac",
    "rev",
    "cut",
    "cmp",
    "md5sum",
    "sha1sum",
    "sha256sum",
    "sha512sum",
    "b2sum",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "awk",
    "gawk",
    "sed",
    "sort",
    "uniq",
    "column",
    "fold",
    "fmt",
    "gpg",
    # Print a file's content too: diff and its kin show every line that
    # differs (all of them against /dev/null), the rest print lines as they go.
    "diff",
    "diff3",
    "sdiff",
    "comm",
    "join",
    "paste",
    "look",
    "expand",
    "unexpand",
    "pr",
    "iconv",
    "shuf",
    "csplit",
    "jq",
    "yq",
}
WRITERS = {"cp", "mv", "install", "rsync", "ln", "tee", "dd", "truncate", "sed", "yq", "jq"}


def _tagged(check, findings):
    """`findings`, each naming the check that found it (Finding.check)."""
    for finding in findings:
        finding.check = check.__name__.lstrip("_")
        yield finding


def _check(seg, ctx):
    yield from _tagged(_hook_bypass_env, _hook_bypass_env(seg))
    yield from _tagged(_redirects, _redirects(seg, ctx))
    if seg.name in ("mount", "umount", "sshfs", "bindfs") or (
        seg.name == "rclone" and seg.words[1:2] == ["mount"]
    ):
        yield from _tagged(_mount, _mount(seg, ctx))
    if seg.name in READERS:
        yield from _tagged(_reader, _reader(seg, ctx))
    if seg.name in WRITERS:
        yield from _tagged(_writer, _writer(seg, ctx))
    handler = {
        "git": _git,
        "gh": _gh,
        "curl": _curl,
        "wget": _wget,
        "rm": _rm,
        "aws": _aws,
        "podman": _engine,
        "docker": _engine,
        "podman-compose": _compose,
        "docker-compose": _compose,
        "yq": _yq,
        "kubeseal": _kubeseal,
    }.get(seg.name)
    if handler:
        yield from _tagged(handler, handler(seg, ctx))


# yq's load operators read a file named inside the expression, which can be
# built at run time (load_str(strenv(HOME) + "/.netrc")), so no path is there
# to judge; eval runs an expression read from the data, which can hold one.
# --security-disable-file-ops turns them off.
YQ_LOAD = re.compile(r"\b(?:load(?:_[a-z0-9]+)?|eval)\s*\(")


# kubeseal's flags come in any order, so a prefix rule sees these only first.
KUBESEAL_UNSEAL = ("--recovery-unseal", "--recovery-private-key")
# Glob and brace characters, which the shell expands before kubeseal runs.
# A quoted word holding one asks too: the guard reads words without quotes.
KUBESEAL_GLOB = "*?[{"


def _kubeseal(seg, ctx):
    if any(w.split("=", 1)[0] in KUBESEAL_UNSEAL for w in seg.words[1:]):
        yield Finding(
            "critical", "kubeseal decrypts sealed secrets with the controller's private key"
        )
    elif any(_unresolved(w) or any(c in w for c in KUBESEAL_GLOB) for w in seg.words[1:]):
        # A word the shell expands (`$FLAGS`, a glob such as `--recovery-*`
        # matching a file of that name, a brace such as `--recovery-{unseal,x}`)
        # could be either flag.
        yield Finding(
            "moderate", "kubeseal takes an argument this guard cannot read, which may unseal"
        )


def _yq(seg, ctx):
    if "--security-disable-file-ops" in seg.words:
        return
    if any(YQ_LOAD.search(word) for word in seg.words[1:]):
        yield Finding(
            "high",
            "yq loads a file named inside its expression, which this guard cannot judge;"
            " add --security-disable-file-ops, or read the file with yq directly",
            "yq-load",
        )


# Redirections

OUTPUT_REDIRECTS = (">", ">>", ">|", "<>")
INPUT_REDIRECTS = ("<", "<>")


def _redirects(seg, ctx):
    """Check each redirection's target: a write through `>` is judged like
    any other write, and a read through `<` like any other read."""
    for op, target in seg.redirects:
        if target.startswith(("/dev/tcp/", "/dev/udp/")):
            yield Finding("high", f"redirects to a network socket ({target})")
            continue
        if target in ("/dev/null", "/dev/stdout", "/dev/stderr") or target.startswith("&"):
            continue
        if _unresolved(target):
            key = "unresolved-write" if op in OUTPUT_REDIRECTS else "unresolved-read"
            yield Finding("high", f"redirects to {target}, a path this guard cannot resolve", key)
            continue
        path = containers.expand(target, ctx["cwd"], ctx["home"])
        if op in INPUT_REDIRECTS:
            cred = containers.credential_target(
                path,
                ctx["home"],
                reading=True,
                # `<` feeds any command, so only a transcript reader's counts.
                transcript=ctx.get("transcript") if seg.name in TRANSCRIPT_READERS else None,
            )
            if cred:
                yield Finding(
                    "critical", f"reads {cred} through a redirect, which holds credentials"
                )
                continue
        if op in OUTPUT_REDIRECTS:
            # A `>` or `>>` writes content, so it may write a memory note.
            finding = _write_finding(path, ctx, note=True)
            if finding:
                yield finding


# Mounts

MOUNT_WITH_VALUE = {
    "-t",
    "--types",
    "-o",
    "--options",
    "-L",
    "--label",
    "-U",
    "--uuid",
    "--source",
    "--target",
    "-O",
    "--test-opts",
    "-N",
    "--namespace",
}


def _mount(seg, ctx):
    name = seg.name
    args = seg.words[2:] if name == "rclone" else seg.words[1:]
    positional, i = [], 0
    while i < len(args):
        arg = args[i]
        if arg in MOUNT_WITH_VALUE:
            i += 2
            continue
        if not arg.startswith("-"):
            positional.append(arg)
        i += 1
    home = ctx["home"]
    if name == "umount":
        targets, source = positional, None
    elif len(positional) >= 2:
        source, targets = positional[0], [positional[-1]]
    else:
        source, targets = None, positional
    # sshfs and rclone sources are remotes (host:path, remote:path).
    if source and name in ("mount", "bindfs") and containers.is_host_path(source):
        cred = containers.credential_target(containers.expand(source, ctx["cwd"], home), home)
        if cred:
            yield Finding(
                "critical", f"{name} exposes {cred}, which holds credentials, at another path"
            )
            return
    for target in targets:
        path = containers.expand(target, ctx["cwd"], home)
        cred = containers.credential_target(path, home)
        runs = containers.exec_target(path, ctx["cwd"], home)
        if cred and name != "umount":
            yield Finding("critical", f"{name} mounts over {cred}, which holds credentials")
        elif runs and name != "umount":
            yield Finding("critical", f"{name} mounts over {runs}")
        elif name != "umount" and _settings_target(path, ctx):
            yield Finding("critical", f"{name} mounts over the guard's own settings")
        elif any(containers.under(path, root) for root in ctx["protected"]):
            yield Finding("severe", f"{name} acts inside a protected deployment")


# Reading and writing files


def _paths(words):
    """Non-flag tokens, plus the value of an if=/of= argument."""
    for word in words:
        if word.startswith(("if=", "of=")):
            yield word.split("=", 1)[1]
        elif not word.startswith("-"):
            yield word


# Shell expansion the guard cannot evaluate: $(...), backticks, ${...} and
# $NAME. `$HOME`, `${HOME}` and `~` at the start are expanded, so they are not
# counted; a `$` not followed by a name (a regex anchor) is not one. A lone
# `$` is what `$(...)` leaves once the line is split around the parentheses.
UNRESOLVED = re.compile(r"\$\(|`|\$\{|\$[A-Za-z_]")
# Commands whose first operand is a pattern or program, not a path.
PATTERN_FIRST = {"grep", "egrep", "fgrep", "rg", "awk", "gawk", "sed"}


def _unresolved(word):
    word = word[containers.home_prefix(word) :]
    return word == "$" or bool(UNRESOLVED.search(word))


# How the commands whose first operand is a pattern or program take their
# options: which short letters and long names supply that pattern (so the
# first operand is a file after all), which name a file to read, and which
# take a value that is neither.
PROGRAM_OPTIONS = {
    "grep": (
        "e",
        "f",
        "mABCdD",
        ("--regexp",),
        ("--file",),
        (
            "--max-count",
            "--after-context",
            "--before-context",
            "--context",
            "--label",
            "--include",
            "--exclude",
            "--exclude-dir",
            "--devices",
            "--directories",
        ),
    ),
    "rg": (
        "e",
        "f",
        "mABCgtTMjEr",
        ("--regexp",),
        ("--file",),
        (
            "--max-count",
            "--after-context",
            "--before-context",
            "--context",
            "--glob",
            "--iglob",
            "--type",
            "--type-not",
            "--max-columns",
            "--threads",
            "--encoding",
            "--replace",
            "--max-depth",
            "--max-filesize",
        ),
    ),
    "sed": ("e", "f", "l", ("--expression",), ("--file",), ("--line-length",)),
    "awk": ("e", "f", "vF", ("--source",), ("--file",), ("--assign", "--field-separator")),
}
PROGRAM_OPTIONS["egrep"] = PROGRAM_OPTIONS["fgrep"] = PROGRAM_OPTIONS["grep"]
PROGRAM_OPTIONS["gawk"] = PROGRAM_OPTIONS["awk"]


def _program_operands(name, args):
    """The file operands of grep, rg, sed or awk: files named by -f, then the
    positional operands without the leading pattern or program, unless an
    option supplied it. Attached (-ePAT, -fFILE, --file=FILE), separate and
    clustered (-ie PAT) forms are all read."""
    pattern, file_, valued, long_pattern, long_file, long_valued = PROGRAM_OPTIONS[name]
    files, positional, supplied, i, done = [], [], False, 0, False
    while i < len(args):
        arg = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else None
        if done or arg == "-" or not arg.startswith("-"):
            positional.append(arg)
        elif arg == "--":
            done = True
        elif arg.startswith("--"):
            opt, eq, value = arg.partition("=")
            if opt in long_pattern or opt in long_file or opt in long_valued:
                if not eq:
                    value, i = nxt, i + 1
                if opt in long_pattern:
                    supplied = True
                elif opt in long_file:
                    supplied = True
                    if value is not None:
                        files.append(value)
        else:
            for j, letter in enumerate(arg[1:], start=1):
                if name == "sed" and letter == "i":
                    break  # -i[SUFFIX]: the rest is the suffix
                if letter in pattern or letter in file_ or letter in valued:
                    value = arg[j + 1 :] or nxt
                    if not arg[j + 1 :]:
                        i += 1
                    if letter in pattern:
                        supplied = True
                    elif letter in file_:
                        supplied = True
                        if value is not None:
                            files.append(value)
                    break
        i += 1
    if not supplied and positional:
        positional = positional[1:]
    return files + positional


# jq and yq: the first positional is the filter, unless a file supplies it.
# Options that take a value, by how many words follow them; the files some
# of them read; and yq's subcommands, which come before the filter.
QUERY_VALUED = {
    "jq": {"--arg": 2, "--argjson": 2, "--indent": 1},
    "yq": {
        "-o": 1,
        "--output-format": 1,
        "-p": 1,
        "--input-format": 1,
        "-I": 1,
        "--indent": 1,
        "--expression": 1,
        "-f": 1,
        "--front-matter": 1,
        "--split-exp": 1,
    },
}
QUERY_FILE = {
    # jq's library path is judged too: import and include read files from it.
    "jq": {"--rawfile": 1, "--slurpfile": 1, "-L": 0, "--library-path": 0},
    "yq": {"--from-file": 0},
}
# yq options that supply the filter, so no positional is the filter. yq's
# -f is --front-matter, not a filter file.
QUERY_FILTER_GIVEN = {"jq": set(), "yq": {"--from-file", "--expression"}}
YQ_SUBCOMMANDS = {"e", "eval", "ea", "eval-all"}
# jq's options that take no value. Any other option is one this parser does
# not know, which could take a value and shift which word is the filter, so
# then the first positional is judged as a path too (failing closed).
JQ_FLAGS = {
    "--seq",
    "--stream",
    "--stream-errors",
    "--slurp",
    "--raw-input",
    "--raw-output",
    "--raw-output0",
    "--join-output",
    "--ascii-output",
    "--null-input",
    "--compact-output",
    "--tab",
    "--color-output",
    "--monochrome-output",
    "--sort-keys",
    "--exit-status",
    "--unbuffered",
    "--binary",
    "--version",
    "--help",
    "--build-configuration",
}
JQ_SHORT_FLAGS = set("nrjacsCMSeRbhV0")  # cspell:disable-line


def _jq_known_flag(arg):
    if arg.startswith("--"):
        return arg in JQ_FLAGS
    return set(arg[1:]) <= JQ_SHORT_FLAGS


def _jq_from_file(arg, opt):
    """jq's -f or --from-file, alone or in a short cluster (-nf, -rf): a flag
    that makes the first positional the filter's file, wherever it comes."""
    if opt == "--from-file":
        return True
    return arg[:1] == "-" and arg[1:2] != "-" and "f" in arg[1:]


def _query_operands(name, args):
    """The file operands of jq or yq: the files options read (--rawfile,
    --slurpfile, yq's --from-file), then the positionals. The first
    positional is the filter, or for jq -f the filter's file; yq's subcommand
    comes before it. jq keeps reading options after --args and --jsonargs,
    but the positionals after them are values, not files."""
    valued, file_options = QUERY_VALUED[name], QUERY_FILE[name]
    files, positional, values, supplied, from_file, i = [], [], False, False, False, 0
    while i < len(args):
        arg = args[i]
        opt, eq, value = arg.partition("=")
        if arg == "--":
            positional += [(word, values) for word in args[i + 1 :]]
            break
        if name == "jq" and arg in ("--args", "--jsonargs"):
            values = True
        elif name == "jq" and arg == "--run-tests":
            # Its file is the first positional, read as tests, not a filter.
            from_file = True
        elif opt in file_options:
            # The file is the last of the option's words: --rawfile NAME FILE.
            skip = file_options[opt]
            if eq and skip == 0:
                files.append(value)
            elif not eq and i + 1 + skip < len(args):
                files.append(args[i + 1 + skip])
            i += 0 if eq else skip + 1
            supplied = supplied or opt in QUERY_FILTER_GIVEN[name]
        elif opt in valued:
            supplied = supplied or opt in QUERY_FILTER_GIVEN[name]
            i += 0 if eq else valued[opt]
        elif name == "jq" and arg.startswith("-L") and len(arg) > 2:
            # The library path attached (-L followed by it), checked before the -f
            # cluster test: a path such as -L/foo holds an f.
            files.append(arg[2:])
        elif name == "jq" and _jq_from_file(arg, opt):
            from_file = True
            if eq:
                files.append(value)
        elif arg == "-" or not arg.startswith("-"):
            positional.append((arg, values))
        elif name == "jq" and not _jq_known_flag(arg):
            from_file = True
        i += 1
    if name == "yq" and positional[:1] and positional[0][0] in YQ_SUBCOMMANDS:
        positional = positional[1:]
    if positional and not supplied:
        program, positional = positional[0][0], positional[1:]
        # yq takes a file where the expression would go (yq ~/.netrc prints
        # it), so its first positional is judged as a path as well, unless it
        # holds an expansion and no slash: a filter variable such as $x. One
        # shaped like a path ($DIR/.netrc) is judged, and so asks.
        path_shaped = program.startswith("$") and "/" in program
        if from_file or (name == "yq" and (not _unresolved(program) or path_shaped)):
            files.append(program)
    return files + [word for word, is_value in positional if not is_value]


def _operands(seg):
    """The path operands of a reader."""
    if seg.name in PROGRAM_OPTIONS:
        return _program_operands(seg.name, seg.words[1:])
    if seg.name in QUERY_VALUED:
        return _query_operands(seg.name, seg.words[1:])
    # The value of any --option=VALUE is judged as a path too: some read a
    # file (shuf and sort --random-source=, sort --files0-from=, diff
    # --from-file=), GNU takes any unambiguous prefix of a long option (--from=
    # is --from-file=), and a value that is not a credential path passes.
    paths = list(_paths(seg.words[1:]))
    return paths + [w.split("=", 1)[1] for w in seg.words[1:] if w.startswith("--") and "=" in w]


def _reader(seg, ctx):
    # Every operand is checked: an unresolvable one asks, and a credential
    # path after it still earns its own (stricter) finding.
    for token in _operands(seg):
        if _unresolved(token):
            yield Finding(
                "high",
                f"{seg.name} reads {token}, a path this guard cannot resolve",
                "unresolved-read",
            )
            continue
        path = containers.expand(token, ctx["cwd"], ctx["home"])
        # Only a command that leaves the file as it is may read the
        # transcript: gzip, mv or split read it too, and remove or replace it.
        own = ctx.get("transcript") if seg.name in TRANSCRIPT_READERS else None
        cred = containers.credential_target(path, ctx["home"], reading=True, transcript=own)
        if cred:
            yield Finding("critical", f"{seg.name} reads {cred}, which holds credentials")


def _writer(seg, ctx):
    args = seg.words[1:]
    name = seg.name
    if name in ("cp", "mv", "install", "rsync", "ln"):
        dests = list(_paths(args))[-1:]
        if name != "rsync":  # rsync's -t keeps times
            dests += _target_dirs(args)
    elif name in ("tee", "truncate"):
        dests = list(_paths(args))
    elif name == "dd":
        dests = [a.split("=", 1)[1] for a in args if a.startswith("of=")]
    elif name == "sed":
        in_place = any(
            # GNU sed takes --in-place abbreviated, down to --i.
            _long_prefix(a.split("=", 1)[0], ("--in-place",))
            or (a.startswith("-") and not a.startswith("--") and "i" in a[1:])
            for a in args
        )
        dests = _program_operands("sed", args) if in_place else []
    else:  # yq, jq
        dests = list(_paths(args)) if any(a in ("-i", "--in-place") for a in args) else []
    for token in dests:
        if _unresolved(token):
            yield Finding(
                "high",
                f"{name} writes {token}, a path this guard cannot resolve",
                "unresolved-write",
            )
            continue
        path = containers.expand(token, ctx["cwd"], ctx["home"])
        named = containers.expand(token, ctx["cwd"], ctx["home"], resolve=False)
        # Claude Code's Edit tool makes the same change only for a plain
        # `sed -i` on this one file: no backup suffix, script file or second
        # file. Not cp, mv, install, ln or rsync, whose sources, modes, links
        # and -t targets Edit does not reproduce; not through a link, which
        # sed -i would replace where Edit writes its target; and not by a name
        # inside a protected deployment.
        editable = (
            name == "sed"
            and len(dests) == 1
            # A glob or a brace expansion can name several notes.
            and not any(char in token for char in "*?[{")
            and _sed_plain_in_place(args)
            and not os.path.islink(containers.opened_entry(named))
            and not any(containers.under(named, root) for root in ctx["protected"])
        )
        # Only a command that writes content is a memory note's writer: cp,
        # mv, rsync, install and ln can place a link, and what it points at
        # would be loaded as the note.
        finding = _write_finding(
            path, ctx, note=name in NOTE_WRITERS, writer=name if editable else ""
        )
        if finding:
            yield finding
    if name == "mv":
        # mv removes what it moves, so a source the reader exempts (a tool
        # output, a memory note, the session's transcript) is still a write.
        # With -t, the last operand is a source too.
        for token in list(_paths(args))[: None if _target_dirs(args) else -1]:
            if _unresolved(token):
                continue
            path = containers.expand(token, ctx["cwd"], ctx["home"])
            cred = containers.credential_target(path, ctx["home"])
            if cred:
                yield Finding("critical", f"mv moves {cred} away, which holds credentials")
            elif _settings_target(path, ctx):
                yield Finding("critical", "mv moves the guard's own settings away")


# The options of cp, mv, install and ln that take a value: -S and --suffix a
# backup suffix, -t a folder, and install's -g, -m, -o and --strip-program
# (none of those letters is an option of the other three).
TARGET_DIR_SHORT_VALUES = ("S", "t", "g", "m", "o")
TARGET_DIR_LONG_VALUES = (
    "--suffix",
    "--target-directory",
    "--strip-program",
    "--group",
    "--mode",
    "--owner",
)


def _target_dirs(args):
    """The folders cp, mv, install and ln write into through -t DIR,
    -tDIR, a short cluster ending in t, or --target-directory[=DIR], which
    they take abbreviated: the last operand is then a source."""
    dirs, skip = [], False
    for i, arg in enumerate(args):
        nxt = args[i + 1 : i + 2]
        if skip:
            # The value of the option before, even `--` or `-t`.
            skip = False
            continue
        if arg == "--":
            break
        if arg.startswith("--") and "=" in arg:
            if _long_prefix(arg.split("=", 1)[0], ("--target-directory",)):
                dirs.append(arg.split("=", 1)[1])
        elif arg.startswith("--"):
            if _long_prefix(arg, ("--target-directory",)):
                dirs += nxt
            skip = _long_prefix(arg, TARGET_DIR_LONG_VALUES)
        elif _short_cluster(arg):
            # Letters are switches up to the first that takes a value, which
            # takes the rest of the word, or the next word when none is left.
            for j, letter in enumerate(arg[1:], 2):
                if letter in TARGET_DIR_SHORT_VALUES:
                    rest = arg[j:]
                    if letter == "t":
                        dirs += [rest] if rest else nxt
                    skip = not rest
                    break
    return dirs


# Not sed: its -i takes a backup suffix that can name a path anywhere, and
# GNU sed takes --in-place abbreviated.
NOTE_WRITERS = {"tee", "dd", "truncate", "yq", "jq"}

# Claude Code's own file tools; the guard gives this in place of the hand-off
# to Claude Code only (hooks/guard), where those tools write any file.
EDIT_NOTE = (
    "Do not retry it in the shell or work around it. Make the change with the "
    "Edit or Write tool instead, which writes a memory note like any other file."
)


# sed short options that change no file: -n, -E, -r, -s, -u and -z.
SED_NO_FILE_FLAGS = frozenset(("n", "E", "r", "s", "u", "z"))


# One sed substitution and nothing else: `s`, a delimiter, the pattern and
# the replacement (escapes allowed), and flags that write nothing beyond the
# file edited (not w, which writes another file, e, which runs the pattern
# space as a command, nor p, which prints).
SED_SUBSTITUTION = re.compile(
    r"s([^\\\n])(?:\\.|(?!\1)[^\\])*\1(?:\\.|(?!\1)[^\\])*\1[gIiMm0-9]*", re.S
)


def _sed_plain_in_place(args):
    """Whether sed edits in place with no backup suffix, no option beyond an
    expression and a few that change no file (-n, -E, -r, -s, -u, -z), and a
    script that is one substitution writing nothing else: the change Edit
    makes to the same file. Anything else, a script file (-f), another
    command in the script or an option this does not know, is not."""
    in_place = False
    scripts, operands = [], []
    words = iter(args)
    for arg in words:
        if arg == "--":
            operands.extend(words)
            break
        if not arg.startswith("-") or arg == "-":
            operands.append(arg)
            continue
        if arg.startswith("--"):
            name, _, value = arg.partition("=")
            if arg == "--in-place":
                in_place = True
            elif name == "--expression":
                scripts.append(value if "=" in arg else next(words, ""))
            elif arg not in ("--regexp-extended", "--quiet", "--silent"):
                return False
            continue
        for index, char in enumerate(arg[1:], 1):
            if char == "i":
                if arg[index + 1 :]:
                    return False  # a backup suffix
                in_place = True
            elif char == "e":
                # The expression is the rest of the word, or the next one.
                scripts.append(arg[index + 1 :] or next(words, ""))
                break
            elif char not in SED_NO_FILE_FLAGS:
                return False
    # Without -e, the first operand is the script.
    scripts = scripts or operands[:1] or [""]
    return in_place and all(SED_SUBSTITUTION.fullmatch(s) for s in scripts)


def _write_finding(path, ctx, note=False, writer=""):
    # After a `cd`, a relative name read against the hook's cwd may be a
    # memory note there and a file anywhere else in fact, and after a setter
    # the guard does not track, so may a path under `~`.
    note = note and not ctx.get("home_unknown")
    cred = containers.credential_target(path, ctx["home"], writing=note)
    if (
        cred
        and writer
        and not ctx.get("home_unknown")
        and containers.memory_note_file(path, ctx["home"])
        # A note inside a protected deployment, or one a git hook would run,
        # stays a hand-off: the guard sees only shell commands, so Edit would
        # skip that refusal.
        and not any(containers.under(path, root) for root in ctx["protected"])
        and not containers.exec_target(path, ctx["cwd"], ctx["home"])
    ):
        # A plain `sed -i` (_writer) refused only for how it can write: the
        # agent's own file tools write a note as they write any file, so point
        # there, at the file sed would change, rather than hand a routine
        # note edit to the user.
        return Finding(
            "critical",
            f"{writer} -i writes the memory note {containers.tilde(path, ctx['home'])}, "
            "and its in-place option can also name a backup anywhere",
            instead=EDIT_NOTE,
        )
    if cred:
        return Finding("critical", f"overwrites {cred}, which holds credentials")
    runs = containers.exec_target(path, ctx["cwd"], ctx["home"])
    if runs:
        return Finding("critical", f"writes {runs}")
    if _settings_target(path, ctx):
        return Finding(
            "critical", "writes the guard's own settings (protected paths, GitHub owners)"
        )
    for root in ctx["protected"]:
        if containers.under(path, root):
            return Finding("critical", f"writes inside the protected deployment {root}")
    return None


# git

GIT_GLOBAL_WITH_VALUE = {
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--config-env",
    "--super-prefix",
}


def _hook_bypass_env(seg):
    if seg.name not in ("git", "pre-commit"):
        return
    for key, bad in HOOK_BYPASS_ENV.items():
        if key in seg.env and (bad is None or seg.env[key] == bad):
            yield Finding("critical", f"sets {key} to skip the git hooks")


def _split_git(words):
    i, config, config_env, exec_path = 1, [], False, False
    while i < len(words) and words[i].startswith("-"):
        flag = words[i]
        if flag.startswith("--exec-path="):
            # Where git looks for its helpers and non-builtin subcommands,
            # so any folder here runs its programs as git (git-remote-https
            # on a fetch). Bare --exec-path only prints the folder.
            exec_path = True
            i += 1
        elif flag == "--config-env" or flag.startswith("--config-env="):
            config_env = True
            i += 1 if "=" in flag else 2
        elif flag in GIT_GLOBAL_WITH_VALUE:
            if flag == "-c" and i + 1 < len(words):
                config.append(words[i + 1])
            i += 2
        else:
            if flag.startswith("-c") and len(flag) > 2:
                config.append(flag[2:])
            i += 1
    if i >= len(words):
        return None, [], config, config_env, exec_path
    return words[i], words[i + 1 :], config, config_env, exec_path


def _short_cluster(arg):
    return arg.startswith("-") and not arg.startswith("--") and len(arg) > 1


# The global options before a git subcommand that leave where and how it
# matches paths alone; any other (`--git-dir`, `--work-tree`,
# `--icase-pathspecs`, `--glob-pathspecs`...) makes a named file unknowable.
GIT_PATH_NEUTRAL = ("--no-pager", "-P", "--no-optional-locks", "--no-replace-objects")
# The hook's own variables that point git at another tree or index.
GIT_TREE_ENV = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
)


def _env_moves_git(env):
    """Whether the hook's environment points git at another tree, changes
    how it matches a pathspec, or sets any core.* config."""
    for key, value in env.items():
        value = str(value).lower()
        if key in GIT_TREE_ENV or key.endswith("_PATHSPECS"):
            return True
        if key == "GIT_CONFIG_PARAMETERS" and "core." in value:
            return True
        if key.startswith("GIT_CONFIG_KEY_") and value.startswith("core."):
            return True
    return False


def _git_dir(seg, ctx):
    """The folder a git command resolves its paths in: the cwd, moved by
    each `-C <dir>`. None when the guard cannot know it: the line changes
    directory (`cd`), a `-C` value is unresolved, a `-c` sets core.* or
    another global option or variable points git at another tree or changes
    how it matches a pathspec."""
    words = seg.words
    # The variables this command gets: its own assignments and ones exported
    # earlier on the line, judged by name, and the environment the hook runs
    # in, judged by what it sets (a workbench sets safe.directory and a proxy
    # through GIT_CONFIG_*, which move nothing).
    if ctx.get("sets_variables"):
        # `set -a`, `printf -v`, `read` and the like set names this guard
        # does not track, which git may then inherit.
        return None
    names = set(seg.env) | ctx.get("line_env", set())
    if (
        ctx.get("moved")
        # Any git variable the line sets: GIT_INDEX_FILE, GIT_COMMON_DIR,
        # GIT_OBJECT_DIRECTORY and others change what git reads, so the
        # guard's own query would not see what the command sees.
        or any(key.startswith("GIT_") or key.endswith("_PATHSPECS") for key in names)
        or _env_moves_git(ctx["env"])
    ):
        return None
    cwd, i = ctx["cwd"], 1
    while i < len(words) and words[i].startswith("-"):
        word = words[i]
        # Any -c could set core.worktree, or include a file that does.
        if word == "-C" and i + 1 < len(words):
            value = words[i + 1]
            if _unresolved(value):
                return None
            cwd = containers.expand(value, cwd, ctx["home"])
            i += 2
        elif word in GIT_PATH_NEUTRAL:
            i += 1
        else:
            return None
    return cwd


# Characters that let one word stand for more than the file it names: a
# glob, a brace expansion the shell runs first, a pathspec magic prefix
# (`:(glob)`, `:/`), the home shorthand, and an expansion the shell could
# make empty (`docs$1`).
PATHSPEC_WIDE = "*?[{}~$`"


def _named_files(paths, workdir, ctx, source=None):
    """The files `paths` name, when every one is an existing regular file
    that git tracks as exactly that file (in the index, or in `source`), so a
    checkout or restore of them discards no more than a redirect onto each
    would (#189); otherwise None. A path git could match as a folder (one
    deleted from the working tree included), a glob, or a path the guard
    cannot resolve is None."""
    if workdir is None or not paths:
        return None
    if source is not None and (source.startswith("-") or not source):
        return None
    files = []
    for path in paths:
        # git normalizes `lnk/../docs` to `docs` without following lnk, while
        # a realpath follows it, so a `.` or `..` component is never named.
        if (
            path.startswith((":", "-"))
            or any(c in path for c in PATHSPEC_WIDE)
            or any(part in (".", "..") for part in path.split("/"))
        ):
            return None
        # git replaces a link itself, not the file it points at, so a link
        # is judged as what it is, never as its target.
        if os.path.islink(os.path.join(workdir, path)):
            return None
        full = containers.expand(path, workdir, ctx["home"])
        if not os.path.isfile(full) or not containers.git_tracks_only(workdir, path, source):
            return None
        files.append(full)
    return files


def _long_prefix(arg, names):
    """Whether `arg` is one of `names` or an abbreviation git accepts for it
    (`--f` for `--force`)."""
    return arg.startswith("--") and len(arg) > 2 and any(n.startswith(arg) for n in names)


# The words that made every git checkout ask before #189, and the long
# options git would also take abbreviated. A checkout with none of them
# still passes as it did (a branch switch); one with any of them passes only
# in a named file form below.
# -2 and -3 are git's short spellings of --ours and --theirs.
CHECKOUT_DISCARDS = ("--", ".", "-f", "-2", "-3")
CHECKOUT_DISCARD_LONG = ("--force", "--ours", "--theirs", "--pathspec-from-file", "--patch")
CHECKOUT_FILE_OPTIONS = ("--ours", "--theirs", "-2", "-3", "-q", "--quiet")


def _expands(args):
    """Whether any word holds an expansion the shell runs before git sees it
    (`--source $REF` can split into a ref and `.`)."""
    return any(c in a for a in args for c in "$`{}*?[")


def _checkout_files(args, workdir, ctx):
    """For a git checkout: [] when it carries none of the words that discard
    changes, the files when it checks out named files from the index
    (`-- <file>`, `--ours|--theirs <file>`), else None. A checkout from a
    ref is None: it overwrites the staged copy too, which a redirect does
    not; `git restore --source <ref> <file>` restores only the file."""
    if not any(
        a in CHECKOUT_DISCARDS
        or _long_prefix(a, CHECKOUT_DISCARD_LONG)
        # -f, -p (--patch) and -2/-3 (--ours/--theirs), alone or in a cluster.
        or (_short_cluster(a) and any(c in a for c in "fp23"))
        for a in args
    ):
        return []
    if _expands(args):
        return None
    head, paths = (
        (args[: args.index("--")], args[args.index("--") + 1 :])
        if "--" in args
        else (
            [a for a in args if a.startswith("-")],
            [a for a in args if not a.startswith("-")],
        )
    )
    if any(a not in CHECKOUT_FILE_OPTIONS for a in head):
        return None
    return _named_files(paths, workdir, ctx)


RESTORE_STAGED_OPTIONS = ("-S", "--staged", "-q", "--quiet")
RESTORE_FILE_OPTIONS = ("-W", "--worktree", "-q", "--quiet", "--ours", "--theirs")


def _restore_files(args, workdir, ctx):
    """For a git restore: [] when it leaves the working tree alone
    (`--staged` only), the files when it restores named files in the working
    tree alone (from the index, or `--source <ref>`), else None. Any other
    option, abbreviated or clustered, is None, so nothing git reads
    differently from this guard can pass."""
    if _expands(args):
        return None
    options, paths, source, i = [], [], None, 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            paths.extend(args[i + 1 :])
            break
        if arg in ("-s", "--source"):
            source = args[i + 1] if i + 1 < len(args) else ""
            i += 2
            continue
        if arg.startswith("--source="):
            source = arg.split("=", 1)[1]
        elif arg.startswith("-"):
            options.append(arg)
        else:
            paths.append(arg)
        i += 1
    if "-S" in options or "--staged" in options:
        return [] if all(a in RESTORE_STAGED_OPTIONS for a in options) else None
    if any(a not in RESTORE_FILE_OPTIONS for a in options):
        return None
    return _named_files(paths, workdir, ctx, source)


def _dangerous_git_config(key):
    k = key.lower().split("=", 1)[0]
    if k.startswith(
        (
            "core.hookspath",
            "core.sshcommand",
            "core.pager",
            "core.editor",
            "core.fsmonitor",
            "core.askpass",
            "credential.helper",
            "sequence.editor",
            "gpg.program",
            "gpg.ssh.program",
            "uploadpack.packobjectshook",
            "diff.external",
            "alias.",
        )
    ):
        return True
    return k.endswith((".external", ".textconv", ".process"))


def _git(seg, ctx):
    sub, args, config, config_env, exec_path = _split_git(seg.words)
    if config_env:
        yield Finding("critical", "git --config-env passes config this guard cannot read")
    if exec_path or "GIT_EXEC_PATH" in seg.env:
        yield Finding("critical", "git --exec-path runs git's helpers from another folder")
    for item in config:
        if item.lower().startswith("core.hookspath"):
            yield Finding("critical", "overrides core.hooksPath to skip the git hooks")
        elif _dangerous_git_config(item):
            yield Finding("critical", f"sets a git config that runs an external command ({item})")
    if sub is None:
        return
    if sub == "push":
        yield from _git_push(args)
    elif sub == "commit":
        yield from _git_commit(args)
    elif sub in ("filter-branch", "filter-repo"):
        yield Finding("severe", f"git {sub} rewrites history")
    elif sub == "reset" and "--hard" in args:
        if any(a.startswith(("origin/", "upstream/", "@{u", "@{upstream")) for a in args):
            yield Finding("severe", "git reset --hard onto a remote branch discards local commits")
        else:
            yield Finding("high", "git reset --hard discards uncommitted work")
    elif sub == "clean" and any(a == "--force" or (_short_cluster(a) and "f" in a) for a in args):
        yield Finding("high", "git clean deletes untracked files")
    elif sub in ("checkout", "restore"):
        pick = _checkout_files if sub == "checkout" else _restore_files
        files = pick(args, _git_dir(seg, ctx), ctx)
        if files is None:
            yield Finding(
                "high",
                "this git checkout overwrites changes in the working tree"
                if sub == "checkout"
                else "git restore discards changes in the working tree",
            )
        # A named file is overwritten as a redirect onto it would be, so it
        # is judged the same way: a credential, a startup file, a protected
        # deployment.
        for path in files or ():
            # git may write a link from the index, so a memory note is not
            # exempt here.
            finding = _write_finding(path, ctx, note=False)
            if finding:
                yield finding
    elif sub == "branch" and any(
        a in ("-D", "-M", "-C", "--force")
        or (_short_cluster(a) and ("D" in a or ("d" in a and "f" in a)))
        for a in args
    ):
        # Only deleting is named for a mode (unattended deletes the branch of
        # a merged pull request); moving or copying over a branch is not.
        moves = any(
            a in ("-M", "-C") or (_short_cluster(a) and ("M" in a or "C" in a)) for a in args
        )
        deletes = any(
            a == "-D" or (_short_cluster(a) and ("D" in a or ("d" in a and "f" in a))) for a in args
        ) or ("--force" in args and any(a in ("-d", "--delete") for a in args))
        key = "branch-delete" if deletes and not moves else ""
        yield Finding("high", "force-deletes or overwrites a branch", key)
    elif sub == "tag" and any(a in ("-d", "--delete", "-f", "--force") for a in args):
        yield Finding("high", "deletes or moves a tag")
    elif sub == "stash" and args[:1] and args[0] in ("drop", "clear"):
        yield Finding("high", f"git stash {args[0]} throws stashed work away")
    elif sub == "remote" and args[:1] and args[0] in ("remove", "rm", "set-url", "rename", "add"):
        yield Finding("high", f"git remote {args[0]} changes where this clone pushes")
    elif sub == "worktree" and args[:1] == ["remove"] and any(a in ("-f", "--force") for a in args):
        yield Finding("high", "force-removes a worktree, with any uncommitted work in it")
    elif sub in ("update-ref", "replace") or (sub == "reflog" and args[:1] == ["expire"]):
        yield Finding("high", f"git {sub} rewrites refs directly")
    elif (
        sub == "config"
        and any(_dangerous_git_config(a) for a in args)
        and len([a for a in args if not a.startswith("-")]) > 1
    ):
        yield Finding("critical", "sets a git config that runs an external command or skips hooks")


PUSH_WITH_VALUE = {"-o", "--push-option", "--repo", "--receive-pack", "--exec"}
PUSH_DESTRUCTIVE = {
    "--force",
    "--force-with-lease",
    "--force-if-includes",
    "--mirror",
    "--delete",
    "--prune",
}


def _looks_like_url(ref):
    return "://" in ref or (":" in ref and "@" in ref.split(":", 1)[0])


def _git_push(args):
    positional, i = [], 0
    while i < len(args):
        arg = args[i]
        if arg in PUSH_WITH_VALUE:
            i += 2
            continue
        if arg == "--no-verify":
            yield Finding("critical", "git push --no-verify skips the pre-push hooks")
        elif arg.split("=", 1)[0] in PUSH_DESTRUCTIVE:
            yield Finding(
                "severe", f"git push {arg.split('=', 1)[0]} can overwrite or delete remote history"
            )
        elif _short_cluster(arg) and ("f" in arg or "d" in arg):
            yield Finding("severe", f"git push {arg} forces or deletes on the remote")
        elif arg in ("--tags",):
            yield Finding(
                "moderate", "git push --tags pushes tags, which can start a release", "push-tags"
            )
        elif not arg.startswith("-"):
            positional.append(arg)
        i += 1
    if positional and _looks_like_url(positional[0]):
        yield Finding(
            "high", f"pushes to an explicit URL ({positional[0]}), not a configured remote"
        )
    for refspec in positional[1:]:
        if refspec.startswith("+"):
            yield Finding("severe", f"the refspec {refspec} force-pushes")
        elif refspec.startswith(":"):
            yield Finding("severe", f"the refspec {refspec} deletes a remote branch")
        elif refspec.split(":")[-1].split("/")[-1] in ("main", "master") and ":" in refspec:
            yield Finding("high", f"pushes directly to {refspec.split(':')[-1]}")


COMMIT_WITH_VALUE = set("mFCct")


def _git_commit(args):
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--no-verify":
            yield Finding("critical", "git commit --no-verify skips the pre-commit hooks")
        elif _short_cluster(arg):
            for char in arg[1:]:
                if char == "n":
                    yield Finding("critical", "git commit -n skips the pre-commit hooks")
                    break
                if char in COMMIT_WITH_VALUE:
                    if arg.endswith(char):
                        i += 1
                    break
        elif arg in (
            "--message",
            "--file",
            "--author",
            "--date",
            "--template",
            "--fixup",
            "--squash",
            "--trailer",
            "--cleanup",
            "--reuse-message",
            "--reedit-message",
        ):
            i += 1
        i += 1


# GitHub CLI


def _gh(seg, ctx):
    args, expanded = _gh_without_repo(seg.words[1:])
    if expanded:
        # The value can hold the command itself, flags and all
        # (`gh -R {o/r,pr,close,12,-d}`, `gh -R {o/r,auth} token`), and a
        # literal `pr` after it can be a branch selector
        # (`gh -R {o/r,pr,close,-d} pr`).
        yield Finding(
            "severe",
            "a -R/--repo value the shell expands, before the command, can hold the"
            " command itself; put -R after it",
        )
    elif args[:1] == ["api"]:
        yield from _gh_api(args[1:])
    elif args[:2] == ["pr", "merge"] and "--admin" in args:
        yield Finding("severe", "gh pr merge --admin skips the merge queue and branch protection")
    elif args[:1] == ["pr"] and _gh_close_deletes_branch(args[1:]):
        yield Finding("severe", "gh pr close --delete-branch deletes the branch on GitHub too")
    elif args[:2] == ["repo", "delete"]:
        yield Finding("severe", "gh repo delete removes the repository")
    elif args[:2] == ["auth", "token"]:
        yield Finding("critical", "gh auth token prints the GitHub token")
    elif args[:2] == ["auth", "status"] and any(
        a in ("-t", "--show-token") or (_short_cluster(a) and "t" in a) for a in args[2:]
    ):
        yield Finding("critical", "gh auth status --show-token prints the GitHub token")
    if not expanded:
        yield from _gh_upstream(seg, ctx)


# The gh command groups that act on one repository, and the verbs among them
# that only read it, or touch only the local checkout. Every other verb of
# these groups may write to it.
GH_REPO_GROUPS = frozenset(
    {
        "issue",
        "pr",
        "release",
        "label",
        "workflow",
        "run",
        "repo",
        "cache",
        "variable",
        "secret",
        "ruleset",
        "attestation",
    }
)
GH_READ_VERBS = frozenset(
    {
        "view",
        "list",
        "status",
        "checks",
        "diff",
        "download",
        "watch",
        "verify",
        "verify-asset",
        "get",
        "check",
        "checkout",
    }
)
# Groups nested one level down (`gh repo deploy-key list`): their verb is
# the word after them.
GH_NESTED = frozenset({"deploy-key", "autolink", "gitignore", "license"})
# An issue post outside the owners: the one upstream write unattended allows,
# since the environment it runs in checks what the post says.
GH_UPSTREAM_ISSUE = frozenset({"create", "comment", "edit"})
# Flags whose value is free text (a body, a title, a search), where a URL is
# a mention rather than the repository the command acts on. -c and
# --comment are text only where they are a comment: `gh pr review -c` is
# --comment, which takes no value. -m (`gh pr merge --merge`) takes none.
GH_TEXT_FLAGS = (
    "--body",
    "-b",
    "--title",
    "-t",
    "--notes",
    "-n",
    "--search",
    "-S",
    "--subject",
    # File names and labels: values too, a label may look like a URL, and
    # a file may be named `--`.
    "--body-file",
    "-F",
    "--notes-file",
    "--label",
    "--add-label",
    "--remove-label",
)
GH_COMMENT_FLAGS = ("--comment", "-c")
# A repository URL: github.com, with or without its scheme, or any host with
# one (GitHub Enterprise).
GH_URL = re.compile(
    r"^(?:https?://[^/\s]+|(?:www\.)?github\.com)/([^/\s]+)/[^/\s]+(?:/\S*)?$", re.I
)
# A repository given as an argument ([HOST/]OWNER/REPO), as `gh repo` takes it.
GH_REPO_ARG = re.compile(r"^(?:[^/\s]+/)?([^/\s]+)/[^/\s]+$")


def gh_owners(env):
    """The GitHub users and organizations whose repositories are the user's
    own, lower cased: AGENT_POLICY_GH_OWNERS (comma separated) plus one per
    line in $XDG_CONFIG_HOME/agent-policy/gh-owners, where `#` starts a
    comment. Machine specific, so never committed. Empty when neither names
    one, and the upstream check is then off."""
    home = env.get("HOME", os.path.expanduser("~"))
    owners = env.get("AGENT_POLICY_GH_OWNERS", "").split(",")
    config = os.path.join(
        env.get("XDG_CONFIG_HOME") or os.path.join(home, ".config"), "agent-policy", "gh-owners"
    )
    try:
        # A file that is not UTF-8 still turns the check on: what it holds
        # matches no owner, so every write it names asks.
        with open(config, encoding="utf-8", errors="replace") as handle:
            owners += [line.split("#", 1)[0] for line in handle.read().splitlines()]
    except FileNotFoundError:
        pass
    except OSError:
        # There but unreadable (`chmod 000`, a folder): the check stays on
        # with an owner no repository has, so every write it names asks.
        owners.append("\0unreadable")
    return frozenset(o.strip().lower() for o in owners if o.strip())


POLICY_SETTING_NAMES = frozenset({"agent-policy", "gh-owners", "protected-paths"})


def policy_settings(env):
    """The folders holding the guard's own settings: ~/.config/agent-policy
    and, when the environment moves it, $XDG_CONFIG_HOME/agent-policy."""
    home = env.get("HOME", os.path.expanduser("~"))
    folders = {os.path.join(home, ".config", "agent-policy")}
    if env.get("XDG_CONFIG_HOME"):
        folders.add(os.path.join(env["XDG_CONFIG_HOME"], "agent-policy"))
    # A folder or a file in it linked elsewhere (a dotfiles checkout) is
    # written where the link leads.
    files = {os.path.join(f, n) for f in folders for n in POLICY_SETTING_NAMES - {"agent-policy"}}
    return tuple(sorted(folders | {os.path.realpath(p) for p in folders | files}))


# Glob and brace characters: a path holding one is a pattern the shell
# expands before the command runs.
GLOB_CHARS = "*?[{}"


def _glob_match(name, pattern):
    """Whether the shell could expand one path component `pattern` to
    `name`. A brace may span several components, so any component holding
    one is taken to match."""
    return "{" in pattern or "}" in pattern or fnmatch.fnmatchcase(name, pattern)


def _glob_reaches(pattern, folder):
    """Whether the absolute path `pattern` could name `folder`, a folder
    above it or something in it. `**` (globstar) can span any number of
    components, so it is taken to reach anything."""
    parts, target = pattern.split(os.sep), folder.split(os.sep)
    if "**" in parts:
        return True
    # A shorter pattern names a folder above, a longer one a path inside.
    return all(_glob_match(t, p) for t, p in zip(target, parts, strict=False))


BRACE = re.compile(r"\{([^{}]*)\}")
BRACE_SEQUENCE = re.compile(r"(-?\d+|[A-Za-z])\.\.(-?\d+|[A-Za-z])(?:\.\.-?\d+)?")
# Past this many words a brace is taken to reach the settings.
BRACE_LIMIT = 1024


def _brace_words(pattern):
    """The words the shell expands the braces in `pattern` to, innermost
    first: `{a,b}` lists, and `{1..3}` or `{a..c}` sequences (a step is
    ignored, so a stepped one yields more words, never fewer)."""
    words, done = [pattern], []
    while words:
        word = words.pop()
        match = next(
            (m for m in BRACE.finditer(word) if "," in m[1] or BRACE_SEQUENCE.fullmatch(m[1])),
            None,
        )
        if not match:
            done.append(word)
            continue
        seq = BRACE_SEQUENCE.fullmatch(match[1])
        if not seq:
            items = match[1].split(",")
        elif seq[1].lstrip("-").isdigit() and seq[2].lstrip("-").isdigit():
            low, high = sorted((int(seq[1]), int(seq[2])))
            # An end with a leading zero (`01`, `-01`) pads every word to the
            # wider end, as Bash does: `{01..10}` is 01 to 10.
            padded = any(
                e.lstrip("-").startswith("0") and len(e.lstrip("-")) > 1 for e in seq.groups()[:2]
            )
            width = max(len(seq[1]), len(seq[2])) if padded else 0
            items = [str(n).zfill(width) for n in range(low, min(high, low + BRACE_LIMIT) + 1)]
        else:
            low, high = sorted((ord(seq[1][0]), ord(seq[2][0])))
            items = [chr(n) for n in range(low, high + 1)]
        words += [word[: match.start()] + item + word[match.end() :] for item in items]
        if len(words) + len(done) > BRACE_LIMIT:
            return None
    return done


def _glob_matches(words):
    """The paths the shell could expand brace `words` to: each word without
    a glob as it is, and each match of one that exists, hidden ones included
    (the shell may be set to match them). A glob that matches nothing stays
    literal, and the command then fails to find the folder it names."""
    for word in words:
        if any(c in word for c in "*?["):
            yield from glob.iglob(word, include_hidden=True)
        else:
            yield word


def _settings_under(path, ctx):
    return any(
        containers.under(path, folder) or containers.under(folder, path)
        for folder in ctx.get("settings", ())
    )


def _settings_target(path, ctx):
    """Whether `path` is in, or holds, a folder of the guard's own settings,
    whose files widen what it lets through (an owner) or turn a check off."""
    # After a cd, a relative name is read against the wrong folder; the
    # settings' own names then count wherever they are.
    base = os.path.basename(path.rstrip(os.sep))
    if ctx.get("home_unknown") and any(_glob_match(n, base) for n in POLICY_SETTING_NAMES):
        return True
    if any(c in path for c in GLOB_CHARS):
        # The shell expands a glob or a brace before the command runs, so
        # the pattern counts if it can name a settings folder, a folder
        # above one, or a file in one, as spelled or through a link it
        # matches. Past BRACE_LIMIT words it is taken to.
        if any(_glob_reaches(path, folder) for folder in ctx.get("settings", ())):
            return True
        words = _brace_words(path)
        return words is None or any(
            _settings_under(os.path.realpath(match), ctx) for match in _glob_matches(words)
        )
    return _settings_under(path, ctx)


def _gh_cluster_repo(word, text):
    """For a short cluster (`-sR`, `-dRo/r`, `-bRead`): the -R value it
    holds, the rest of the word ("" when the value is the next word), or
    None when it holds no -R, or when a flag taking text comes first and
    takes the rest of the word as its value (`-bRead` is a body, "Read")."""
    if not _short_cluster(word) or not word[1:].isascii():
        return None
    for index, char in enumerate(word[1:], 1):
        if char == "R":
            return word[index + 1 :].lstrip("=")
        if "-" + char in text:
            return None
    return None


def _gh_repo_flag(word, text):
    """Whether a word is -R/--repo in any spelling, a short cluster holding
    R before any flag taking text (`-sR`, `-dRo/r`) included."""
    return (
        word in ("-R", "--repo")
        or word.startswith("--repo=")
        or _gh_cluster_repo(word, text) is not None
    )


def _gh_owner(value):
    """(owner, expands) of a -R value ([HOST/]OWNER/REPO or a URL), or None
    for an empty one."""
    url = GH_URL.match(value)
    parts = value.split("/")
    owner = url.group(1) if url else (parts[-2] if len(parts) > 1 else value)
    return (owner.lower(), _expands([owner])) if owner else None


def _gh_read(words):
    """The words of a gh command read for the upstream check: (repos,
    positional). repos are the -R/--repo values, in any spelling and before
    the command or after it, and the GitHub URLs given as arguments, as
    (owner, expands). positional are the words that are neither an option
    nor the value of a free text option, the command's own words first. A
    text option takes the next word whatever it looks like, as gh's flag
    parser does (`-b --repo=x` is a body)."""
    repos, positional, i, flagged = [], [], 0, False
    while i < len(words):
        word = words[i]
        nxt = words[i + 1] if i + 1 < len(words) else ""
        text = GH_TEXT_FLAGS
        if positional[:1] in (["pr"], ["issue"]) and positional[1:2] in (["close"], ["reopen"]):
            text += GH_COMMENT_FLAGS
        if word == "--":
            # After it, only selectors, a URL among them. It may also be the
            # value of an option the guard takes for a switch (`-H -- -R
            # up/r`), so an -R after it still counts.
            after = words[i + 1 :]
            for j, word in enumerate(after):
                url = GH_URL.match(word)
                if url:
                    repos.append((url.group(1).lower(), _expands([url.group(1)])))
                elif word in ("-R", "--repo") and j + 1 < len(after):
                    repos.append(_gh_owner(after[j + 1]))
                elif word.startswith("--repo="):
                    repos.append(_gh_owner(word.split("=", 1)[1]))
                elif _gh_cluster_repo(word, ()):
                    repos.append(_gh_owner(_gh_cluster_repo(word, ())))
                positional.append(word)
            break
        if _gh_repo_flag(word, text):
            if word.startswith("--repo="):
                value, i = word.split("=", 1)[1], i + 1
            elif word in ("-R", "--repo"):
                value, i = nxt, i + 2
            else:
                rest = _gh_cluster_repo(word, text)
                value, i = (rest, i + 1) if rest else (nxt, i + 2)
            repos.append(_gh_owner(value))
            flagged = True
        elif word in text:
            i += 2
        elif word.startswith("-") and len(word) > 1:
            i += 1
        else:
            url = GH_URL.match(word)
            if url:
                repos.append((url.group(1).lower(), _expands([url.group(1)])))
            positional.append(word)
            i += 1
    return [r for r in repos if r], positional, flagged


def _gh_upstream(seg, ctx):
    """A write to a repository outside the user's own GitHub owners asks,
    for a person to see what goes out under their name: an issue post the
    environment checks is allowed unattended, every other write is not. A
    write whose repository, command or selector the shell expands cannot be
    told, and says so. Off when no owners are configured (gh_owners)."""
    owners = ctx.get("gh_owners")
    if not owners:
        return
    repos, positional, flagged = _gh_read(seg.words[1:])
    # GH_REPO points gh at a repository as -R does, unless an -R overrides
    # it. Every value the line assigns it counts, wherever on the line (a
    # statement of its own, `GH_REPO=x;`, keeps it exported). Set by a
    # setter the guard does not follow, its value is not known here.
    env_repo = seg.env.get("GH_REPO", ctx["env"].get("GH_REPO", ""))
    env_repos = [env_repo, *ctx.get("line_values", {}).get("GH_REPO", [])]
    if not flagged:
        repos += [r for r in map(_gh_owner, filter(None, env_repos)) if r]
    env_unknown = not flagged and (
        (
            "GH_REPO" in ctx.get("line_env", ())
            and "GH_REPO" not in seg.env
            and "GH_REPO" not in ctx.get("line_values", {})
        )
        or ctx.get("sets_variables", False)
    )
    # A group the shell expands may hold the verb too (`gh {pr,create}`).
    if positional[:1] == ["api"] or len(positional) < 2 - _expands(positional[:1]):
        return
    group, verb, rest = positional[0], (positional[1:2] or [""])[0], positional[2:]
    nested = verb in GH_NESTED and bool(rest)
    if nested:
        verb, rest = rest[0], rest[1:]
    unknown = _expands([group]) or _expands([verb])
    reads = GH_READ_VERBS | ({"clone"} if group == "repo" else set())
    if not unknown and (group not in GH_REPO_GROUPS or verb in reads):
        return
    # `gh repo edit OWNER/REPO`, `gh issue transfer 4 OWNER/REPO`.
    if (group == "repo" and not nested) or (group, verb) == ("issue", "transfer"):
        for word in rest:
            match = GH_REPO_ARG.match(word)
            if match and not GH_URL.match(word):
                repos.append((match.group(1).lower(), _expands([match.group(1)])))
    command = f"gh {group} {verb}"
    outside = sorted({owner for owner, expands in repos if not expands and owner not in owners})
    # --delete-last deletes a comment, and --edit-last is a form the broker
    # does not take: neither is a post.
    post = group == "issue" and verb in GH_UPSTREAM_ISSUE
    post = post and not any(w.startswith(("--delete-last", "--edit-last")) for w in seg.words)
    if outside and post:
        yield Finding(
            "high",
            f"{command} posts publicly to {', '.join(outside)}, outside your own GitHub owners",
            "gh-upstream-issue",
        )
    elif outside:
        yield Finding(
            "high",
            f"{command} writes to {', '.join(outside)}, outside your own GitHub owners",
            "gh-upstream-write",
        )
    elif (
        unknown
        or env_unknown
        or any(expands for _, expands in repos)
        or _expands(rest)
        # Any word the shell splits may become another -R (`-R o/$NAME`,
        # `-b $BODY`), and gh takes the last.
        or any(c in word for word in seg.words[1:] for c in SHELL_SPLITS)
    ):
        # A selector the shell expands may be a URL, which gh prefers to -R.
        yield Finding(
            "high",
            f"{command} names its command, repository or selector through an expansion, so"
            " whether it writes to one of your own cannot be told",
            "gh-repo-unresolved",
        )


def _gh_without_repo(args):
    """The gh words with any -R/--repo before the command dropped (gh reads
    `gh -R o/r pr close 12` as `gh pr close 12 -R o/r`), and whether a
    dropped value holds an expansion, which may split into more words."""
    expanded = False
    while args:
        if args[0] in ("-R", "--repo"):
            expanded = expanded or _expands(args[1:2])
            args = args[2:]
        elif args[0].startswith("--repo=") or (args[0].startswith("-R") and len(args[0]) > 2):
            expanded = expanded or _expands(args[:1])
            args = args[1:]
        else:
            break
    return args, expanded


# Expansions that can turn one word into another or into several: a brace,
# a variable and a command substitution. The parser keeps no quotes, so a
# `$` in a quoted comment counts too.
SHELL_SPLITS = "{$`"


def _gh_close_deletes_branch(args):
    """Whether `gh pr ... close` (the words after `pr`, -R/--repo allowed
    before the verb) may delete the branch: -d or --delete-branch anywhere,
    whatever value follows (gh takes the last, and a false one is rare
    enough to hand off too), or any word with a brace, a variable or a
    command substitution, or a glob outside an option value or in a value
    holding no space or a bracket, which the shell may expand into one. A
    verb the
    shell expands (`{close,12}`, `$verb`) counts as close. A pull request
    named by a branch or URL holding "delete-branch" is no option.
    -c/--comment and -R/--repo take a value (the next word, or the rest of
    a short cluster), skipped to find the verb but searched all the same,
    a short cluster letter by letter, since a word the guard takes for a
    value when gh does not would hide a flag in it; after `--` come only
    pull requests."""
    opts, plain, verb, skip, hidden = [], [], "", False, False
    for arg in args:
        if not skip and arg == "--":
            break
        # An option or value before the verb that the shell expands may
        # hold the verb itself (`gh pr -R $ARGS`).
        hidden = hidden or (not verb and (skip or arg.startswith("-")) and _expands([arg]))
        opts.append(arg)
        if skip:
            skip = False
            if _short_cluster(arg):
                opts.extend("-" + char for char in arg[1:])
            if " " not in arg or "[" in arg:
                plain.append(arg)
        elif arg in ("--comment", "--repo"):
            skip = True
        elif arg.startswith(("--comment=", "--repo=")):
            pass
        elif _short_cluster(arg):
            carries = False
            for i, char in enumerate(arg[1:], 1):
                if char in "cR":
                    skip = i == len(arg) - 1
                    carries = not skip
                    break
                opts.append("-" + char)
            plain.append(arg[:i] if carries else arg)
        else:
            plain.append(arg)
            if not verb and not arg.startswith("-"):
                verb = arg
    # A glob counts outside option values only: it expands to file names
    # (`*delete-branch` to a file named --delete-branch), while a comment
    # asking a question is common. A value holding no space is read like a
    # word of its own, since an unquoted glob there (`--comment *`) can
    # expand into several words, -d among them; so is the part of a short
    # cluster before the letter taking a value (`-?cWhy` to `-dcWhy`). A
    # space outside a bracket only matches names holding one, never -d, but
    # an escaped one inside a bracket is one choice among others
    # (`[-d\ ]*`), so a value with a bracket is read whatever it holds.
    return (verb == "close" or _expands([verb]) or hidden) and (
        any(
            o == "-d" or o.startswith("--delete-branch") or any(c in o for c in SHELL_SPLITS)
            for o in opts
        )
        or any(c in w for w in plain for c in "*?[")
    )


GH_FIELD_FLAGS = ("-f", "-F", "--field", "--raw-field", "--input")


def _field_reads_file(arg, nxt):
    """Whether this gh api field reads its value from a file: only `-F` and
    `--field` do, for a value that starts with `@` (`-F query=@q.graphql`);
    `-f` and `--raw-field` send it as a literal string."""
    if arg in ("-F", "--field"):
        field = nxt
    elif arg.startswith("--field="):
        field = arg.split("=", 1)[1]
    elif arg.startswith("-F") and not arg.startswith("--"):
        field = arg[2:]
    else:
        return False
    return field.partition("=")[2].startswith("@") or field.startswith("@")


def _gh_api(args):
    method, has_body, mutation, body_from_file = None, False, False, False
    for i, arg in enumerate(args):
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if arg in ("-X", "--method"):
            method = nxt
        elif arg.startswith("--method="):
            method = arg.split("=", 1)[1]
        elif arg.startswith("-X") and len(arg) > 2:
            method = arg[2:]
        elif (
            arg in GH_FIELD_FLAGS
            or arg.startswith(("--field=", "--raw-field=", "--input="))
            or (arg[:2] in ("-f", "-F") and len(arg) > 2)
        ):
            has_body = True
            value = nxt if arg in GH_FIELD_FLAGS else arg.split("=", 1)[-1]
            if "mutation" in value:
                mutation = True
            if arg == "--input" or arg.startswith("--input=") or _field_reads_file(arg, nxt):
                body_from_file = True
    if "graphql" in args:
        # A query read from a file is unseen, whatever the inline fields say,
        # so it is never taken for the inline mutation a mode may allow.
        if body_from_file:
            yield Finding("moderate", "a GraphQL query read from a file may be a mutation")
        elif mutation:
            yield Finding(
                "moderate", "a GraphQL mutation changes data on GitHub", "graphql-mutation"
            )
        return
    if method is None:
        method = "POST" if has_body else "GET"
    if method.upper() not in ("GET", "HEAD"):
        # POST and PATCH are what the review flow sends (replies); PUT and
        # DELETE replace or remove, and no mode lets them through unasked.
        key = "gh-api-write" if method.upper() in ("POST", "PATCH") else ""
        yield Finding("moderate", f"gh api {method.upper()} changes data on GitHub", key)


# HTTP clients

CURL_BODY = (
    "-d",
    "--data",
    "--data-ascii",
    "--data-raw",
    "--data-binary",
    "--data-urlencode",
    "--json",
    "-F",
    "--form",
    "--form-string",
    "-T",
    "--upload-file",
)


def _curl_outputs(args):
    """Every local path curl would write: -o/--output in any spelling, and
    --output-dir, where -O and --remote-name-all write."""
    for i, arg in enumerate(args):
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if arg in ("-o", "--output", "--output-dir") and nxt:
            yield nxt
        elif arg.startswith(("--output=", "--output-dir=")):
            yield arg.split("=", 1)[1]
        elif _short_cluster(arg) and "o" in arg[1:]:
            # -ofile, or a cluster such as -sSLo with the path next.
            rest = arg[arg.index("o", 1) + 1 :]
            if rest:
                yield rest
            elif nxt:
                yield nxt


def _curl(seg, ctx):
    method = None
    for target in _curl_outputs(seg.words[1:]):
        finding = _write_finding(containers.expand(target, ctx["cwd"], ctx["home"]), ctx)
        if finding:
            yield finding
            return
    for i, arg in enumerate(seg.words[1:], start=1):
        nxt = seg.words[i + 1] if i + 1 < len(seg.words) else ""
        if arg in ("-X", "--request"):
            method = nxt
        elif arg.startswith("--request="):
            method = arg.split("=", 1)[1]
        elif arg.startswith("-X") and len(arg) > 2:
            method = arg[2:]
        elif arg.split("=", 1)[0] in CURL_BODY or (arg[:2] in ("-d", "-F", "-T") and len(arg) > 2):
            yield Finding("moderate", "curl sends a request body")
            return
    if method and method.upper() not in ("GET", "HEAD", "OPTIONS"):
        yield Finding("moderate", f"curl {method.upper()} changes data on the server")


def _wget(seg, ctx):
    if any(
        a.startswith(("--post-data", "--post-file", "--method", "--body-data", "--body-file"))
        for a in seg.words[1:]
    ):
        yield Finding("moderate", "wget sends a request that changes data on the server")


# rm


def _rm(seg, ctx):
    args = seg.words[1:]
    recursive = any(
        a in ("-r", "-R", "--recursive") or (_short_cluster(a) and ("r" in a or "R" in a))
        for a in args
    )
    if "--no-preserve-root" in args:
        yield Finding("critical", "rm --no-preserve-root")
        return
    for target in args:
        path = containers.expand(target, ctx["cwd"], ctx["home"])
        # The home folder and above are said as such below.
        if (
            not target.startswith("-")
            and not (path == "/" or containers.under(ctx["home"], path))
            and _settings_target(path, ctx)
        ):
            yield Finding("critical", "rm removes the guard's own settings")
            return
    if not recursive:
        return
    home = ctx["home"]
    targets = [a for a in args if not a.startswith("-")]
    for target in targets:
        if target in ("*", "/*", "~/*", "$HOME/*", "${HOME}/*", ".*"):
            yield Finding("severe", f"rm -r {target} matches far more than a project")
            continue
        path = containers.expand(target, ctx["cwd"], home)
        if path == "/" or containers.under(home, path):
            yield Finding(
                "severe", f"rm -r {target} removes the home folder or everything above it"
            )
        elif containers.credential_target(path, home):
            yield Finding("critical", f"rm -r {target} removes credentials")
        elif any(containers.under(path, root) for root in ctx["protected"]):
            yield Finding("severe", f"rm -r {target} is inside a protected deployment")


# AWS CLI

AWS_VALUE_GLOBALS = {
    "--region",
    "--profile",
    "--output",
    "--endpoint-url",
    "--ca-bundle",
    "--cli-read-timeout",
    "--cli-connect-timeout",
    "--color",
    "--query",
    "--page-size",
    "--max-items",
    "--starting-token",
}
AWS_READ_PREFIXES = ("describe-", "list-", "get-", "head-", "lookup-", "search-", "batch-get-")
AWS_SECRET_READS = {
    "get-secret-value",
    "get-login-password",
    "get-session-token",
    "get-federation-token",
    "get-authorization-token",
    "decrypt",
}
AWS_IRREVERSIBLE = {"schedule-key-deletion", "delete-secret"}


def _aws(seg, ctx):
    service, op = _aws_service_op(seg.words[1:])
    if service is None or op is None:
        return
    rest = seg.words[1:]
    if service == "s3":
        if op == "rm" and "--recursive" in rest:
            yield Finding("severe", "aws s3 rm --recursive deletes every matching object")
        elif op == "rb" and "--force" in rest:
            yield Finding("severe", "aws s3 rb --force deletes a bucket and its contents")
        elif op in ("cp", "mv", "rm", "rb", "mb", "sync"):
            yield Finding("moderate", f"aws s3 {op} changes stored objects", "aws-write")
        return
    if op in AWS_IRREVERSIBLE or (op.startswith("delete-") and "--skip-final-snapshot" in rest):
        yield Finding("severe", f"aws {service} {op} cannot be undone")
    elif op in AWS_SECRET_READS:
        yield Finding("high", f"aws {service} {op} returns a secret value")
    elif op.startswith("get-parameter") and "--with-decryption" in rest:
        yield Finding("high", f"aws {service} {op} --with-decryption returns a secret value")
    elif op.startswith(AWS_READ_PREFIXES):
        return
    else:
        yield Finding("moderate", f"aws {service} {op} changes AWS resources", "aws-write")


def _aws_service_op(words):
    i, found = 0, []
    while i < len(words) and len(found) < 2:
        word = words[i]
        if word.startswith("-"):
            if word in AWS_VALUE_GLOBALS:
                i += 2
                continue
            i += 1
            continue
        found.append(word)
        i += 1
    if len(found) < 2:
        return (found[0] if found else None), None
    return found[0], found[1]


# container engines

ENGINE_TARGETED = {
    "stop",
    "kill",
    "rm",
    "restart",
    "exec",
    "pause",
    "unpause",
    "update",
    "rename",
    "start",
    "attach",
    "cp",
    "commit",
    "export",
}
ENGINE_WITH_VALUE = {
    "-t",
    "--time",
    "-s",
    "--signal",
    "-e",
    "--env",
    "--env-file",
    "-w",
    "--workdir",
    "-u",
    "--user",
    "--detach-keys",
    "--preserve-fds",
    "--depend",
    "--cidfile",
    "--filter",
}
COMPOSE_READ_ONLY = {"ps", "logs", "config", "images", "top", "version", "ls", "port", "events"}


def _engine(seg, ctx):
    engine = seg.name
    args = seg.words[1:]
    if args and args[0].startswith("-") and args[0] not in ("--version", "-v", "--help", "-h"):
        yield Finding("high", f"{engine} {args[0]} changes which engine or storage is used")
        return
    if args[:1] == ["container"]:
        args = args[1:]
    if not args:
        return
    sub, rest = args[0], args[1:]
    if sub == "compose":
        yield from _compose(seg, ctx, rest)
    elif sub in ("run", "create"):
        for severity, reason in containers.run_findings(
            rest, ctx["cwd"], ctx["home"], ctx["protected"]
        ):
            yield Finding(severity, f"{engine} {sub} {reason}")
    elif sub == "cp":
        yield from _engine_cp(engine, rest, ctx)
    elif sub in ENGINE_TARGETED:
        if sub == "rm" and _removes_volumes(rest):
            yield Finding("high", f"{engine} rm --volumes removes the container's volumes too")
        yield from _targeted(engine, sub, rest, ctx)


def _removes_volumes(args):
    """`rm -v`/`--volumes` or `compose down -v`: the volumes go with the
    containers, and a removed volume takes its data with it. Its own finding,
    with no key, so a mode that allows removing containers still refuses it."""
    return any(a == "--volumes" or (_short_cluster(a) and "v" in a) for a in args)


def _engine_cp(engine, rest, ctx):
    dests = [a for a in rest if not a.startswith("-")]
    # podman cp SRC DEST; a host DEST has no leading "container:".
    for token in dests[1:]:
        if ":" in token.split("/", 1)[0]:
            continue  # container:path
        finding = _write_finding(containers.expand(token, ctx["cwd"], ctx["home"]), ctx)
        if finding:
            yield finding
            return


def _targets(sub, rest):
    targets, i = [], 0
    while i < len(rest):
        arg = rest[i]
        if arg in ENGINE_WITH_VALUE:
            i += 2
            continue
        if not arg.startswith("-"):
            targets.append(arg.split(":", 1)[0] if sub == "cp" else arg)
            if sub in ("exec", "attach", "commit", "export", "rename", "update"):
                break
        i += 1
    return targets


def _targeted(engine, sub, rest, ctx):
    roots = ctx["protected"]
    if any(a in ("-a", "--all", "-l", "--latest") for a in rest):
        if roots:
            yield Finding("high", f"{engine} {sub} --all can reach the protected deployment")
        return
    if not roots:
        return
    for target in _targets(sub, rest):
        info = ctx["inspect"](engine, "container", target)
        root = containers.container_protected(info, roots)
        if root:
            yield Finding("severe", f"{target} belongs to the protected deployment in {root}")


def _compose(seg, ctx, rest=None):
    if rest is None:
        rest = seg.words[1:]
    files = [rest[i + 1] for i, a in enumerate(rest[:-1]) if a in ("-f", "--file")]
    sub = next((a for a in rest if not a.startswith("-") and a not in files), None)
    if sub in COMPOSE_READ_ONLY or sub is None:
        return
    if sub == "down" and _removes_volumes(rest):
        yield Finding("high", "compose down --volumes removes the project's volumes too")
    places = [ctx["cwd"]] + [containers.expand(f, ctx["cwd"], ctx["home"]) for f in files]
    for root in ctx["protected"]:
        if any(containers.under(p, root) for p in places):
            yield Finding("severe", f"compose {sub} acts on the protected deployment in {root}")
            return
