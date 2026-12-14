# SPDX-License-Identifier: Apache-2.0
"""Host path and container-engine checks shared by the guard and agent-scratch.

The functions here answer questions a command prefix cannot: does a path hold
credentials, would writing it change what runs next, does a container run
widen what it can reach, does a container belong to a protected deployment.
Each returns a (severity, reason) pair or None; severities are the scale in
docs/POLICY.md (read, low, moderate, high, severe, critical).
"""

import json
import os
import subprocess

# Folders under $HOME whose contents are credentials: reading one, mounting
# one into a container, or writing one is treated as critical.
CREDENTIAL_DIRS = [
    ".ssh",
    ".gnupg",
    ".aws",
    ".docker",
    ".password-store",
    ".pki",
    ".codex",
    ".config/gh",
    ".config/gcloud",
    ".kube",
    # agent-policy's own backups (make backup): byte-for-byte copies of the
    # policy folders, which can carry a token someone put in a settings file.
    ".local/state/agent-policy",
]
# Top-level names matched by prefix: Claude Code keeps its login under
# ~/.claude, and a second profile usually sits next to it under a similar
# name (CLAUDE_CONFIG_DIR).
CREDENTIAL_PREFIXES = [".claude"]
# Single files under $HOME that hold secrets.
CREDENTIAL_FILES = [
    ".netrc",
    ".git-credentials",
    ".pgpass",
    ".npmrc",
    ".pypirc",
    ".terraformrc",
    ".terraform.d/credentials.tfrc.json",
]
# Basenames that are secrets wherever they sit.
CREDENTIAL_NAMES = {
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    ".credentials.json",
    "auth.json",
}
CREDENTIAL_SUFFIXES = (".pem",)

# Files whose contents run as code the next time a shell or tool starts, so
# writing one turns a file write into code execution. Dirs on PATH or that a
# runtime scans are included.
EXEC_FILES = [
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".kshrc",
    ".gitconfig",
    ".inputrc",
]
EXEC_DIRS = [".local/bin", ".asdf", ".config/fish", ".config/environment.d"]
# The guard's own settings: writing them widens what it lets through, so a
# write there is refused like a startup file.
POLICY_SETTINGS = ".config/agent-policy"

# Broader agent, config and system state: mounting it into a container is
# high rather than critical (no raw credential, but still not the project).
SENSITIVE_HOME = [".config", ".mozilla", ".local/share/containers", ".gitconfig"]
SENSITIVE_SYSTEM = ["/etc", "/root", "/var", "/usr", "/boot", "/proc", "/sys", "/dev", "/run"]

HOST_NAMESPACES = {"--pid", "--ipc", "--uts", "--network", "--net", "--cgroupns", "--userns"}
SCRATCH_LABEL = "io.agent-policy.scratch"


def under(path, root):
    path, root = os.path.normpath(path), os.path.normpath(root)
    return path == root or path.startswith(root.rstrip("/") + "/")


def home_prefix(path):
    """The length of a leading `${HOME}` or `$HOME` (only at a name boundary:
    `$HOMEX` is another variable), or 0."""
    if path.startswith("${HOME}"):
        return len("${HOME}")
    if path.startswith("$HOME") and (len(path) == 5 or not (path[5].isalnum() or path[5] == "_")):
        return len("$HOME")
    return 0


def expand(path, cwd, home, resolve=True):
    prefix = home_prefix(path)
    if prefix:
        path = home + path[prefix:]
    if path == "~" or path.startswith("~/"):
        path = home + path[1:]
    if not os.path.isabs(path):
        path = os.path.join(cwd, path)
    # realpath follows any symlink on the way, so a link that points at a
    # credential or a startup file is judged by where it leads. A path that
    # does not exist yet is only normalized. Without `resolve`, the path as
    # the command names it, `..` and links left in place.
    return os.path.realpath(path) if resolve else path


def opened_entry(path):
    """The directory entry a command opens at `path` (absolute, as named):
    its folder resolved as the kernel walks it, so a `..` after a link leaves
    the link's target, and its last name left as it is, link or not."""
    return os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))


def has_unexpanded(source):
    """A mount or path source carrying a shell variable or substitution the
    guard cannot resolve, so it cannot judge where it points."""
    return "$" in source or "`" in source


def memory_note(rel):
    """Whether `rel` (relative to $HOME, in a Claude Code profile folder) is
    in a project's memory folder, projects/<project>/memory, where Claude Code
    keeps the notes an agent writes for itself and reads back. They hold no
    credential."""
    parts = rel.split(os.sep)
    return len(parts) >= 5 and parts[1] == "projects" and parts[3] == "memory"


def tool_output(rel):
    """Whether `rel` (relative to $HOME, in a Claude Code profile folder) is
    in a tool-results folder: projects/<project>/<session>/tool-results, where
    Claude Code saves a tool output too large to show inline and tells the
    agent to read it. It holds only what the agent already ran and saw a
    preview of."""
    parts = rel.split(os.sep)
    return len(parts) >= 5 and parts[1] == "projects" and parts[4] == "tool-results"


def session_transcript(rel):
    """Whether `rel` (relative to $HOME, in a Claude Code profile folder) has
    the shape of a session transcript, projects/<project>/<session>.jsonl."""
    parts = rel.split(os.sep)
    return len(parts) == 4 and parts[1] == "projects" and parts[3].endswith(".jsonl")


def _exempt(path, rel, reading, writing, transcript):
    """Whether a file under a Claude Code profile folder may be read or
    written although the folder holds the login (docs/POLICY.md). A folder is
    never exempt: a recursive read that follows links (`grep -R`, `rg -L`,
    `zip -r`) could walk out of it to a credential."""
    if os.path.isdir(path):
        return False
    if reading and (tool_output(rel) or memory_note(rel)):
        return True
    # The current session's own transcript, and only that file: the hook is
    # told its path, so another session's transcript stays refused (#191).
    if reading and transcript and session_transcript(rel):
        return path == os.path.realpath(transcript)
    # A memory note, written by a shell as the Edit tool already writes it.
    return writing and memory_note(rel) and rel.endswith(".md")


def memory_note_file(path, home):
    """Whether `path` (absolute) is a `.md` memory note in a Claude Code
    profile folder: a file the agent's own editor tool may write. A path
    outside `home` starts its relative form with `..`, no profile folder."""
    rel = os.path.relpath(path, home)
    top = rel.split(os.sep, 1)[0]
    return any(top.startswith(p) for p in CREDENTIAL_PREFIXES) and _exempt(
        path, rel, False, True, None
    )


def tilde(path, home):
    """`path` (absolute, under `home`) written from `~`."""
    return "~/" + os.path.relpath(path, home)


def credential_target(path, home, reading=False, writing=False, transcript=None):
    """The credential location `path` (absolute) reads or writes, or None.
    With `reading`, a read of a Claude Code tool output file or memory note,
    or of `transcript` (the current session's own), is not one; with
    `writing`, a write of a memory note is not one."""
    for rel in CREDENTIAL_DIRS:
        full = os.path.join(home, rel)
        if under(path, full) or under(full, path):
            return f"~/{rel}"
    if under(path, home) and path != home:
        rel = os.path.relpath(path, home)
        top = rel.split(os.sep, 1)[0]
        if any(top.startswith(p) for p in CREDENTIAL_PREFIXES) and not _exempt(
            path, rel, reading, writing, transcript
        ):
            return f"~/{top}"
    for rel in CREDENTIAL_FILES:
        if path == os.path.join(home, rel):
            return f"~/{rel}"
    base = os.path.basename(path)
    if base in CREDENTIAL_NAMES or base.endswith(CREDENTIAL_SUFFIXES):
        return base
    return None


def sensitive_home_entry(path, home):
    """The broader home state `path` overlaps (not a raw credential), or None."""
    for rel in SENSITIVE_HOME:
        full = os.path.join(home, rel)
        if under(path, full) or under(full, path):
            return rel
    return None


def exec_target(path, cwd, home):
    """Why writing `path` (absolute) would change what runs next, or None."""
    for rel in EXEC_FILES:
        if path == os.path.join(home, rel):
            return f"~/{rel}, a startup file that runs on the next shell"
    for rel in EXEC_DIRS:
        if under(path, os.path.join(home, rel)):
            return f"~/{rel}, which is on PATH or scanned by a runtime"
    if under(path, os.path.join(home, POLICY_SETTINGS)):
        return f"~/{POLICY_SETTINGS}, the guard's own settings (protected paths, GitHub owners)"
    if os.sep + ".git" + os.sep + "hooks" + os.sep in path + os.sep:
        return "a git hook, which runs on the next git command"
    return None


def is_host_path(source):
    return source.startswith(("/", "~", ".")) or bool(home_prefix(source))


def mount_finding(source, cwd, home, protected):
    """(severity, reason) for mounting this host path or volume, or None."""
    if has_unexpanded(source):
        return ("high", f"mounts {source}, a path this guard cannot resolve")
    if not is_host_path(source):
        return None  # a named volume
    path = expand(source, cwd, home)
    if "podman.sock" in path or "docker.sock" in path:
        return ("critical", f"mounts the container engine socket ({path})")
    cred = credential_target(path, home)
    if cred:
        return ("critical", f"mounts {path}, which holds credentials ({cred})")
    for root in protected:
        if under(path, root) or under(root, path):
            return ("critical", f"mounts {path}, inside the protected deployment {root}")
    # The home folder itself, and any folder above it, holds the credential
    # folders, so credential_target() has already refused it.
    rel = sensitive_home_entry(path, home)
    if rel:
        return ("high", f"mounts {path}, which holds agent or tool state (~/{rel})")
    for root in SENSITIVE_SYSTEM:
        if under(path, root):
            return ("high", f"mounts the system path {path}")
    return None


def mount_sources(args):
    """(flag, host-or-volume source) pairs from -v/--volume/--mount options."""
    out = []
    for i, arg in enumerate(args):
        value = None
        if arg in ("-v", "--volume", "--mount") and i + 1 < len(args):
            value, flag = args[i + 1], arg
        elif arg.startswith(("--volume=", "--mount=")):
            flag, _, value = arg.partition("=")
        elif arg.startswith("-v") and len(arg) > 2:
            # -v/host:/c, -v=/host:/c and -vname:/c: every attached form.
            flag, value = "-v", arg[2:].removeprefix("=")
        if value is None:
            continue
        if flag == "--mount":
            fields = dict(p.partition("=")[::2] for p in value.split(","))
            # bind and glob name a host path, volume a named volume (which
            # agent-scratch must check too); tmpfs and the rest have no source.
            if fields.get("type", "volume") not in ("bind", "glob", "volume"):
                continue
            source = fields.get("source") or fields.get("src") or ""
            if not source:
                continue
        else:
            source = value.split(":", 1)[0]
        out.append((flag, source))
    return out


# Flags on `run`/`create` that widen what the container can reach, with the
# severity each one earns.
def run_findings(args, cwd, home, protected=()):
    """List of (severity, reason) for a `run`/`create` argument list."""
    found = []
    for i, arg in enumerate(args):
        name, eq, value = arg.partition("=")
        if eq == "" and i + 1 < len(args):
            value = args[i + 1]
        if name in ("--privileged",) and value.lower() not in ("false",):
            found.append(("high", "runs a privileged container"))
        elif name == "--rootfs":
            found.append(("critical", "runs directly on a host directory tree (--rootfs)"))
        elif name in ("--security-opt",) and any(
            s in value
            for s in ("unconfined", "label=disable", "label:disable", "label=type", "label:type")
        ):
            found.append(("high", f"turns off or rewrites confinement (--security-opt {value})"))
        elif name in HOST_NAMESPACES and value == "host":
            found.append(("high", f"shares the host's namespace ({name}=host)"))
        elif name in HOST_NAMESPACES and value.startswith("container:"):
            found.append(("high", f"joins another container's namespace ({name}={value})"))
        elif name in ("--cap-add", "--device", "--device-cgroup-rule"):
            found.append(("high", f"adds host capabilities or devices ({name})"))
        elif name == "--volumes-from":
            found.append(("high", f"inherits another container's mounts (--volumes-from {value})"))
        elif name == "--secret":
            found.append(
                ("critical", f"reads an engine secret into the container (--secret {value})")
            )
    for _flag, source in mount_sources(args):
        finding = mount_finding(source, cwd, home, protected)
        if finding:
            found.append(finding)
    return found


def git_tracks_only(workdir, path, source=None, timeout=5):
    """Whether git matches `path` to exactly that one tracked file, in the
    index or, with `source`, in that tree. A file in the working tree can
    still be a folder in git (a tracked folder replaced by a file), and git
    restores what it tracks. Any failure is no."""
    listing = (
        ["ls-files", "-z"] if source is None else ["ls-tree", "-r", "-z", "--name-only", source]
    )
    try:
        proc = subprocess.run(
            ["git", "-C", workdir, *listing, "--", path],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0 and set(proc.stdout.split("\0")) - {""} == {path}


def inspect(engine, kind, target, timeout=5):
    """`<engine> <kind> inspect <target>` as a dict, or None if it does not exist."""
    try:
        proc = subprocess.run(
            [engine, kind, "inspect", target],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return None
    if isinstance(data, list):
        data = data[0] if data else None
    return data


def labels_of(info):
    if not info:
        return {}
    return (info.get("Config") or {}).get("Labels") or info.get("Labels") or {}


def protected_paths(env=None):
    """Folders whose containers agents must never stop, remove or exec into.

    Machine-specific, so it is never committed: AGENT_POLICY_PROTECTED
    (os.pathsep separated) plus one path per line in
    $XDG_CONFIG_HOME/agent-policy/protected-paths.
    """
    env = os.environ if env is None else env
    home = env.get("HOME", os.path.expanduser("~"))
    paths = [p for p in env.get("AGENT_POLICY_PROTECTED", "").split(os.pathsep) if p]
    config = os.path.join(
        env.get("XDG_CONFIG_HOME") or os.path.join(home, ".config"),
        "agent-policy",
        "protected-paths",
    )
    try:
        with open(config, encoding="utf-8") as handle:
            paths += [line.strip() for line in handle if line.strip() and not line.startswith("#")]
    except OSError:
        pass
    return [expand(p, "/", home) for p in paths]


def container_protected(info, roots):
    """The protected root this container belongs to, or None."""
    if not info or not roots:
        return None
    labels = labels_of(info)
    candidates = [labels.get("com.docker.compose.project.working_dir", "")]
    candidates += [m.get("Source", "") for m in info.get("Mounts") or []]
    for path in candidates:
        for root in roots:
            if path and under(path, root):
                return root
    return None
