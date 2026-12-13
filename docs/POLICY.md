# The policy

Every command the policy lists carries a severity. The severity is the one
scale we categorize by; the decision an agent acts on (allow, ask, deny)
follows from it. This document is the scale, the rule format, and how to
change a rule.

## Severity scale

| Severity   | Decision | Meaning                                                                                                                                                       |
| ---------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `read`     | allow    | Read-only. No side effects.                                                                                                                                   |
| `low`      | allow    | Reversible, local, small blast radius (the git flow, a podman build, `agent-scratch`).                                                                        |
| `moderate` | ask      | Mutates recoverable state (remove a container, a `gh api` write, a request body).                                                                             |
| `high`     | ask      | Sensitive data, wide blast radius, or runs code; still recoverable (`terraform apply`, `kubectl apply`, discarding uncommitted work, reading a secret value). |
| `severe`   | deny     | Irreversible or destructive: rewrites remote history, destroys infrastructure, deletes data.                                                                  |
| `critical` | deny     | Exposes or exfiltrates credentials, defeats a safety gate (the git hooks), or can take over the host or the agent.                                            |

- **allow** runs with no prompt.
- **ask** is the agent's normal permission prompt.
- **deny** is a hand-off, not "never": the agent is refused and told to ask
  you to run the command yourself (`! <command>`). `severe` and `critical`
  are both deny; the split records why, and both are reported in the guard's
  message so the reason is visible.

Unlisted commands fall through to the agent's own judgment: Claude Code's
auto mode classifier or prompt, Codex's sandbox and approval policy.

A static rule in `policy/` can only name a command by prefix. The guard
(`hooks/guard`) assigns severity to what a prefix cannot see: a credential
path read or written, a container mount, a git config that runs a command,
an AWS write verb mid-line. A guard finding of `severe` or `critical`
overrides an `allow` from the static rules, which is how `cat` stays allowed
in general but `cat ~/.ssh/id_ed25519` is refused.

## Modes

The policy as written is `hardened`, the default everywhere. Two more modes
exist for an environment that knows who is watching, such as a
devcontainer-airlock session, which picks one per session. Each is a
rendering of the same rules (`tools/render.py --mode`), and the guard is told
which one it runs under (`guard --mode`). A mode is named for who is there;
the severity scale above rates one command, and each mode decides what
happens to each rating.

| Mode         | Who is there            | What changes                                                       |
| ------------ | ----------------------- | ------------------------------------------------------------------ |
| `hardened`   | the user, at every step | nothing: the policy as written                                     |
| `supervised` | the user, driving       | only a judgment asks; the rest goes to the auto mode classifier    |
| `unattended` | nobody                  | nothing asks: what would ask is denied, unless named for this mode |

Supervised is for a session the user drives, inside an environment that
holds the boundary itself, and it is there to stop the prompts that
inspecting, parsing and fetching bring, so that a prompt means a decision.
It gives up every finding the guard raises only because it cannot judge the
line:

- a read or a write of a path the guard cannot resolve (`cat $f`,
  `cp a "$d"`, `gh pr view 1 > "$f"`);
- a command line it cannot parse, such as an unbalanced quote;
- a script nested in the line (`bash -c`, `eval`, a substitution) that does
  not tokenize, or that nests deeper than the guard reads;
- a yq expression that loads a file it names itself.

It also gives up two findings that are judgments, each for a reason of its
own:

- an AWS write (`aws ec2 run-instances`). No static rule allows one, so it
  goes to the classifier; the static rules that ask for one (`aws s3 cp`,
  `mv`, `rm`...) still ask.
- the review flow's GitHub writes: `gh api` POST and PATCH, and GraphQL
  mutations. A static rule allows `gh api` as a read, so these are allowed
  rather than left to the classifier, as in unattended. The environment
  limits them: devcontainer-airlock's gh broker passes only a reply to a
  review comment and the mutations on its list (resolving a thread).

The guard returns no decision for these, the same silence it gives a line it
finds nothing on. The static rules then decide, and what no rule names goes
to Claude Code's auto mode classifier: the session runs with
`--permission-mode auto`, as unattended does. The static rules are the ones
hardened renders, unchanged, since a command no rule names already falls to
the classifier. Every other finding keeps its decision. Each `high` finding
and rule still asks (applying or deploying infrastructure, pushing straight
to `main`, discarding work, a release, repository settings), and so do the
`moderate` ones that a static rule would otherwise allow outright, where
nothing in the environment limits them: `gh api` PUT and DELETE, `curl` or
`wget` sending data, `git push --tags`, and a `kubeseal` argument the guard
cannot read. Every deny stays a deny.

A line the guard cannot read whole is still read as far as it can be, so a
deny written beside the part it gives up stays a deny: in supervised the
guard reads nested scripts and substitutions sixteen levels deep rather than
four, and reads a line with an unbalanced quote one line at a time, a nested
script included, since the shell runs each line before it reads the next. A
backslash continuation joins its two lines first, so a command split over
them is read whole, and only a line that cannot be read on its own is
skipped. `git push --force origin x` followed by a line with an unbalanced
quote is denied, inside `bash -c` too, and so is `eval` five deep around a
read of `~/.ssh`. A credential path hidden behind a variable the guard cannot
resolve is left to the classifier and stopped by the sandbox, which denies
reading every credential path. A write to such a path is confined by the
sandbox too, except through a command the sandbox does not run (its
excluded commands), where only the workbench around it holds.

The guard takes supervised only when the environment declares it, because
the mode is only as safe as what surrounds the agent. Two things must hold:
`AGENT_POLICY_MODE` is `supervised` in the guard's environment, which a
devcontainer-airlock workbench sets for the session and which no command the
agent runs can change for the agent or its hooks; and the guard runs in a
container (`/run/.containerenv`, the file podman writes into every container
it runs, exists). A host has no such file, so a drop-in rendered for
supervised and installed on a plain host cannot take effect there by
accident. When either is missing, or the agent is Codex, the guard runs
hardened and says so: a `systemMessage` on every Bash call in Claude Code,
standard error for Codex. Supervised is Claude Code's alone. Codex has no
classifier to leave a line to, so a supervised rendering writes Codex's files
as hardened, and devcontainer-airlock runs Codex hardened.

Unattended has nobody to answer a prompt, so a rule or finding that would
ask is denied there, unless the policy names it for this mode, and then it
is allowed. Every deny stays a deny, whatever the
mode. What unattended allows is the development cycle, and only that:

- `gh release create/edit/upload`, `gh workflow run`, `gh issue close`,
  `gh pr close` (not with `--delete-branch`, which stays handed off),
  `gh pr reopen`, `gh label create/edit`, `git push --tags`;
- `gh api` POST and PATCH, and GraphQL mutations, to any endpoint as far as
  this policy is concerned;
- force-deleting a branch (`git branch -D`), merged or not; moving or
  copying over a branch (`-M`, `-C`, `--force`) stays denied;
- removing, stopping or renaming podman containers, images and networks;
  removing a volume stays denied, since its data goes with it;
- reads and writes of a path the guard cannot resolve, credential and
  startup paths included when they hide behind a variable;
- `gh issue create`, `comment` and `edit` on a repository outside your own
  GitHub owners ([below](#upstream-github-writes)), which hardened and
  supervised ask about.

These assume an environment around the agent that holds the line the policy
cannot. Supervised and unattended are meant for one, such as a
devcontainer-airlock session: there the gh broker passes only review replies and resolving a
thread among `gh api` writes, the command sandbox (installed, not trial)
confines writes to the session's own folders and denies reading credential
paths, the workbench holds no credentials of its own, and podman reaches
only the session's own L2 engine. Without such an environment, run
hardened.

Everything else that asks under hardened is denied unattended, among it:
discarding work (`git reset --hard`, `clean`, a `restore` or a checkout of
the whole tree, a folder or a glob), `git worktree remove --force`, deleting
or moving a tag, pushing
straight to `main`, `find -exec` and `-delete`, a request body sent with
`curl` or `wget`, privileged containers, a GraphQL query read from a file,
`gh api` PUT and DELETE, repository settings, secrets and gists, any other
`gh` write to a repository outside your own GitHub owners (a pull request, a
release, a label), and a command line the guard cannot parse. A rule added later starts out denied
there too, so nothing new can stall an unattended run on a prompt.

A static rule names its own exception for unattended with `modes`.
Supervised takes none: it renders the static rules as hardened does, so a
guard that refuses supervised leaves the session exactly hardened.

```toml
[[rule]]
severity = "high"
reason = "Publishes a release, runs a workflow, ..."
modes = { unattended = "low" }
prefix = [["gh", "release", ["create", "edit", "upload"]]]
```

A guard finding does the same through its key, in `MODE_SEVERITY` in
`lib/agent_policy/checks.py`. Under a mode that allows a rule, its `claude`
patterns that start with a wildcard (`Bash(*gh api*-X POST*)`) are left
out: such a pattern matches any command holding it anywhere, so it can only
ever ask or deny.

### Upstream GitHub writes

A `gh` command that writes to a repository (`gh issue`, `pr`, `release`,
`label`, `workflow`, `run`, `repo`, `cache`, `variable`, `secret`, `ruleset`
or `attestation`, with any verb that is not a read) is checked against your
own GitHub owners: the organizations and users whose repositories are yours.
The repository comes from `-R`/`--repo` in any spelling, a repository URL
argument (`github.com` or an Enterprise host), or for `gh repo` and `gh
issue transfer` an `OWNER/REPO` argument. When
it names an owner outside that list, hardened and supervised ask, and
unattended allows `gh issue create`, `comment` and `edit` and denies the
rest. Posting an issue upstream is how unattended work reports a bug it
found; a pull request, a release or a label there is not part of that.

A repository, command or selector the shell expands, or any word it may
split into another `-R` (`-R $REPO`, `-b $BODY`, `gh issue close $URL`,
`gh {pr,create}`), cannot be checked, since a selector may be a URL, which
gh prefers to `-R`, so hardened asks.
Supervised and unattended allow it: there the gh broker holds
the owner list and refuses what the guard could not read. `GH_REPO` counts
as `-R` does, with every value the line assigns it. Without either a
command goes to the current clone's repository (or the one `gh repo
set-default` chose, itself a write) and is not checked, and `gh api`
keeps its own rules.

The owners come from `AGENT_POLICY_GH_OWNERS` (comma separated) and from
`~/.config/agent-policy/gh-owners`
([OPERATIONS.md](OPERATIONS.md#your-github-owners)), case ignored. With
neither, the check is off.

### Files

One file per tool, numbered so related tools sit together:

| File                 | Covers                                         |
| -------------------- | ---------------------------------------------- |
| `00-base.toml`       | read only shell tools, web fetch, credentials  |
| `10-git.toml`        | git                                            |
| `20-github.toml`     | GitHub CLI                                     |
| `30-podman.toml`     | podman, podman-compose, `agent-scratch`        |
| `31-docker.toml`     | docker, docker-compose                         |
| `32-incus.toml`      | incus, LXD                                     |
| `40-kubectl.toml`    | kubectl                                        |
| `41-helm.toml`       | Helm                                           |
| `42-terraform.toml`  | Terraform                                      |
| `43-opentofu.toml`   | OpenTofu                                       |
| `44-atmos.toml`      | Atmos                                          |
| `45-aws.toml`        | AWS CLI                                        |
| `46-eksctl.toml`     | eksctl                                         |
| `47-helmfile.toml`   | helmfile                                       |
| `48-kubeseal.toml`   | kubeseal (Sealed Secrets)                      |
| `49-pluto.toml`      | pluto                                          |
| `50-ansible.toml`    | Ansible                                        |
| `55-asdf.toml`       | asdf                                           |
| `60-mounts.toml`     | mount, umount, FUSE mounts, namespaces         |
| `90-http.toml`       | curl                                           |

A new tool gets its own file.

### Where things land

- **git:** the flow (add, commit, push, rebase, branch, worktree) is
  allowed. Discarding work asks. Rewriting or deleting remote history, and
  skipping hooks, are handed off.
- **GitHub CLI:** reads and the pull request flow are allowed, up to
  `gh pr merge --auto`. Closing an issue, closing or reopening a pull
  request, repository
  settings, secrets, releases, gists and any non GET `gh api` call ask.
  `--admin` merges and `gh pr close --delete-branch` are handed off, and
  so is a `-R` value the shell expands before the command (`gh -R $REPO
  issue list`), or before the verb of a `gh pr` command (`gh pr -R $REPO
  close`), which could hold the command itself; put `-R` after it.
  `gh pr close` is handed off as well when any word in it holds a brace,
  a variable or a command substitution (`-R $REPO` too, and a `$` inside a
  quoted comment, since the guard cannot see quotes), or a glob outside an
  option value or in a value holding no space or a bracket (`--comment *`,
  `-?cWhy`, `--comment [-d\ ]*`, so a comment `'[WIP] Why?'` is handed off too):
  any of these could expand into `--delete-branch`. A glob in a value
  attached with `=` (`--comment='Why?'`, `--repo=o/r*`) is not searched:
  every name it can expand to starts with the option itself, so it can
  only ever be that option's value. Words after `--` name pull requests to
  gh, never options, so they are not searched (`gh pr close -- "$branch"`).
- **Containers:**
  - rootless podman builds, pulls, runs, execs and stops without asking,
    and the guard asks when a run widens its access;
  - removing anything asks, except through `agent-scratch`;
  - Docker, usually rootful, asks before it runs anything;
  - `system reset` is handed off.
- **Cloud and infrastructure:** reading is allowed. Changes ask (`apply`,
  `import`, state surgery, `kubectl apply/delete/exec`, `helm upgrade`,
  `helmfile sync/apply`, `eksctl create/upgrade`, AWS write verbs, reading
  a secret value, sealing a secret from a file or re-encrypting one;
  sealing from standard input is unlisted, so it prompts). Destroying is
  handed off (`terraform destroy`, `eksctl delete cluster`, `helmfile
  destroy`), and so is unsealing with the Sealed Secrets private key, which
  the guard refuses wherever the flag sits. The reads of eksctl, helmfile,
  kubeseal and pluto are Claude only, like the base read rules.
  - A read with `AWS_PROFILE`, `AWS_REGION` or `AWS_DEFAULT_REGION` set in
    front (`AWS_PROFILE=x kubectl get pods`) is allowed by the guard, for
    aws, atmos, terraform, tofu, kubectl, helm, eksctl, helmfile, kubeseal
    and pluto: a static rule cannot match a command with a variable in
    front. No other variable is: `KUBECONFIG` names a file whose exec plugin
    runs a program of its choosing, `ATMOS_IDENTITY=false` switches atmos
    to whatever credentials the AWS SDK finds around it, and `TF_*` passes
    options and plugin folders no prefix rule sees. A line with
    `--kubeconfig`, `--helm-binary`, `--kustomize-binary` (helmfile's `-b`
    and `-k` too) or `--post-renderer` is left to the static rules for the
    same reason, and so is one that writes a file the guard does not judge
    (`-out`, `-generate-config-out`) or changes whom an aws read trusts
    (`--no-verify-ssl`, `--ca-bundle`, `--endpoint-url`).
  - helmfile with another helm or kustomize binary (`--helm-binary`, `-b`,
    `--kustomize-binary`, `-k`) asks at `high`, the scale's level for
    running code: it runs the program the prompt names, as `kubectl exec`
    or `helm install` with its hooks would, and nothing about it is
    irreversible or a credential. It is never approved by the guard.
- **HTTP:** Claude may fetch, and the guard asks before a request with a
  body or a write method. Codex keeps its own approval for `curl`.
- **Credentials and code-on-disk (guard only):** reading a credential file
  (`~/.ssh`, `~/.aws`, `~/.config/gh`, `~/.claude*`, a `.pem`...) through any
  command is critical, and so is writing a credential file, a shell startup
  file, a git hook, or anything on PATH. These override the broad `allow` on
  readers like `cat` and writers like `cp`. One read is exempt: Claude Code
  saves a tool output too large to show inline under
  `~/.claude*/projects/<project>/<session>/tool-results/` and tells the agent
  to read it there, so reading a file in that folder is allowed. The folder
  itself is not: a recursive read that follows links (`grep -R`) could walk
  out of it. Writing, mounting or removing it is still critical. The same
  holds for Claude Code's memory notes, the files under
  `~/.claude*/projects/<project>/memory/`: an agent reads its own back, and
  may also write a `.md` note there from a shell, as its editor tool already
  does, with a command that writes content (`tee`, a `>` redirect), never
  one that can place a link (`cp`, `mv`, `ln`, a git checkout) nor `sed -i`,
  whose backup suffix can name a path anywhere, and not on a line that
  changes directory, sets `HOME` or sets a variable by a means the guard
  does not track (listed below). A plain `sed -i` on one note, refused for
  that alone, tells Claude Code to use its Edit tool instead of handing the
  line to the user (docs/ARCHITECTURE.md lists the exceptions). One
  transcript is readable
  too: the current session's own (`projects/<project>/<session>.jsonl`),
  the exact path Claude Code passes the hook, with a command that leaves it
  in place (`cat`, `grep`, `tail`, `jq`...), on a line that does not change
  directory (`cd`, or a wrapper such as `env -C`), set `HOME`, or set a
  variable by a means the guard does not track (`printf -v`, `read`,
  `set -a`, a nameref such as `declare -n` or an integer `declare -i`, or
  an expansion that can assign: arithmetic such as `$((...))`, an array
  subscript, `${X:=v}`), so an agent can look up
  what was said before its context was compacted. Another session's
  transcript, the folder, any write and a command that compresses or moves
  it stay critical, since a transcript can hold a secret a command printed.
- **Discarding a named file (guard only):** `git checkout -- <file>`,
  `git checkout --ours|--theirs <file>` and `git restore [--source <ref>]
  <file>` pass when every path is an existing regular file that git tracks
  as exactly that file (`git ls-files`, or `git ls-tree` for `--source`; a
  tracked folder replaced by a file does not count), because they
  overwrite the working copy and nothing else, as a redirect onto the file
  (`git show <ref>:<file> > <file>`) would. Each file is then judged as that
  redirect is: a credential, a startup file or a protected deployment is
  still refused. Everything else asks at `high`: the whole tree, a folder,
  a path missing from the working tree (git could match it as a folder), a
  glob, brace or other expansion anywhere on the command, a `.` or `..`
  component, a pathspec magic word, a variable set on the line by a means
  the guard does not track (`set -a`, `printf -v`, `read`, `declare -n`,
  an assigning expansion such as `$((...))` or an array subscript), a
  checkout from a ref (it overwrites the staged copy too; use `git restore
  --source`), `-f` and `-p` in any spelling, an option the guard does not know, a
  link (git replaces the link, not its target), and a line that changes
  directory or could point git at another tree or another way of matching
  paths (a wrapper, `--git-dir`, `--work-tree`, any `-c`, any `GIT_*`
  variable set on the line such as `GIT_WORK_TREE` or `GIT_INDEX_FILE`,
  `--icase-pathspecs`). A repository's own `core.worktree` and hooks are
  outside what the guard reads, as they are for every git command.

## Rule format

Each file in `policy/` holds `[[rule]]` tables:

```toml
[[rule]]
severity = "high"                # read|low|moderate|high|severe|critical
reason = "Discards uncommitted work"
agents = ["claude", "codex"]     # optional, default both
prefix = [
  ["git", ["clean", "reset"]],   # a word may be a list of alternatives
  ["git", "reflog", "expire"],
]
claude = ["Bash(*git reset --hard origin/*)"]   # Claude only
```

- `severity`: the level from the scale above. The renderer turns it into the
  agent's decision (allow, ask or deny).
- `prefix`: command prefixes, word by word. Rendered for Claude as
  `Bash(<words>)` and `Bash(<words> *)`, plus `Bash(git -C * <rest>)` for a
  git rule that asks or denies. A git rule that allows gets no `-C` form:
  Claude Code warns about an allow rule with a `*` before the subcommand,
  since it also allows any option put there. The guard allows
  `git -C <dir> <rest>` itself instead, from the prefixes in
  `dist/claude/guard-allow.json`, and so an aws read verb after any
  service. Rendered for Codex as `prefix_rule(pattern=..., decision=...)`,
  with the severity carried into the justification.
- `claude`: raw Claude Code permission rules, for anything a prefix cannot
  express (globs anywhere, `WebFetch(domain:...)`, `Read(...)`).
- `reason`: one line. Codex shows it (with the severity) as the rule's
  justification; for Claude it documents the rule.
- `agents`: limit a rule to one agent. Read only commands are Claude only,
  because a Codex `allow` runs the command outside its sandbox.

`tools/render.py` rejects an unknown severity, unknown keys, empty prefixes,
words containing a space, and Claude patterns on a Codex only rule.

## Changing a rule

1. Edit the file for the area. Give the rule the highest severity that still
   lets the work happen.
2. Add a case to `tests/guard_cases.toml` (guard behavior) or
   `tests/codex_cases.toml` (Codex rule behavior). Include the case that
   shows what is still refused, not only the one that now passes.
3. `make test`, then a pull request.
4. After it merges, `git pull && make install` on each machine.

### What does not belong here

Anything specific to one machine, account or project:

- MCP tool permissions (`mcp__<server>__<tool>`);
- cluster contexts, AWS profiles, account IDs and ARNs;
- repository specific `gh api` paths;
- project scripts (`./scripts/foo.sh`, `make some-target`);
- home folder paths.

Those go in that project's `.claude/settings.local.json`, which this
policy's asks and denies still override. `make harvest` sorts a machine's
local rules into "generic" (candidates for here) and "local" (keep there),
see [OPERATIONS.md](OPERATIONS.md#harvesting-local-rules).

### Never as a side effect

An agent that hits a prompt or a refusal while working on something else
reports it. Changing a tier is always its own change, reviewed on its own.
