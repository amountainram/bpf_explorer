# bpf_explorer

Documentation of BPF program types, read from the Linux sources
([torvalds/linux](https://github.com/torvalds/linux) on GitHub) at any kernel
ref and arch. It covers:

- every program type, with its context, its `SEC()` names and what its return value does;
- the LSM hooks, tracepoints, kernel functions and struct_ops you can attach to, and what they get;
- which kernels have them, and where a syscall runs them;
- which of them a program can be fooled at (TOCTOU: reading user memory the kernel copies later).

```sh
bpf_explorer doc ls --type lsm 'inode_*xattr'          # find hooks
bpf_explorer doc lsm file_open --ref v6.12             # one hook, its types, a program
bpf_explorer doc avail --type lsm bpf_token_create     # in which kernels, with which prototype
bpf_explorer graph execve -o svg -f execve.svg         # the hooks on a syscall's path
bpf_explorer graph execve --hook bprm_check            # is that hook on it? how?
bpf_explorer doc prog cgroup/connect4                  # a program type, from a SEC() name
bpf_explorer doc fn vfs_unlink                         # fentry? fmod_ret? kprobe? and why
bpf_explorer doc struct_ops sched_ext_ops              # the ops a scheduler implements
```

Skills and agents for Claude Code that drive it, to pick the right hook for a
task, are in [`helpers/`](#helpers-for-claude-code).

## Install

```sh
cargo install bpf_explorer
```

or take a binary from the [releases](https://github.com/amountainram/bpf_explorer/releases):
static Linux ones (x86_64, aarch64), Windows x86_64, macOS arm64, each with
its `.sha256`. They are not signed: macOS quarantines a downloaded one
(`xattr -d com.apple.quarantine bpf_explorer`), Windows SmartScreen warns.

![execve: the kernel path on the left, the BPF hooks it runs on the right](docs/img/execve.svg)

## Commands

| Command | What it prints |
|---|---|
| `doc ls` | what `doc` documents: `lsm`, `tp_btf`, `fn`, `struct_ops`, `prog` |
| `doc ls --type lsm\|tp_btf\|prog\|struct_ops [PATTERN] [-d]` | the LSM hooks, tracepoints, program types or struct_ops types, those containing PATTERN or matching it as a glob; `-d` searches their docs too |
| `doc ls --type fn <PATH[:GLOB]\|NAME>` | the functions of a file or directory (`'fs/xattr.c:vfs_*'`), or of the files code search finds for a name, and their attach points |
| `doc lsm <HOOK>` | one LSM hook, see below |
| `doc tp_btf <TRACEPOINT>` | one tracepoint, see below |
| `doc fn <FUNCTION\|SYSCALL>` | a kernel function as an attach point, see below |
| `doc struct_ops <STRUCT[.OP]>` | a kernel ops struct BPF implements, see below |
| `doc prog <TYPE\|SECTION>` | any program type, see below |
| `doc avail <NAME> --type <TYPE>` | whether a hook, tracepoint, function, struct_ops or program type is there, and its prototype, across kernel refs (and arches) |
| `drift <TYPE> <NAME> [--refs R]` | what changed in the doc of a hook, tracepoint, function, struct_ops or program type from each ref to the next, sorted into behavior, documentation, types, location and presence |
| `graph <SYSCALL\|FUNCTION>` | the path of a syscall in the kernel, in the order it runs, and the BPF hooks on the way |
| `completions script\|install [bash\|zsh]` | shell completion |

### `doc lsm <HOOK>`

The prototype, default return and config of the hook; its kernel-doc
(description, parameters, returns); whether BPF can attach (sections,
sleepable, trusted arguments, what the return value does); a libbpf program
skeleton; its [TOCTOU](#toctou) standing; and the definition of every struct
its arguments take, found by following the `#include`s.

![doc lsm file_open](docs/img/doc_lsm_file_open.png)

### `doc tp_btf <TRACEPOINT>`

The prototype and the macro declaring it; whether it is a tracefs event too
(so `tp/` and `raw_tp/` attach there) and faultable (`tp_btf.s/`); the event
record (`TP_STRUCT__entry`) and format (`TP_printk`); a program skeleton; and
the types of its arguments. The trace headers are found in the tree, for the
`--arch` asked for.

![doc tp_btf sched_switch](docs/img/doc_tp_btf_sched_switch.png)

### `doc fn <FUNCTION|SYSCALL>`

Which attach points the kernel takes on a function, and why. The answer comes
from:

- how the function is defined: inline (no symbol), `notrace` or `noinstr`
  (no fentry), `__init` (gone after boot);
- the markers of its file: `ALLOW_ERROR_INJECTION` (fmod_ret, sleepable
  fentry, `bpf_override_return`) and `NOKPROBE_SYMBOL`;
- the verifier's deny lists in `kernel/bpf/verifier.c`: `btf_id_deny`,
  `noreturn_deny`, `btf_non_sleepable_error_inject`;
- the `security_*` rule for fmod_ret.

A syscall is documented on its arch wrapper (`__x64_sys_openat`), with
`ksyscall/` and its `tp/syscalls/` event. The doc also has its prototype,
comment, parameters, TOCTOU and types. What the sources can't tell is whether
the compiler inlined a static function: check the BTF of the running kernel.
The function is found with GitHub code search (so a token), then read at the ref.

```console
$ bpf_explorer doc fn should_failslab
  fmod_ret/should_failslab   yes  ALLOW_ERROR_INJECTION(should_failslab, ERRNO)
  fentry.s/should_failslab   no   in the verifier's btf_non_sleepable_error_inject
  kprobe/should_failslab     yes  probeable; bpf_override_return works: ALLOW_ERROR_INJECTION
```

### `doc struct_ops <STRUCT[.OP]>`

A struct the kernel registers for BPF (`register_bpf_struct_ops`; listed in
`bpf_struct_ops_types.h` before v6.9), such as `tcp_congestion_ops`,
`sched_ext_ops`, `Qdisc_ops` or `hid_bpf_ops`. The doc has:

- where the struct is registered and defined, and the `.name` user space
  knows it by;
- every op with its prototype, kernel-doc and `struct_ops/<op>` section;
- the data fields;
- a program skeleton, with its `.struct_ops.link` map.

`sched_ext_ops.enqueue` narrows the doc to one op.

### `doc prog <TYPE|SECTION>`

Any of the program types of `include/linux/bpf_types.h`, by name (`xdp`,
`BPF_PROG_TYPE_XDP`) or by a `SEC()` name (`cgroup/connect4`, `tc/ingress`,
`kprobe/vfs_unlink`, matched as libbpf does). The doc has:

- the context a program gets (`struct xdp_md`) and the struct the kernel
  passes behind it (`struct xdp_buff`), both with their definitions;
- the config the type needs;
- every `SEC()` name libbpf gives it, with its attach type and flags, read
  from libbpf's `section_defs[]` at the ref (v5.10's macros included);
- where the type runs, what its return value does, and the uapi enum of its
  return codes (`xdp_action`, `sk_action`);
- whether it can deny, its TOCTOU standing, and the `doc` command for its
  attach points.

### `doc avail <NAME> --type <TYPE>`

One row per kernel ref (and per arch, for tracepoints): whether it is there,
what BPF can do with it, its prototype ("same" when unchanged), the config it
needs; then what changed from ref to ref. `--refs` defaults to the maintained
LTS kernels and master (`v5.10,v5.15,v6.1,v6.6,v6.12,master`), `--arches` to
`--arch`. A program built against one prototype misreads the arguments of
another: this is where to look before supporting an older kernel. For a
struct_ops type, the changes name the ops added and removed. For a function,
code search finds its file on master, so a function that lived elsewhere at
an older ref shows as not found there, with a note saying so.

![doc avail bpf_token_create](docs/img/doc_avail.png)

### `drift <TYPE> <NAME>`

`doc avail` says whether it is there and with which prototype; `drift` says
everything else that changed. It builds the whole doc (`doc <TYPE> <NAME>`)
at each ref and compares it with the previous ref's, field by field. Line
numbers, URLs and generated text (program skeletons, TOCTOU verdicts) are
left out, and so is re-wrapped prose. Each change is in one class:

| Class | |
|---|---|
| behavior | what a program sees or can do: prototype, arguments, BPF status, sections, sleepable, the attach kinds allowed, skips, the tracepoint record, ops and fields |
| documentation | the kernel-doc and comments |
| types | the definitions of the structs it is handed, as line diffs |
| location | the file it is declared in |
| presence | not there at a ref, or there again |

```sh
bpf_explorer drift lsm file_open --only behavior   # LTS kernels and master
bpf_explorer drift lsm file_open --refs v5.10..v5.12 --only behavior
bpf_explorer drift fn vfs_unlink --refs v6.1,v6.6
bpf_explorer drift struct_ops sched_ext_ops --refs v6.12,master -o json
```

```
v5.10 → v5.11
  behavior       bpf.sections  + lsm.s/file_open
  behavior       bpf.sleepable  + yes
v5.11 → v5.12
  behavior       bpf.skips[lsm/]
                 - never: __bpf_prog_enter has no recursion guard at this ref
                 + may be skipped, when this program is already running on the CPU: ...
```

`--refs` takes refs and ranges of releases: `v6.1..v6.6` is every release
in between (`-rc` tags left out), `v6.1..` runs to the last one, and
`v6.1..master` adds master. Narrowing a range finds the release that made a
change. `--only` keeps some classes. Each ref is read once and then cached; a
tracepoint reads ~600 headers per ref the first time, so keep its ranges
short.

### `graph <SYSCALL|FUNCTION>`

Two columns: the kernel's path down the left, each function with its
`file:line` (linked to GitHub), and the hooks it runs on the right, purple
when they observe, coral when a program there can deny the call. Only the
functions running hooks get a box; those in between are named on the arrows
("via a → b", "back in X"), and a function called again shows the hooks it
runs again.

Cgroup programs show where the kernel runs them, from its
`BPF_CGROUP_RUN_*` macros: `graph setsockopt` shows `cgroup/setsockopt`,
which can deny the call and rewrite the option value.

A syscall also gets its own attach points, where they run:
`tp_btf/sys_enter` and `sys_exit`, `tp/syscalls/sys_{enter,exit}_<name>`,
`ksyscall`/`kretsyscall`, `fentry`/`fexit` on the arch's wrapper
(`__x64_sys_openat`), and `fmod_ret` when the arch allows error injection.

The user memory is followed along: `⚠ __user filename` on a function still
handed user pointers, `⚠ TOCTOU` on a hook reading them, `⇣ getname: user
memory copied in` where the kernel takes its own copy. A hook below a copy
sees what the kernel uses; see [TOCTOU](#toctou) and the
[connect](docs/img/connect.svg) path for a short example.

`--hook PATTERN` keeps the paths to the matching hooks only (a substring or a
glob of `lsm/file_open` or `file_open`), and exits 3 when none is on the path:

```console
$ bpf_explorer graph openat --hook bprm_check
error: no hook matching "bprm_check" on the path of openat at master (393 functions read)
```

| Option | Default | |
|---|---|---|
| `--hook PATTERN` | | only the paths to these hooks; exit 3 if none |
| `--depth N` | 12 | how many calls deep to follow |
| `--max-functions N` | 2000 | how many functions to read at most |
| `--exclude PATHS` | `mm/,lib/,arch/,drivers/,block/,init/,kernel/{locking,rcu,sched,time,irq,trace,printk,events}/,kernel/audit,kernel/workqueue` | path prefixes not followed into (`''` for none): infrastructure whose hooks would drown the syscall's own |
| `--teardown` | off | follow the calls dropping references and freeing too (`path_put`, `kfree`, `*_release`) |

How it reads the code: a called function is looked for in the caller's file,
the headers it includes, then the `.c` files of the header declaring it
(`security.h` → `security/security.c`); stubs of disabled configs are
skipped. The syscall's own file is found with GitHub code search
(`SYSCALL_DEFINEn(openat,`).

Limits: function pointers (`f_op->open`, `sock->ops->connect`, io_uring's
issue table) are not followed; the order is the code's, so branches that
exclude each other (`O_TMPFILE`, `O_PATH`, the usual open) follow one
another; any function not inline also takes `fentry`/`fexit`, which are not
drawn. See also [openat](docs/img/openat.svg), a longer path.

## Skipped programs

The kernel skips some programs without running them, and counts a miss.
Every `doc` (`lsm`, `tp_btf`, `fn`, `struct_ops`, `prog`) has a **Skipped**
section, one row per kind of section, read from the code running that kind at
the ref (`kernel/trace/bpf_trace.c`, `kernel/bpf/trampoline.c`,
`include/linux/bpf_verifier.h`, `kernel/kprobes.c`). Each row says when the
program is skipped, where a running system counts the misses
(`bpftool prog show`: `recursion_misses`, `kprobe_profile`), and the source
line deciding it:

| Sections | Skipped when (master) |
|---|---|
| `kprobe/`, `tp/`, `uprobe/` | another kprobe, `tp/` or perf_event BPF program already runs on the CPU (`bpf_prog_active`) |
| `fentry/`, `fexit/`, `fmod_ret/`, `tp_btf/`, `raw_tp/` | the same program already runs on the CPU (it fired again from inside itself) |
| `kretprobe/` | more threads are inside the function at once than its instances (`maxactive`): this one is load |
| `lsm/`, `lsm.s/` | never since v6.2 (`bpf_prog_check_recur`); before, as fentry |
| cgroup, XDP, tc, socket, netfilter | never |

`graph` marks such hooks `⤼`. Enforce on hooks that are never skipped.
Faultable (`tp_btf.s/`, `lsm.s/`) is a different property: the program may
sleep and fault in user memory, and that doesn't make the kernel skip it.

## TOCTOU

A BPF program deciding on what a syscall points to (a path, an address, an
argv) races with the process: another thread can change the bytes between the
program's read and the kernel's copy, so what was checked is not what is used.
`doc lsm` and `doc tp_btf` say, for each argument, whether it points to user
memory (`__user` pointers, a syscall's raw registers, the `unsigned long arg`
of ioctl/fcntl/prctl), and `graph` shows where the copies happen:

![TOCTOU section of tp_btf sys_enter](docs/img/doc_toctou_sys_enter.png)

The LSM hooks are handed kernel objects (`struct file`, `struct linux_binprm`,
the kernel copy of a socket address): what the kernel acts on. Their state can
still change after the hook, so decide on those objects, not on names read
elsewhere.
## Output

- `-o human` (default), `-o markdown` (`md`), `-o json`; for `graph` also
  `-o svg` and `-o mermaid`. `-f FILE` writes to a file.
- The data goes to stdout, status and errors to stderr: `-q` silences status,
  `-v`/`-vv`/`-vvv` turn logs on. Long human output goes through a pager on
  a terminal (`--no-pager`).
- Colours on a terminal only, `NO_COLOR` honoured; C snippets are
  syntax-highlighted.

## Kernel ref, arch, GitHub

| Flag | Environment | |
|---|---|---|
| `-r, --ref` (`-t, --tag`) | `BPF_EXPLORER_REF` | a tag (`v6.12`), a branch or a commit; `master` by default |
| `--arch` | `BPF_EXPLORER_ARCH` | which `arch/<arch>/` counts; this machine's by default, Rust or kernel names (`aarch64` or `arm64`) |
| `--refresh` | | fetch everything again |
| `--timeout SECS` | | how long to wait for GitHub, 30 by default |
| | `BPF_EXPLORER_PAGER`, `PAGER` | the pager |
| | `BPF_EXPLORER_LOG` | log filter, as `-v` |

Files come from the GitHub API and are cached in
`~/.cache/bpf_explorer/linux/<ref>/`: fresh for an hour on branches, for good
on tags, revalidated by ETag; if GitHub fails, the cached copy is used with a
warning.

A token is optional but advised: `GITHUB_TOKEN`, else `GH_TOKEN`, else the
GitHub CLI's (`gh auth login`). Without one GitHub allows 60 requests an hour.
Reading many files (the ~600 trace headers, `graph`) takes GraphQL, and
finding a syscall's file takes code search: both need a token. Once cached,
everything works without one.

A first `graph` reads 1000 to 2400 files, 20 to 40 s; then 1 to 2 s.

## Completion

```sh
bpf_explorer completions install                 # bash or zsh, from $SHELL
source <(bpf_explorer completions script zsh)    # or by hand, in ~/.zshrc
```

Completes the commands, flags and their values, the cached refs, the arches,
and the hook, tracepoint and syscall names of the ref and arch on the line,
with their summaries. Names come from the cache only, so TAB never waits for
GitHub; when a ref is not cached yet, zsh says which command caches it.

## Helpers for Claude Code

[`helpers/`](helpers) teaches Claude Code to use this CLI:

| | |
|---|---|
| [`skills/bpf-explorer`](helpers/skills/bpf-explorer/SKILL.md) | browse hooks and tracepoints, check them across kernels and arches, tell whether one is on a syscall's path, and choose the best one for a task, TOCTOU first ([how](helpers/skills/bpf-explorer/references/choosing-hooks.md), [commands and JSON](helpers/skills/bpf-explorer/references/cli.md)) |
| [`agents/bpf-hook-advisor`](helpers/agents/bpf-hook-advisor.md) | given a task ("block exec from /tmp"), recommends the attach point with the evidence: path, TOCTOU, availability |
| [`agents/bpf-attach-auditor`](helpers/agents/bpf-attach-auditor.md) | audits the `SEC()` attach points of a BPF project against its target kernels: missing hooks, changed prototypes, decisions on user memory |

To use them, link them where Claude Code looks:

```sh
ln -s "$PWD/helpers/skills/bpf-explorer" ~/.claude/skills/
ln -s "$PWD"/helpers/agents/*.md ~/.claude/agents/
```

They expect `bpf_explorer` on the PATH (`cargo install --path .`) or a release
build in this repository.

## Exit codes

| Code | |
|---|---|
| 0 | done (`drift`: whether it drifted or not) |
| 1 | error (cache, file, unexpected kernel source layout) |
| 2 | invalid usage |
| 3 | not found: no such hook, tracepoint, function, struct_ops or program type, syscall, ref or file at that ref; with `graph --hook`, no such hook on the path; with `drift`, at none of the refs |
| 4 | GitHub unreachable, rate limited, a token needed or an unexpected response |

## Build

```sh
cargo build --release
cargo make ci          # what CI checks, for this machine: fmt, clippy, tests,
                       # the binary offline, and on Linux static musl
```

Rust 2024. Few dependencies: clap and clap_complete, anstream/anstyle,
serde/serde_json, tracing, ureq (blocking, rustls) and dirs; no async runtime.

CI ([`main.yml`](.github/workflows/main.yml)) runs the same `cargo make ci-*`
tasks ([`Makefile.toml`](Makefile.toml), [`.ci/`](.ci)) on Linux, macOS and
Windows. It never calls GitHub's API: the tests parse fixtures.

## Release

```sh
cargo make release 0.1.0      # or 0.2.0-rc.1, a pre-release
```

From a clean `main` equal to `origin/main`: checks the package for crates.io,
bumps `Cargo.toml`, writes the release's section of `CHANGELOG.md` from the
[conventional commits](https://www.conventionalcommits.org) (git-cliff,
[`cliff.toml`](cliff.toml)), commits, tags, and after a y/N pushes both. The
tag runs [`release.yml`](.github/workflows/release.yml): the binaries, the
GitHub release with the changelog's section as notes, then `cargo publish`
with the `CARGO_REGISTRY_TOKEN` secret of the `crates-io` environment.

## License

Either of [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
