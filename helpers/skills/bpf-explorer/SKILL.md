---
name: bpf-explorer
description: Answer questions about Linux BPF program types and attach points (LSM hooks, BTF tracepoints, syscall entry/exit, fentry/fexit/fmod_ret/kprobe on kernel functions, struct_ops, cgroup hooks, XDP/tc and every other program type) from the kernel sources with the bpf_explorer CLI. It browses hooks, tracepoints, functions, struct_ops and program types, and reads their docs, arguments, contexts, SEC() names and types. It checks whether one exists, and with which prototype, across kernel versions and arches. It shows whether, and through which calls, a hook fires on a syscall's path. It picks the best hook for a monitoring or enforcement task, telling TOCTOU-prone hooks (user memory, names before resolution) from safe ones. Use for "which LSM hook for X", "is tracepoint Y on 5.15/arm64", "does openat reach file_open", "is sys_enter TOCTOU-safe", "can I fentry/fmod_ret function F", "what does SEC(cgroup/connect4) get", "ops of sched_ext_ops", "best hook to block/observe Z".
---

# bpf_explorer

`bpf_explorer` reads torvalds/linux at any ref (tag, branch, commit) through
the GitHub API, caches it, and answers from the sources, not from memory. Use
it instead of recalling hook names or prototypes: they change between kernels.

## Running it

- The binary: `bpf_explorer` if on PATH, else `cargo run --release -q --` from
  the repository (or `target/release/bpf_explorer` after `cargo build --release`).
- Always pass `-q` (no status lines) and `-o json` when you parse; the human
  output is for showing the user. stdout carries only data, stderr the rest.
- Global flags: `--ref v6.6` (alias `-t`, default master), `--arch arm64`
  (default: this machine's), `-f FILE` to write the output to a file.
- A GitHub token makes it fast and needed for big reads: it uses `gh auth
  token` or `GITHUB_TOKEN`. Without one, exit code 4 says so; tell the user to
  run `gh auth login`.
- First reads of a ref are slow (tracepoints: ~600 headers, 20-40 s; `graph`:
  1000-2500 files); then cached. Run long ones once, then query the cache.
- Exit codes: 0 done, 2 usage, 3 not found (hook, ref, function, or with
  `graph --hook`, not on the path), 4 GitHub (network, rate limit, token).
  A 3 is an answer, not a failure: report it.

Full command and JSON reference: [references/cli.md](references/cli.md).

## 1. Browse

```sh
bpf_explorer -q doc ls                                  # program types documented
bpf_explorer -q doc ls --type lsm 'inode_*xattr'        # LSM hooks matching a glob
bpf_explorer -q doc ls --type tp_btf sched -d           # match the docs too (-d)
bpf_explorer -q doc lsm file_open -o json               # one hook: prototype, docs, BPF, TOCTOU, types
bpf_explorer -q doc tp_btf sched_switch -o json         # one tracepoint: args, record, format, TOCTOU
bpf_explorer -q doc ls --type prog cgroup               # program types, their SEC() names
bpf_explorer -q doc prog cgroup/connect4 -o json        # a type by name or SEC(): context, returns
bpf_explorer -q doc fn vfs_unlink -o json               # fentry/fexit/fmod_ret/kprobe there? why
bpf_explorer -q doc ls --type fn 'fs/xattr.c:vfs_*'     # the functions of a file, and attach kinds
bpf_explorer -q doc ls --type struct_ops                # kernel ops structs BPF implements
bpf_explorer -q doc struct_ops sched_ext_ops.enqueue    # an op: prototype, kernel-doc, a program
```

Names are forgiving: `lsm/file_open`, `security_file_open`, `bpf_lsm_file_open`
all mean `file_open`; `tp_btf/x`, `btf_trace_x`, `sched/x` mean tracepoint `x`.
A wrong name exits 3 with "did you mean" suggestions on stderr.

From `doc lsm`, read: `bpf.status` (`yes`, `sleepable`, `disabled`: the verifier
refuses it, `unavailable`: no BPF LSM at that ref), `returns_type` (`int` can
deny, `void` only observes), `args` with their kernel-doc, `types` (struct
definitions of the arguments), `toctou`, `config` (the CONFIG it needs).

From `doc fn`, read `attach`: each section `allowed` or not and `why`. Report
the reason, not just yes/no: fmod_ret needs `ALLOW_ERROR_INJECTION` or a
`security_*` name; sleepable fentry needs error injection outside the
verifier's non-sleepable list; `notrace`/`noinstr`/inline rule out fentry. A
`static` function may have been inlined by the compiler: the sources can't
tell, so say "check `/sys/kernel/btf/vmlinux` on the target". `doc fn` finds
the function with code search, which needs a token and searches master: a
function renamed since (`do_unlinkat` is `filename_unlinkat` on master) exits
3. Try the old ref's name with `--ref`, or `doc ls --type fn <file>`.

From any `doc`, read `skips` (`bpf.skips` in `lsm`/`tp_btf`): whether the
kernel may skip the program without running it, and when. This is read at the
ref: kprobe/`tp/` when another BPF program already runs on the CPU, fentry and
`tp_btf` on recursion, kretprobe when more threads are in the function than
`maxactive`, LSM never since v6.2 (but as fentry before). A monitor that may
be skipped can be blinded; an enforcer must not be. Faultable/sleepable
(`tp_btf.s`, `lsm.s`) is a different property: it means the program may sleep,
not that it may be skipped. In `graph`, `⤼` marks such hooks.

From `doc prog`, read `context` (what the program gets) and `sections` (the
`SEC()` names and attach types libbpf has at that ref). `return_values`,
`can_deny` and `toctou` are hand-written from the kernel docs per type,
`return_codes` from the uapi enum.

## 2. Availability across kernels and arches

```sh
bpf_explorer -q doc avail --type lsm bpf_token_create -o json
bpf_explorer -q doc avail --type lsm file_open --refs v5.10,v6.1,v6.12,master
bpf_explorer -q doc avail --type tp_btf kvm_exit --arches x86,arm64 --refs v6.1,master
bpf_explorer -q doc avail --type fn vfs_unlink          # its prototype, ref by ref
bpf_explorer -q doc avail --type struct_ops sched_ext_ops   # since when; ops added
bpf_explorer -q doc avail --type prog netfilter         # since when a program type exists
```

Default refs: the maintained LTS kernels and master (`v5.10,v5.15,v6.1,v6.6,
v6.12,master`); pass the user's target kernels when known, oldest first. Each
row: `available`, `bpf` status, `prototype`, `defined`, `note` (config, tp/
event, or why absent: no such ref, no BPF LSM before v5.7, no such arch).
`changes` lists, ref to ref: added, removed, prototype or BPF status changed.

Report a changed prototype as a portability issue: a program written against
one signature breaks (BTF) or misreads arguments on the other. LSM hooks are
arch-independent; tracepoints can be arch-specific (`kvm_exit` differs on x86
and arm64), so pass `--arches` for them. Exactness of a release: tags are
`vX.Y` (`v6.6`), not `vX.Y.Z` stable releases (those live in another repo).

What changed beyond the prototype, and in which release:

```sh
bpf_explorer -q drift lsm file_open --only behavior -o json
bpf_explorer -q drift lsm file_open --refs v5.10..v5.15 --only behavior   # which release
bpf_explorer -q drift fn vfs_unlink --refs v6.1,v6.6
```

`steps`, from each ref to the next, hold `changes`: `class` (`behavior`,
`documentation`, `types`, `location`, `presence`), `field` (`bpf.status`,
`args`, `bpf.skips[lsm/]`, `types[struct file].definition`), `before`/`after`
(null: it came, or went) or `diff` (`- `/`+ ` lines). Behavior changes are the
ones to report: sleepable or not, sections, attach kinds allowed, skips,
arguments. A range (`v6.1..v6.6`) narrows a change to its release.

## 3. Is a hook on a syscall's path, and how is it reached?

```sh
bpf_explorer -q graph execve --hook bprm_check          # exit 0: the path to it
bpf_explorer -q graph openat --hook bprm_check          # exit 3: not on the path
bpf_explorer -q graph connect -o json                   # the whole path, all hooks
bpf_explorer -q graph openat -o svg -f openat.svg       # a picture for the user
```

`graph` follows the calls of the syscall's definition (`SYSCALL_DEFINEn`) in
code order, keeping only what leads to hooks. `--hook PATTERN` (substring or
glob of `lsm/file_open` or `file_open`) keeps the paths to the matching hooks
only, and exits 3 when there is none. Any kernel function works as the start
too (`graph do_dentry_open`).

Reading the human output: the left column is the kernel path in execution
order, the right column the hooks each function runs (`◆` can deny, `◇`
observes). Cgroup programs appear where the kernel runs them
(`BPF_CGROUP_RUN_*`): `graph setsockopt` shows `cgroup/setsockopt`. Most
socket cgroup hooks (`connect4`, `bind4`, `sendmsg4`, `getpeername4`) sit
behind `sk->sk_prot` or `sock->ops` pointers, so `graph connect` misses
them; `doc prog cgroup/connect4` documents them. Arrows name the functions in between ("via a → b", "back in x").
`⇣ getname: user memory copied in` marks where user data enters the kernel;
`⚠ __user filename` marks functions still handed user pointers; `⚠ TOCTOU` on
a hook means its arguments point to user memory.

What a "no" means, say it: it is static analysis of direct calls. Function
pointers are not followed (`f_op->open`, `sock->ops->connect`, binfmt
handlers, io_uring's opcode table), nor `--exclude` dirs (default: mm/, lib/,
arch/, drivers/, kernel/sched/, ... the infrastructure), nor past `--depth`
(12). A hook behind a function pointer is a "not found by this tool", not a
"never". When it matters, rerun with `--exclude ''` or a larger `--depth`, or
start `graph` at the function behind the pointer (`graph inet_stream_connect`).
Branches are all shown: the path through `O_TMPFILE` and `O_PATH` code is
there along with the common one.

## 4. Choose the best hook for a task

Follow [references/choosing-hooks.md](references/choosing-hooks.md): it holds
the kinds of attach points, the TOCTOU classes, and the procedure. In short:

1. Pin the task down: observe or enforce (deny)? What data must the program
   see? Which kernels and arches must it run on? Ask if it changes the answer.
2. Find candidates: `doc ls --type lsm <word> -d`, `doc ls --type tp_btf
   <word> -d`, and `graph <syscall>` for the syscalls involved.
3. For each: `doc lsm|tp_btf|fn <name> -o json`: can it deny, is it
   attachable, sleepable, what objects does it get, its `toctou` verdict. For
   network policy, the cgroup types (`doc prog cgroup/connect4`,
   `cgroup/sendmsg4`, `cgroup/setsockopt`) decide on kernel copies per cgroup;
   for packets, `doc prog xdp` or `tc/ingress`.
4. On the path? `graph <syscall> --hook <name>` for every syscall that can
   cause the event (open: open, openat, openat2, creat, io_uring...).
5. Available on the targets? `doc avail --type ... <name> --refs ...`.
6. Rank and report: the recommendation, why, its TOCTOU standing, the
   availability table, alternatives, and caveats (CONFIG, `lsm=` boot
   parameter for BPF LSM, paths the tool cannot follow).

The rule that settles most choices: decide on what the kernel acts on. Hooks
handed user pointers (syscall entry: `tp_btf/sys_enter`,
`tp/syscalls/sys_enter_*`, `ksyscall/*`, `fentry` on functions with `__user`
parameters) race with the kernel's own copy, so they are fine for rough
observation, never for security decisions. LSM hooks on resolved kernel objects
(`file_open` on `struct file`, `bprm_check_security` on `struct linux_binprm`,
`socket_connect` on the kernel copy of the address) see what the kernel uses.

## Answering

- Quote what the tool printed (prototype, status, rows), with the ref and arch
  it was read at; link `defined.url` for the source line.
- Say which commands you ran so the user can rerun them.
- Show a `graph` picture only when asked, or for a path worth seeing: write it
  with `-o svg -f <file>` and give the path.
