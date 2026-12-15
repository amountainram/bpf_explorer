# bpf_explorer: commands, flags, JSON

`bpf_explorer <command> --help` is the authority; this is a map for parsing.

## Global flags

| Flag | Meaning |
|---|---|
| `-r, --ref REF` (`-t`, `--tag`) | kernel ref: tag `v6.12`, branch, commit. Env `BPF_EXPLORER_REF`. Default `master` |
| `--arch ARCH` | which `arch/<ARCH>/` headers count: `x86`/`x86_64`, `arm64`/`aarch64`, `riscv`... Env `BPF_EXPLORER_ARCH`. Default: this machine |
| `-o FORMAT` | `human`, `markdown` (`md`), `json`, `svg` and `mermaid` (graph only) |
| `-f PATH` | write the output to PATH instead of stdout (colours stripped) |
| `-q` | no status lines on stderr |
| `--no-pager` | no pager (it is off anyway when stdout is not a terminal) |
| `--refresh` | fetch again, ignoring the cache (`~/.cache/bpf_explorer`) |
| `--timeout SECS` | GitHub timeout, default 30 |
| `-v`, `-vv`, `-vvv` | logs on stderr |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | done |
| 1 | error: cache, file, unexpected kernel source layout |
| 2 | usage: bad flag, unknown arch, `-o svg` outside graph |
| 3 | not found: hook, tracepoint, function, struct_ops or program type, ref, file; `graph --hook`: no matching hook on the path |
| 4 | GitHub: unreachable, rate limited, a token needed |

Errors print `error: ...` and `hint: ...` on stderr.

## Commands

### `doc ls [PATTERN] [-d] [--type lsm|tp_btf|fn|struct_ops|prog]`

Without `--type`: what `doc` documents (`{"types": [{name, program_type,
attach_types, sections, summary, docs}]}`). With it: the hooks, tracepoints,
functions, struct_ops types or program types, all or matching PATTERN: a
substring, or a glob (`*`, `?`) of the whole name. `-d` matches the
documentation too (not for `fn`, `struct_ops`: exit 2). No match exits 3.

```json
{"git_ref": "master", "pattern": "file_o", "total": 280,
 "hooks": [{"name": "file_open", "prototype": "int file_open(struct file *file)",
            "summary": "...", "bpf": "sleepable"}]}
```
`bpf`: `yes`, `sleepable`, `disabled` (the verifier refuses it), `unavailable`.

```json
{"git_ref": "master", "arch": "x86", "pattern": "sched_sw", "total": 6231, "headers": 398,
 "tracepoints": [{"name": "sched_switch", "system": "sched", "event": true,
                  "faultable": false, "path": "include/trace/events/sched.h", "summary": null}]}
```
`event`: also a tracefs event (`tp/<system>/<name>`); `faultable`: takes
sleepable `tp_btf.s/` programs.

```json
{"git_ref": "master", "pattern": "cgroup", "total": 32,
 "types": [{"name": "cgroup_sock_addr", "program_type": "BPF_PROG_TYPE_CGROUP_SOCK_ADDR",
            "context": "struct bpf_sock_addr", "sections": ["cgroup/bind4", "..."], "summary": "..."}]}
```
`--type prog`: the program types of `include/linux/bpf_types.h` at the ref,
`sections` their libbpf `SEC()` names (`<target>` where one follows).

```json
{"git_ref": "master", "pattern": "tcp*", "total": 10,
 "types": [{"name": "tcp_congestion_ops", "ops": 14, "registered": {...}, "summary": null}]}
```
`--type struct_ops`: the structs registered for BPF; `ops`: how many function
pointers a program can fill in (`null`: the definition was not found).

```json
{"git_ref": "master", "pattern": "fs/xattr.c:vfs_set*", "files": 1,
 "functions": [{"name": "vfs_setxattr", "kind": "function", "defined": {...},
                "attach": ["fentry", "fexit", "kprobe", "kretprobe"]}]}
```
`--type fn` needs PATTERN: `PATH[:GLOB]`, a file or a directory's `.c` files
(`fs/xattr.c:vfs_*`, `fs/notify`), or a whole name GitHub code search finds
(`vfs_getxattr`: code search matches whole identifiers, not their parts).
`attach`: the kinds the sources allow; `doc fn` says why.

### `doc lsm <HOOK>`

```json
{"name": "file_open", "git_ref": "master", "prototype": "int file_open(struct file *file)",
 "returns_type": "int", "default": "0",
 "args": [{"name": "file", "type": "struct file *", "description": "..."}],
 "config": null, "defined": {"path": "...", "line": 216, "url": "https://github.com/..."},
 "doc": {"summary": "...", "description": ["..."], "returns": "...", "function": "security_file_open",
         "group": null, "location": {...}},
 "bpf": {"status": "sleepable", "program_type": "BPF_PROG_TYPE_LSM", "attach_type": "BPF_LSM_MAC",
         "sections": ["lsm/file_open", "lsm.s/file_open"], "sleepable": true,
         "trusted_args": true, "return_values": "...", "program": "SEC(\"lsm/file_open\") ..."},
 "toctou": {"user_memory": [], "verdict": "no user memory: ..."},
 "types": [{"name": "struct file", "location": {...}, "definition": "struct file {...}", "note": null}],
 "references": [{"title": "...", "url": "..."}]}
```
Can deny: `returns_type == "int"` and `bpf.status` is `yes` or `sleepable`.

### `doc tp_btf <TRACEPOINT>`

```json
{"name": "sched_switch", "git_ref": "master", "arch": "x86",
 "prototype": "void trace_sched_switch(bool preempt, struct task_struct *prev, ...)",
 "declared_by": "TRACE_EVENT", "event": "sched/sched_switch", "class": null,
 "args": [{"name": "preempt", "type": "bool", "description": null}],
 "config": null, "defined": {...}, "also_defined": [], "comment": "...",
 "record": "__array(char, prev_comm, TASK_COMM_LEN) ...", "format": "\"prev_comm=%s ...\"",
 "bpf": {"program_type": "BPF_PROG_TYPE_TRACING", "attach_type": "BPF_TRACE_RAW_TP",
         "sections": ["tp_btf/sched_switch"], "sleepable": false,
         "alternatives": ["raw_tp/sched_switch (...)", "tp/sched/sched_switch (...)"],
         "return_values": "...", "program": "..."},
 "toctou": {"user_memory": [], "verdict": "..."}, "types": [...], "references": [...]}
```
`record` is what a `tp/` program reads (the event record), `args` what a
`tp_btf/` program gets.

### `doc fn <FUNCTION|SYSCALL>`

```json
{"name": "should_failslab", "git_ref": "master", "arch": "x86",
 "prototype": "int should_failslab(struct kmem_cache *s, gfp_t gfpflags)",
 "kind": "function", "attributes": [], "defined": {...}, "comment": null,
 "args": [{"name": "s", "type": "struct kmem_cache *", "description": null}],
 "error_injection": "ERRNO",
 "attach": [{"section": "fmod_ret/should_failslab", "allowed": true,
             "why": "ALLOW_ERROR_INJECTION(should_failslab, ERRNO)"},
            {"section": "fentry.s/should_failslab", "allowed": false,
             "why": "in the verifier's btf_non_sleepable_error_inject"}],
 "toctou": {...}, "types": [...], "references": [...]}
```
- `attach` lists `fentry`, `fexit`, `fmod_ret`, `fentry.s`, `fexit.s`,
  `kprobe`, `kretprobe` (and for a syscall `ksyscall/<name>` first and
  `tp/syscalls/sys_enter_<name>` last), each `allowed` or not with `why`:
  inline, `notrace`, `noinstr`, `__init`, `NOKPROBE_SYMBOL`, the verifier's
  `btf_id_deny`/`noreturn_deny`/`btf_non_sleepable_error_inject`, error
  injection, the `security_*` rule.
- `kind`: `function`, `static` (`why` adds that the compiler may have inlined
  it: check `/sys/kernel/btf/vmlinux`), `inline`, `syscall`.
- A syscall (`openat`, `sys_openat`) is named by its arch wrapper
  (`__x64_sys_openat`): fentry there gets `struct pt_regs *`.
- The file comes from code search (a token; master), read at `--ref`.

### `doc struct_ops <STRUCT[.OP]>`

```json
{"name": "tcp_congestion_ops", "git_ref": "master", "ops_name": "tcp_congestion_ops",
 "registered": {...}, "defined": {...}, "comment": null,
 "ops": [{"name": "ssthresh", "prototype": "u32 ssthresh(struct sock *sk)",
          "comment": "return slow start threshold (required)", "section": "struct_ops/ssthresh"}],
 "fields": [{"declaration": "char name[TCP_CA_NAME_MAX]", "comment": null}],
 "program": "SEC(\"struct_ops/ssthresh\") ...", "toctou": {...}, "references": [...]}
```
`STRUCT.OP` (or `STRUCT::OP`) keeps that op only, and drops `fields`.

### `doc prog <TYPE|SECTION>`

```json
{"name": "cgroup_sock_addr", "program_type": "BPF_PROG_TYPE_CGROUP_SOCK_ADDR",
 "context": "struct bpf_sock_addr", "kernel_context": "struct bpf_sock_addr_kern",
 "config": "CONFIG_NET && CONFIG_CGROUP_BPF", "defined": {...},
 "summary": "...", "runs": "...", "section": "cgroup/connect4",
 "sections": [{"section": "cgroup/connect4", "attach_type": "BPF_CGROUP_INET4_CONNECT",
               "sleepable": false, "flags": ["SEC_ATTACHABLE"], "note": null, "defined": {...}}],
 "return_values": "...", "return_codes": [], "can_deny": true, "toctou": "...",
 "attach_points": null, "types": [...], "references": [...]}
```
- TYPE: `xdp`, `BPF_PROG_TYPE_XDP`, or the verifier ops name (`cg_sock_addr`).
  SECTION: a `SEC()` name, matched as libbpf does (`kprobe/vfs_unlink`,
  `tc/ingress`); `section` echoes it.
- `return_codes`: the values of the type's uapi enum (`XDP_PASS`...), when it
  has one. `summary`, `runs`, `return_values`, `can_deny` and `toctou` come
  from the kernel docs, not the sources: `null` for a type the tool does not
  know.
- `attach_points`: the `doc` command for the type's attach points
  (`bpf_explorer doc fn vfs_unlink`), if there is one.

### `skips` (in `doc fn`, `struct_ops`, `prog`; `bpf.skips` in `doc lsm`, `tp_btf`)

```json
[{"sections": "kprobe/ tp/ uprobe/", "skipped": true,
  "when": "when another kprobe, tp/ or perf_event BPF program is already running on the CPU ...",
  "counter": "bpftool prog show: recursion_misses; ...",
  "defined": {"path": "kernel/trace/bpf_trace.c", "line": 119, "url": "..."}},
 {"sections": "lsm/", "skipped": false,
  "when": "never: bpf_prog_check_recur exempts LSM programs from the recursion guard", ...}]
```
Whether the kernel may skip a program without running it, per kind of
section, read from the code that runs it at the ref. `counter`: where a
running system shows the misses. Graph hooks carry `skipped` (a short
reason) when the kernel may skip a program there.

### `toctou` (in `doc lsm`, `tp_btf`, `fn`, `struct_ops`)

```json
{"user_memory": [{"arg": "regs", "why": "the syscall's raw arguments: its pointers are user memory"}],
 "verdict": "TOCTOU: regs points to user memory; ..."}
```
`why` is one of: `a __user pointer`; `a user pointer for some commands`
(ioctl/fcntl/prctl `unsigned long arg`); the syscall's raw arguments
(`sys_enter`). Empty: the arguments are kernel data.

### `doc avail <NAME> --type lsm|tp_btf|fn|struct_ops|prog [--refs R1,R2] [--arches A1,A2]`

```json
{"name": "bpf_token_create", "kind": "lsm",
 "rows": [{"git_ref": "v6.6", "arch": null, "available": false, "bpf": null,
           "prototype": null, "defined": null, "note": null},
          {"git_ref": "v6.9", "arch": null, "available": true, "bpf": "sleepable",
           "prototype": "int bpf_token_create(...)", "defined": {...}, "note": "CONFIG_BPF_SYSCALL"}],
 "changes": ["v6.6 → v6.9: added", "v6.9 → v6.12: int ... became int ..."]}
```
`arch` is set for tracepoints only (`--arches` counts for them only). Exit 0
whether available or not. An unknown ref is a row with `note: "no such ref in
torvalds/linux"`. Per type:
- `fn`: `bpf` lists the attach kinds allowed. A function not found has a note
  saying so: code search finds the file on master, so the function may live
  in another file at that ref.
- `struct_ops`: `prototype` is `struct X: N ops`, `members` the op names, and
  `changes` names the ops added and removed.
- `prog`: `prototype` is the context and `bpf` the sections.

### `drift <lsm|tp_btf|fn|struct_ops|prog> <NAME> [--refs R1,R2|A..B] [--only CLASSES]`

```json
{"name": "file_open", "kind": "lsm", "arch": null,
 "refs": [{"git_ref": "v6.1", "present": true, "note": null},
          {"git_ref": "v6.6", "present": true, "note": null}],
 "steps": [{"from": "v6.1", "to": "v6.6", "changes": [
   {"class": "behavior", "field": "bpf.skips[lsm/]",
    "before": "may be skipped, when ...", "after": "never: bpf_prog_check_recur exempts ..."},
   {"class": "behavior", "field": "bpf.trusted_args", "before": null, "after": "yes"},
   {"class": "types", "field": "types[struct file].definition",
    "before": null, "after": null, "diff": ["- \tstruct path f_path;", "+ ..."]},
   {"class": "location", "field": "doc.location.path",
    "before": "include/linux/lsm_hooks.h", "after": "security/security.c"}]}]}
```
The doc of `doc <TYPE> <NAME> -o json` at each ref, compared with the previous
ref's; `url`, `line`, `git_ref`, `arch`, `references`, `program` and `verdict`
are left out. `field` is a path into that JSON; a list element is named by its
key (`args[file]`, `ops`, `bpf.skips[lsm/]`): one added or removed has
`before` or `after` null and is summarized (`b: int`, `op: prototype`). Long
texts have `diff` (`- `/`+ ` lines, whitespace ignored) and null
`before`/`after`; re-wrapped doc prose is no change. A `presence` change has
an empty `field`: `before` null when it appears, else `after` says why it is
gone. Changes come behavior first. `--refs` ranges: `v6.1..v6.6` (releases,
no `-rc`), `v6.1..` (to the last), `v6.1..master`; a range starting at a
non-release is exit 2. Exit 3 when the name is at none of the refs.

### `graph <SYSCALL|FUNCTION> [--hook PATTERN] [--depth N] [--max-functions N] [--exclude PATHS] [--teardown]`

```json
{"name": "connect", "syscall": true, "git_ref": "master", "arch": "x86",
 "nodes": [
   {"name": "sys_connect", "location": {...}, "kind": "syscall",
    "user_params": ["uservaddr"], "attach": ["ksyscall/connect", "fentry/__x64_sys_connect", ...],
    "steps": [
      {"step": "hook", "section": "tp_btf/sys_enter", "kind": "tp_btf", "can_deny": false,
       "sleepable": "tp_btf.s/sys_enter", "note": "...", "user_memory": ["uservaddr"]},
      {"step": "call", "node": 1},
      {"step": "hook", "section": "fexit/__x64_sys_connect", ...}]},
   {"name": "__sys_connect", "kind": "function", "user_params": ["uservaddr"],
    "steps": [{"step": "user_copy", "function": "move_addr_to_kernel"}, {"step": "call", "node": 2}]}],
 "excluded": ["mm/", "lib/", "..."],
 "stats": {"functions": 120, "files": 300, "unresolved": 40, "truncated": false, "max_depth": 12}}
```
- `nodes[0]` is the root; `steps` are in code order; `call.node` indexes `nodes`.
- `kind`: `syscall`, `function`, `static` (may be inlined: fentry may not
  attach), `inline` (no fentry/fexit).
- `user_params`: parameters typed `__user`: fentry/fexit there read user memory.
- `user_copy`: a call copying user memory in (`getname`, `copy_from_user`,
  `move_addr_to_kernel`, `CLASS(filename...)`); hooks after it, on the
  objects built from the copy, are past the user-memory race.
- `hook.user_memory`: the hook's arguments pointing to user memory (TOCTOU).
- Hook `kind`: `lsm`, `tp_btf`, `tp`, `ksyscall`, `kretsyscall`, `fentry`,
  `fexit`, `fmod_ret`, `cgroup`. A `cgroup` hook is a `BPF_CGROUP_RUN_*` in
  the code; its `section` is the libbpf name of the attach type
  (`cgroup/setsockopt`), its `note` the attach type and what a program may
  rewrite there. Its arguments are kernel copies.

To find the chain to a hook in the JSON: walk from node 0 depth first through
`call` steps until a node has the hook step; or just run `--hook`.

Defaults of `--exclude`: `mm/,lib/,arch/,drivers/,block/,init/,kernel/locking/,
kernel/rcu/,kernel/sched/,kernel/time/,kernel/irq/,kernel/trace/,
kernel/printk/,kernel/events/,kernel/audit,kernel/workqueue`; `''` for none.
`--teardown` also follows release paths (`fput`, `kfree`, `*_release`).
