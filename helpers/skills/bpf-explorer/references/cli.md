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
| 3 | not found: hook, tracepoint, syscall, ref, file; `graph --hook`: no matching hook on the path |
| 4 | GitHub: unreachable, rate limited, a token needed |

Errors print `error: ...` and `hint: ...` on stderr.

## Commands

### `doc ls [PATTERN] [-d] [--type lsm|tp_btf]`

Without `--type`: the program types (`{"types": [{name, program_type,
attach_types, sections, summary, docs}]}`). With it: the hooks or tracepoints,
all or matching PATTERN: a substring, or a glob (`*`, `?`) of the whole name.
`-d` matches the documentation too. No match exits 3.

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

### `toctou` (in both)

```json
{"user_memory": [{"arg": "regs", "why": "the syscall's raw arguments: its pointers are user memory"}],
 "verdict": "TOCTOU: regs points to user memory; ..."}
```
`why` is one of: `a __user pointer`; `a user pointer for some commands`
(ioctl/fcntl/prctl `unsigned long arg`); the syscall's raw arguments
(`sys_enter`). Empty: the arguments are kernel data.

### `doc avail <NAME> --type lsm|tp_btf [--refs R1,R2] [--arches A1,A2]`

```json
{"name": "bpf_token_create", "kind": "lsm",
 "rows": [{"git_ref": "v6.6", "arch": null, "available": false, "bpf": null,
           "prototype": null, "defined": null, "note": null},
          {"git_ref": "v6.9", "arch": null, "available": true, "bpf": "sleepable",
           "prototype": "int bpf_token_create(...)", "defined": {...}, "note": "CONFIG_BPF_SYSCALL"}],
 "changes": ["v6.6 → v6.9: added", "v6.9 → v6.12: int ... became int ..."]}
```
`arch` is set for tracepoints only. Exit 0 whether available or not. An
unknown ref is a row with `note: "no such ref in torvalds/linux"`.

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
  `fexit`, `fmod_ret`.

To find the chain to a hook in the JSON: walk from node 0 depth first through
`call` steps until a node has the hook step; or just run `--hook`.

Defaults of `--exclude`: `mm/,lib/,arch/,drivers/,block/,init/,kernel/locking/,
kernel/rcu/,kernel/sched/,kernel/time/,kernel/irq/,kernel/trace/,
kernel/printk/,kernel/events/,kernel/audit,kernel/workqueue`; `''` for none.
`--teardown` also follows release paths (`fput`, `kfree`, `*_release`).
