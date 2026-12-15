# Choosing a hook: kinds, TOCTOU, procedure

What the tool reports is authoritative for a ref; what follows is the
judgement around it. Check every claim about a specific hook with the tool
(`doc`, `graph`, `avail`) at the user's target kernels before recommending it.

## The kinds of attach points

| Section | What the program gets | Can it change the outcome? | Notes |
|---|---|---|---|
| `lsm/<hook>`, `lsm.s/<hook>` | the hook's arguments: kernel objects (`struct file *`, `struct linux_binprm *`, ...) | yes, for `int` hooks: return `-EPERM` (or another negative errno) to deny, 0 to allow; `void` hooks observe | needs `CONFIG_BPF_LSM` and `bpf` in the active LSMs (`CONFIG_LSM` or the `lsm=` boot parameter); `disabled` hooks are refused by the verifier; `lsm.s/` (sleepable) may fault in user memory and call sleepable helpers |
| `lsm_cgroup/<hook>` | as `lsm/`, per cgroup | yes | attached to a cgroup |
| `tp_btf/<tp>`, `tp_btf.s/<tp>` | the tracepoint's arguments, typed by BTF: pointers can be followed | no | `.s` only on faultable tracepoints |
| `raw_tp/<tp>` | the same arguments as raw `u64` | no | |
| `tp/<system>/<event>` | the event record (`TP_STRUCT__entry`): fields copied when the event fired | no | `tp/syscalls/*` need `CONFIG_FTRACE_SYSCALLS`; their record holds the raw argument values: pointers, not the strings |
| `fentry/<fn>`, `fexit/<fn>` | the function's arguments (and return value for `fexit`), typed | no | any function in BTF that is not inlined: `inline` never, `static` maybe |
| `fmod_ret/<fn>` | the arguments | yes: return non-zero to skip the function and return that | only error-injectable functions (`ALLOW_ERROR_INJECTION`: every syscall wrapper) and `security_*` functions |
| `ksyscall/<sys>`, `kretsyscall/<sys>` | the syscall's arguments (kprobe on the wrapper) | no (except `bpf_override_return` with `CONFIG_BPF_KPROBE_OVERRIDE`) | libbpf naming over a kprobe |
| `tp_btf/sys_enter`, `sys_exit` | `struct pt_regs *` of every syscall, and its number or return value | no | fire for every syscall: filter early |
| `kprobe/<fn>`, `kretprobe/<fn>` | `struct pt_regs *`: the arguments as registers, untyped | no (except `bpf_override_return` on error-injectable functions) | also on `static` functions not in BTF; not on `NOKPROBE_SYMBOL` or `noinstr` ones |
| `cgroup/connect4`, `cgroup/sendmsg4`, `cgroup/bind4`, ... | `struct bpf_sock_addr`: the kernel copy of the address, per cgroup | yes: return 0 to deny with `-EPERM`, and may rewrite the address | attached to a cgroup; `recvmsg`, `getpeername`, `getsockname` must return 1; most run behind `sk_prot` pointers, so `graph` does not draw them |
| `cgroup/setsockopt`, `cgroup/getsockopt`, `cgroup/sysctl`, `cgroup/dev` | the kernel copy of the option, sysctl value, device access | yes, and may rewrite the value | per cgroup; `graph setsockopt` shows `cgroup/setsockopt` |
| `xdp`, `tc/ingress`, `tc/egress` | the packet | yes: drop or redirect | no process context: a packet is not a decision about a task |
| `struct_ops/<op>` | the op's arguments | the op's return value is the kernel's | implements a kernel ops struct (`tcp_congestion_ops`, `sched_ext_ops`): `doc struct_ops` |

`doc fn <function>` says which of `fentry`, `fexit`, `fmod_ret`, their
sleepable forms and `kprobe` the kernel takes on a function, and why;
`doc prog <section>` documents any program type by its `SEC()` name.

The syscall-level points (`sys_enter`, `tp/syscalls/*`, `ksyscall`, `fentry`/
`fmod_ret` on `__<abi>_sys_<name>`) are what `graph <syscall>` draws on the
syscall's own box.

## Skipped programs

The kernel may skip a program without running it, and count a miss. `doc ...`
→ `skips` says when, at the ref. Rank a hook that is never skipped above one
that may be, for enforcement always and for a monitor that must not miss
events:
- kprobe, `tp/` and uprobe programs are skipped while another of them runs
  on the CPU. A program in an attacker-reachable path can be blinded by
  triggering a kprobe'd function from inside another BPF program.
- kretprobes miss returns under load: more threads inside the function than
  `maxactive`. fexit has no such limit.
- fentry/fexit/`tp_btf` are skipped only on recursion of the same program.
- LSM programs are never skipped since v6.2. On v6.1 and older they are
  guarded like fentry: say so when the targets include them.

## TOCTOU: three races to tell apart

### 1. User memory (the tool flags it)

A hook handed a pointer into user memory (`const char __user *filename`, a
syscall's raw `pt_regs`) lets the program read the user's bytes, while another
thread of the same process can rewrite them before, or after, the kernel copies
them in. The program checks `/tmp/ok`; the kernel opens `/etc/shadow`. This is
the known way to evade syscall-tracing security tools (the "Phantom attack",
DEF CON 29). Re-reading at syscall exit does not help: the memory can be
restored by then.

Flagged by the tool:
- `doc ... -o json` → `toctou.user_memory` non-empty, verdict starting `TOCTOU:`;
- `graph` → `⚠ TOCTOU` on hooks (`hook.user_memory`), `⚠ __user x` on
  functions whose `fentry`/`fexit` would see user pointers (`user_params`);
- `graph` → `⇣ <copy>: user memory copied in` (`user_copy` steps): where the
  kernel takes its own copy (`getname`, `move_addr_to_kernel`, `copy_strings`,
  `copy_from_user`, `CLASS(filename...)`).

Safe side: hooks after the copy that receive what was built from it: the LSM
hook on the object (`socket_connect`'s `address` is the kernel copy;
`bprm_check_security` has `bprm->filename` and the opened `bprm->file`), or
`fexit` of the copy function (`fexit/getname` returns the `struct filename`).

Some kernel arguments are user pointers in disguise: `ioctl`/`fcntl`/`prctl`
`unsigned long arg` (the tool says "a user pointer for some commands"). A
policy on what they point to is racy; one on `cmd` is not.

### 2. Names before resolution

Even a kernel copy of a path is only a name. Between a check on the name and
the kernel's lookup, a symlink can be swapped, a directory renamed, a mount
changed. A decision on `filename` at `sys_enter_openat` (racy twice), or on the
`struct filename` after `getname` (copied, but unresolved), can miss what is
opened. Decide on the resolved object: `file_open` (`struct file`, its
`f_path` and inode), `inode_*` and `path_*` hooks (dentry and inode of what is
acted on), `bprm_check_security` / `bprm_creds_for_exec` (the opened binary).
To report a path from an object, use `bpf_d_path` (allowed in a set of hooks,
e.g. `file_open`) rather than the string the user passed.

### 3. Before the operation is done

Most LSM hooks run before the operation and can deny it; allowing does not
mean it happened. The operation can still fail later, or the object change
after the hook (attributes set, file truncated). To record what happened, pair
the pre hook with an outcome: a post hook (`file_post_open`,
`inode_post_setattr`, `inode_post_create_tmpfile`: run `graph` to see which
exist on the path), `fexit` of the function, or `sys_exit`/`kretsyscall`
(its return value). Hooks firing many times per operation (`inode_permission`:
per path component, `file_permission`: per read/write) are for per-access
policy, not for "one event per syscall".

### Not races, but blind spots

- Syscall-level hooks miss work done without that syscall: io_uring runs
  open, connect, read... inside the kernel (`sys_enter` sees only
  `io_uring_enter`), and `execveat`, `openat2`, `creat` are other syscalls
  for the same operation. LSM hooks fire on every path to the operation.
- `graph` does not follow function pointers: an LSM hook reached through
  `f_op->open` or `sock->ops->connect` is absent from the output. A "no" from
  `graph --hook` is "not on the direct path", not "never".

## Procedure for "which hook for X?"

1. **The task.** Enforce (deny) or observe? Which data must the program see
   (path, process, credentials, address, arguments)? Which kernels and arches?
   Sleepable needs (reading user memory, `bpf_d_path`, IMA)?
2. **Candidates.**
   - `doc ls --type lsm <keyword> -d` and `doc ls --type tp_btf <keyword> -d`;
   - `graph <syscall>` for each syscall that causes the event: the hooks on
     the path, in order, with the copy points.
3. **Each candidate**, `doc lsm|tp_btf <name> -o json`:
   - can deny: `returns_type == "int"` and status `yes`/`sleepable`;
   - attachable: status not `disabled`/`unavailable`; `config` needed;
   - data: `args` and `types` (is the data reachable from the arguments?);
   - `toctou.verdict`.
4. **On the path**: `graph <syscall> --hook <name>` for each syscall; note
   whether it is before or after the `⇣` copy, and how many times it may run.
5. **Availability**: `doc avail --type <type> <name> --refs <targets>`
   (`--arches` for tracepoints); report changed prototypes.
6. **Rank**:
   1. on the path of every syscall causing the event (or below them all);
   2. sees kernel objects, after resolution (no `⚠ TOCTOU`);
   3. can deny if enforcing; fires after the outcome if recording;
   4. available, same prototype, on every target kernel;
   5. fires once per operation, carries the data needed without extra lookups.
7. **Report**: the recommendation and the runner-up, the TOCTOU standing of
   each (quote the verdict), the availability rows, the `graph` evidence, the
   prerequisites (CONFIG, `lsm=`), and what the tool could not see.

## Worked examples (master, x86; recheck at the user's refs)

- **Block executing binaries from /tmp.** `lsm/bprm_check_security` or
  `lsm/bprm_creds_for_exec` (`struct linux_binprm *`: the opened file, kernel
  copies of filename and arguments). `graph execve --hook bprm_check` shows
  `getname` and `copy_strings` before it. Not `tp/syscalls/sys_enter_execve`
  or `ksyscall/execve`: `filename, argv, envp` are user memory there.
  To log successful execs: `tp_btf/sched_process_exec` (kernel data, after
  the point of no return).
- **Restrict outbound connections.** `lsm/socket_connect` (`struct sockaddr
  *address` is the kernel copy: `graph connect` shows `move_addr_to_kernel`
  before it). `fentry/__sys_connect` sees `uservaddr` (`⚠ __user`): racy.
- **Audit file opens.** `lsm/file_open` (`struct file *`: resolved path, once
  per open, every open path including io_uring), with `bpf_d_path` for the
  name; `file_post_open` when only opens that succeed matter. Not
  `sys_enter_openat` (`filename` is user memory, and misses `openat2`,
  `creat`, io_uring).
