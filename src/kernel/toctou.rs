//! Time of check, time of use: whether what a BPF program reads at a hook is
//! what the kernel then acts on.
//!
//! The race this module can see in the sources is the one over user memory.
//! A hook handed a user pointer (`const char __user *filename`) lets a program
//! read user memory, which another thread can change before the kernel copies
//! it in (`getname`, `copy_from_user`, ...). The program then checks one
//! string and the kernel opens another. Hooks handed kernel objects, after the
//! copy, see what the kernel uses.

use super::c::Arg;

/// The kernel functions copying user memory in: past them, the kernel works
/// on its own copy.
pub const USER_COPIES: &[&str] = &[
    "getname",
    "getname_flags",
    "getname_uflags",
    "getname_maybe_null",
    "user_path_at",
    "user_path_at_empty",
    "strncpy_from_user",
    "strndup_user",
    "memdup_user",
    "memdup_user_nul",
    "vmemdup_user",
    "copy_from_user",
    "_copy_from_user",
    "__copy_from_user",
    "copy_struct_from_user",
    "get_user",
    "__get_user",
    "import_iovec",
    "import_ubuf",
    "import_single_range",
    "move_addr_to_kernel",
    "copy_msghdr_from_user",
    "copy_mount_options",
    "copy_mount_string",
    "copy_strings",
    "copy_string_kernel",
    "get_user_arg_ptr",
];

/// The user copies a body makes through scope-based cleanup, which call
/// scanning skips as macros: `CLASS(filename_flags, name)(filename, flags)`
/// is a `getname`. Where in the body, and what it copies with.
pub fn class_copies(body: &str) -> Vec<(usize, String)> {
    body.match_indices("CLASS(")
        .filter(|(at, _)| {
            *at == 0 || !super::c::is_ident(body[..*at].chars().next_back().unwrap_or(' '))
        })
        .filter_map(|(at, open)| {
            let class: String = body[at + open.len()..]
                .trim_start()
                .chars()
                .take_while(|&c| super::c::is_ident(c))
                .collect();
            // `filename_kernel` wraps a kernel string: no user memory
            (class.starts_with("filename") && class != "filename_kernel")
                .then(|| (at, format!("getname (CLASS {class})")))
        })
        .collect()
}

/// The hooks whose `unsigned long` arguments are user pointers for some
/// commands: `ioctl(fd, cmd, arg)`.
const COMMAND_ARGS: &[&str] = &[
    "file_ioctl",
    "file_ioctl_compat",
    "file_fcntl",
    "task_prctl",
];

/// An argument of a hook that is, or may be, user memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserArg {
    pub name: String,
    pub why: &'static str,
}

/// The arguments of the LSM hook or tracepoint `hook` that are, or may be,
/// user memory.
pub fn user_args(hook: &str, args: &[Arg]) -> Vec<UserArg> {
    let mut found: Vec<UserArg> = args
        .iter()
        .filter_map(|arg| {
            let why = if arg.ty.contains("__user") {
                "a __user pointer"
            } else if COMMAND_ARGS.contains(&hook)
                && arg.ty.trim() == "unsigned long"
                && arg.name.starts_with("arg")
            {
                "a user pointer for some commands"
            } else {
                return None;
            };
            Some(UserArg {
                name: arg.name.clone(),
                why,
            })
        })
        .collect();
    // the raw registers of the syscall: its pointer arguments are user memory
    if hook == "sys_enter"
        && let Some(regs) = args.iter().find(|arg| arg.ty.contains("pt_regs"))
    {
        found.push(UserArg {
            name: regs.name.clone(),
            why: "the syscall's raw arguments: its pointers are user memory",
        });
    }
    found
}

/// What a program at a hook with `user` arguments can rely on.
pub fn verdict(user: &[UserArg], lsm: bool) -> String {
    if user.is_empty() {
        return if lsm {
            "no user memory: the hook is handed kernel objects, what the kernel acts on. \
             Their state can still change after the hook (a rename after a path check): \
             decide on the objects passed, not on names read elsewhere"
                .to_owned()
        } else {
            "no user memory: the arguments are kernel data".to_owned()
        };
    }
    let names: Vec<&str> = user.iter().map(|arg| arg.name.as_str()).collect();
    format!(
        "TOCTOU: {} {} to user memory; another thread can change those bytes between the \
         program's read and the kernel's copy: what the program checks may not be what the \
         kernel uses",
        names.join(", "),
        if names.len() == 1 { "points" } else { "point" }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_memory() {
        let args = |list: &[&str]| -> Vec<Arg> { list.iter().map(|a| Arg::parse(a)).collect() };
        assert!(user_args("file_open", &args(&["struct file *file"])).is_empty());
        assert_eq!(
            user_args(
                "shm_shmat",
                &args(&["struct kern_ipc_perm *perm", "char __user *shmaddr"])
            ),
            [UserArg {
                name: "shmaddr".to_owned(),
                why: "a __user pointer"
            }]
        );
        assert_eq!(
            user_args(
                "file_ioctl",
                &args(&["struct file *file", "unsigned int cmd", "unsigned long arg"])
            )[0]
            .name,
            "arg"
        );
        assert_eq!(
            user_args("sys_enter", &args(&["struct pt_regs *regs", "long id"]))[0].name,
            "regs"
        );
        assert!(verdict(&[], true).starts_with("no user memory"));
        assert_eq!(
            class_copies(
                "{\n\tCLASS(filename_flags, name)(filename, f);\n\tCLASS(filename_kernel, k)(s);\n\tMY_CLASS(filename, x)(y);"
            ),
            [(3, "getname (CLASS filename_flags)".to_owned())]
        );
        assert!(
            verdict(
                &user_args("sys_enter", &args(&["struct pt_regs *regs"])),
                false
            )
            .starts_with("TOCTOU: regs points to user memory")
        );
    }
}
