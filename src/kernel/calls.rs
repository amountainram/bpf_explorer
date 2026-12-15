//! Just enough C for call graphs: the functions a source file defines, the
//! names it declares, and the calls in a function's body.

use super::c::{self, Conditions, is_ident};
use std::collections::HashSet;
use std::ops::Range;

/// A function defined in a source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FnDef {
    /// `do_filp_open`; `sys_openat` for `SYSCALL_DEFINE4(openat, ...)`
    pub name: String,
    /// The line of its name, 1-based.
    pub line: usize,
    /// The bytes between its braces.
    pub body: Range<usize>,
    pub is_static: bool,
    pub is_inline: bool,
    /// Under a negated `CONFIG_` condition: the stub of a disabled option
    /// (`#else` of `#ifdef CONFIG_SECURITY`).
    pub stub: bool,
    /// The parameters typed `__user`: pointers to user memory.
    pub user_params: Vec<String>,
    /// What the definition says of itself, before its name: `notrace`,
    /// `noinstr`, `__init`, `asmlinkage`...
    pub attributes: Vec<String>,
    /// The definition up to its body, comments dropped, on one line:
    /// `static int may_open(struct mnt_idmap *idmap, ...)`.
    pub header: String,
}

/// The words before a function's name that say how it is built or where it
/// may be traced: not its return type.
const ATTRIBUTES: [&str; 26] = [
    "static",
    "inline",
    "__always_inline",
    "noinline",
    "notrace",
    "noinstr",
    "__init",
    "__exit",
    "__kprobes",
    "__weak",
    "__cold",
    "__noreturn",
    "asmlinkage",
    "__bpf_kfunc",
    "__visible",
    "__sched",
    "__latent_entropy",
    "__no_kcsan",
    "__no_sanitize_address",
    "__flatten",
    "__irq_entry",
    "__softirq_entry",
    "__cpuidle",
    "__ref",
    "__meminit",
    "__attribute_const__",
];

/// A call in a function body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub name: String,
    /// Where in the body: calls come in this order.
    pub offset: usize,
    /// The first arguments when they are plain names: `call_int_hook(file_open, file)`.
    pub args: Vec<String>,
}

/// C words followed by `(` that are not calls.
const NOT_CALLS: [&str; 16] = [
    "if",
    "for",
    "while",
    "switch",
    "return",
    "sizeof",
    "typeof",
    "__typeof__",
    "_Generic",
    "alignof",
    "__alignof__",
    "defined",
    "do",
    "case",
    "asm",
    "__attribute__",
];

/// `WARN_ON`, `IS_ERR_OR_NULL`... no: macros, not functions.
fn is_macro_name(name: &str) -> bool {
    name.bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// The code bytes of `source`: neither comments, literals nor preprocessor
/// lines.
fn code(source: &str) -> Vec<bool> {
    let mut mask = c::code_mask(source);
    let bytes = source.as_bytes();
    let mut start = 0;
    let mut continued = false;
    while start < bytes.len() {
        let end = source[start..]
            .find('\n')
            .map_or(bytes.len(), |i| start + i);
        let line = &source[start..end];
        let first = line.len() - line.trim_start().len();
        let directive = continued
            || (line.trim_start().starts_with('#') && mask.get(start + first) == Some(&true));
        if directive {
            mask[start..end].fill(false);
        }
        continued = directive && line.trim_end().ends_with('\\');
        start = end + 1;
    }
    mask
}

/// The last code byte before `i` that is not whitespace.
fn prev_code(bytes: &[u8], mask: &[bool], mut i: usize) -> Option<usize> {
    while i > 0 {
        i -= 1;
        if mask[i] && !bytes[i].is_ascii_whitespace() {
            return Some(i);
        }
    }
    None
}

/// The `(` matching the `)` at `close`.
fn open_paren(bytes: &[u8], mask: &[bool], close: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = close + 1;
    while i > 0 {
        i -= 1;
        if !mask[i] {
            continue;
        }
        match bytes[i] {
            b')' => depth += 1,
            b'(' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// The identifier ending at `end` (exclusive).
fn ident_before(source: &str, end: usize) -> (usize, &str) {
    let start = source[..end]
        .rfind(|c: char| !is_ident(c))
        .map_or(0, |i| i + 1);
    (start, &source[start..end])
}

/// The function whose body opens at `brace`: its name and where it starts.
/// The name of the function whose body opens at `brace`, where the name
/// starts, and its `__user` parameters.
fn header_before(
    source: &str,
    mask: &[bool],
    brace: usize,
) -> Option<(String, usize, Vec<String>)> {
    let bytes = source.as_bytes();
    let mut close = prev_code(bytes, mask, brace)?;
    loop {
        if bytes[close] != b')' {
            return None;
        }
        let open = open_paren(bytes, mask, close)?;
        let name_end = prev_code(bytes, mask, open)? + 1;
        let (start, name) = ident_before(source, name_end);
        if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
            return None;
        }
        // `foo(int a) __releases(x) {`: an attribute, the function is before
        if name.starts_with("__")
            && let Some(before) = prev_code(bytes, mask, start)
            && bytes[before] == b')'
        {
            close = before;
            continue;
        }
        for (prefix, defined) in [
            ("SYSCALL_DEFINE", "sys_"),
            ("COMPAT_SYSCALL_DEFINE", "compat_sys_"),
        ] {
            if let Some(arity) = name.strip_prefix(prefix)
                && arity.bytes().all(|b| b.is_ascii_digit())
            {
                let args = &source[open + 1..close];
                let first = args.split(',').next().unwrap_or("").trim();
                // `openat, int, dfd, const char __user *, filename`: type, name pairs
                let parts = c::split_top_level(args);
                let user = parts
                    .get(1..)
                    .unwrap_or_default()
                    .chunks(2)
                    .filter(|pair| pair[0].contains("__user"))
                    .filter_map(|pair| pair.get(1).map(|name| name.trim().to_owned()))
                    .collect();
                return (first.chars().all(is_ident) && !first.is_empty())
                    .then(|| (format!("{defined}{first}"), start, user));
            }
        }
        if NOT_CALLS.contains(&name) || is_macro_name(name) {
            return None;
        }
        let user = c::split_top_level(&source[open + 1..close])
            .into_iter()
            .filter(|param| param.contains("__user"))
            .map(|param| c::Arg::parse(param).name)
            .filter(|name| !name.is_empty())
            .collect();
        return Some((name.to_owned(), start, user));
    }
}

/// The functions `source` defines, in order.
pub fn definitions(source: &str) -> Vec<FnDef> {
    let bytes = source.as_bytes();
    let mask = code(source);
    let line_starts: Vec<usize> = std::iter::once(0)
        .chain(source.match_indices('\n').map(|(i, _)| i + 1))
        .collect();
    let mut stub_lines = Vec::with_capacity(line_starts.len());
    let mut conditions = Conditions::default();
    for line in source.lines() {
        conditions.follow(line);
        stub_lines.push(
            conditions
                .current()
                .iter()
                .any(|c| c.starts_with('!') && c.contains("CONFIG_")),
        );
    }
    let line_of = |at: usize| line_starts.partition_point(|&start| start <= at);

    let mut found = Vec::new();
    let mut depth = 0usize;
    let mut open: Option<(String, usize, usize, Vec<String>)> = None;
    for i in 0..bytes.len() {
        if !mask[i] {
            continue;
        }
        match bytes[i] {
            b'{' => {
                if depth == 0 {
                    open = header_before(source, &mask, i)
                        .map(|(name, start, user)| (name, start, i, user));
                }
                depth += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0
                    && let Some((name, start, brace, user_params)) = open.take()
                {
                    // the words before the name, back to the previous declaration
                    let mut k = start;
                    while k > 0 && !(mask[k - 1] && matches!(bytes[k - 1], b';' | b'}')) {
                        k -= 1;
                    }
                    let words: String = (k..start)
                        .filter(|&j| mask[j])
                        .map(|j| bytes[j] as char)
                        .collect();
                    let has = |word: &str| words.split(|c: char| !is_ident(c)).any(|w| w == word);
                    let attributes = words
                        .split(|c: char| !is_ident(c))
                        .filter(|word| ATTRIBUTES.contains(word))
                        .map(str::to_owned)
                        .collect();
                    let header: String = (k..brace)
                        .filter(|&j| mask[j])
                        .map(|j| bytes[j] as char)
                        .collect();
                    let line = line_of(start);
                    found.push(FnDef {
                        name,
                        line,
                        body: brace + 1..i,
                        is_static: has("static"),
                        is_inline: has("inline") || has("__always_inline"),
                        stub: stub_lines.get(line - 1).copied().unwrap_or(false),
                        user_params,
                        attributes,
                        header: c::squash(&header),
                    });
                }
            }
            _ => {}
        }
    }
    found
}

/// The names `source` declares or defines at the top level as functions
/// (or function-like macros): `int vfs_open(...);`, `#define f(x)` excluded.
pub fn declared(source: &str) -> HashSet<String> {
    let bytes = source.as_bytes();
    let mask = code(source);
    let mut names = HashSet::new();
    let mut depth = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        if !mask[i] {
            i += 1;
            continue;
        }
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            b'(' if depth == 0 => {
                if let Some(end) = prev_code(bytes, &mask, i) {
                    let (_, name) = ident_before(source, end + 1);
                    if !name.is_empty() && !is_macro_name(name) {
                        names.insert(name.to_owned());
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    names
}

/// The calls in `body`, in order: not member calls (`f->f_op->open(...)`),
/// keywords nor uppercase macros.
pub fn calls(body: &str) -> Vec<Call> {
    let bytes = body.as_bytes();
    let mask = c::code_mask(body);
    let mut found = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if !mask[i] || !is_ident(bytes[i] as char) || (i > 0 && is_ident(bytes[i - 1] as char)) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_ident(bytes[i] as char) {
            i += 1;
        }
        let name = &body[start..i];
        let mut j = i;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if bytes.get(j) != Some(&b'(') || name.starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        let member = prev_code(bytes, &mask, start).is_some_and(|p| {
            bytes[p] == b'.' || (bytes[p] == b'>' && p > 0 && bytes[p - 1] == b'-')
        });
        if member
            || NOT_CALLS.contains(&name)
            || name.starts_with("__builtin")
            || is_macro_name(name)
        {
            continue;
        }
        let args = c::paren_body(body, j)
            .map(|inner| {
                c::split_top_level(inner)
                    .into_iter()
                    .take(2)
                    .map(str::trim)
                    .filter(|arg| !arg.is_empty() && arg.chars().all(is_ident))
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        found.push(Call {
            name: name.to_owned(),
            offset: start,
            args,
        });
    }
    found
}

/// The number of arguments of `sys_<name>` in `include/linux/syscalls.h`.
pub fn syscall_arity(syscalls_h: &str, name: &str) -> Option<usize> {
    let wanted = format!("sys_{name}");
    let mut from = 0;
    while let Some(at) = syscalls_h[from..].find(&wanted).map(|i| from + i) {
        from = at + wanted.len();
        let before_ok = at == 0 || !is_ident(syscalls_h.as_bytes()[at - 1] as char);
        let rest = &syscalls_h[from..];
        let open = rest.len() - rest.trim_start().len();
        if !before_ok || !rest[open..].starts_with('(') {
            continue;
        }
        let args = c::paren_body(syscalls_h, from + open)?;
        let args = c::squash(args);
        return Some(if args.trim() == "void" || args.trim().is_empty() {
            0
        } else {
            c::split_top_level(&args).len()
        });
    }
    None
}

/// The syscalls `include/linux/syscalls.h` declares, `asmlinkage long
/// sys_openat(...)`, with their arguments, once each.
pub fn syscalls(syscalls_h: &str) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    let marker = "asmlinkage long sys_";
    let mut from = 0;
    while let Some(at) = syscalls_h[from..].find(marker).map(|i| from + i) {
        from = at + marker.len();
        let name: String = syscalls_h[from..]
            .chars()
            .take_while(|&c| is_ident(c))
            .collect();
        let open = from + name.len();
        if name.is_empty() || !syscalls_h[open..].starts_with('(') {
            continue;
        }
        let args = c::paren_body(syscalls_h, open)
            .map(c::squash)
            .unwrap_or_default();
        if !found.iter().any(|(known, _)| *known == name) {
            found.push((name, args));
        }
    }
    found
}

/// The prefix the arch's syscall wrappers put on `sys_<name>`: `__x64_`
/// from `arch/x86/include/asm/syscall_wrapper.h`, `__arm64_` on arm64.
pub fn wrapper_prefix(syscall_wrapper_h: &str) -> Option<String> {
    let mut abis: Vec<String> = Vec::new();
    // x86: `__SYS_STUBx(x64, sys##name, ...)` makes `__x64_sys_<name>`
    for (at, _) in syscall_wrapper_h.match_indices("STUBx(") {
        let rest = &syscall_wrapper_h[at + "STUBx(".len()..];
        if let Some((abi, after)) = rest.split_once(',')
            && after.trim_start().starts_with("sys##")
            && abi.trim().chars().all(is_ident)
        {
            abis.push(format!("__{}_", abi.trim()));
        }
    }
    // arm64, riscv, s390: `__arm64_sys##name(`
    for (at, _) in syscall_wrapper_h.match_indices("_sys##name") {
        let (_, word) = ident_before(syscall_wrapper_h, at);
        if word.starts_with("__") && word.len() > 2 {
            abis.push(format!("{word}_"));
        }
    }
    abis.iter()
        .find(|abi| abi.contains("64"))
        .or(abis.first())
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: &str = r#"
#include <linux/fs.h>
#define MAY(x) { x }

/* a comment { */
static int may_open(struct mnt_idmap *idmap, const struct path *path,
		    int acc_mode, int flag)
{
	struct inode *inode = path->dentry->d_inode;
	if (!inode)
		return -ENOENT;
	error = inode_permission(idmap, inode, MAY_OPEN | acc_mode);
	if (WARN_ON(x))
		f->f_op->open(inode, f);
	return security_x(sizeof(int), "call(");
}

static const struct file_operations fops = {
	.open = may_open,
};

SYSCALL_DEFINE4(openat, int, dfd, const char __user *, filename, int, flags,
		umode_t, mode)
{
	return do_sys_open(dfd, filename, flags, mode);
}

void unlock(struct x *x) __releases(x->lock)
{
	call_int_hook(file_open, file);
}

#ifdef CONFIG_SECURITY
int security_file_open(struct file *file);
#else
static inline int security_file_open(struct file *file)
{
	return 0;
}
#endif
"#;

    #[test]
    fn functions() {
        let defs = definitions(SOURCE);
        let names: Vec<&str> = defs.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(
            names,
            ["may_open", "sys_openat", "unlock", "security_file_open"]
        );
        assert!(defs[0].is_static && !defs[0].is_inline && !defs[0].stub);
        assert_eq!(defs[0].line, 6);
        assert!(!defs[1].is_static);
        assert!(defs[3].is_inline && defs[3].stub);
        assert_eq!(
            defs[0].header,
            "static int may_open(struct mnt_idmap *idmap, const struct path *path, int acc_mode, \
             int flag)"
        );
        assert_eq!(defs[0].attributes, ["static"]);
        assert_eq!(defs[3].attributes, ["static", "inline"]);
        assert!(
            defs[1]
                .header
                .starts_with("SYSCALL_DEFINE4(openat, int, dfd,")
        );
        let body = &SOURCE[defs[1].body.clone()];
        assert_eq!(
            body.trim(),
            "return do_sys_open(dfd, filename, flags, mode);"
        );
    }

    #[test]
    fn calls_in_order() {
        let defs = definitions(SOURCE);
        let names: Vec<String> = calls(&SOURCE[defs[0].body.clone()])
            .into_iter()
            .map(|call| call.name)
            .collect();
        assert_eq!(names, ["inode_permission", "security_x"]);
        let hook = &calls(&SOURCE[defs[2].body.clone()])[0];
        assert_eq!(hook.name, "call_int_hook");
        assert_eq!(hook.args, ["file_open", "file"]);
    }

    #[test]
    fn declarations() {
        let names = declared(SOURCE);
        assert!(names.contains("security_file_open") && names.contains("may_open"));
        assert!(!names.contains("inode_permission") && !names.contains("MAY"));
    }

    #[test]
    fn syscalls() {
        assert_eq!(
            super::syscalls(
                "asmlinkage long sys_openat(int dfd, const char __user *filename,\n\t\t\t   int flags, umode_t mode);\nasmlinkage long sys_sync(void);\nasmlinkage long sys_sync(void);"
            ),
            [
                (
                    "openat".to_owned(),
                    "int dfd, const char __user *filename, int flags, umode_t mode".to_owned()
                ),
                ("sync".to_owned(), "void".to_owned()),
            ]
        );
        let h = "asmlinkage long sys_open(const char __user *filename,\n\
                 \t\t\t\tint flags, umode_t mode);\n\
                 asmlinkage long sys_openat(int dfd, const char __user *filename, int flags,\n\
                 \t\t\t   umode_t mode);\nasmlinkage long sys_getpid(void);\n";
        assert_eq!(syscall_arity(h, "openat"), Some(4));
        assert_eq!(syscall_arity(h, "open"), Some(3));
        assert_eq!(syscall_arity(h, "getpid"), Some(0));
        assert_eq!(syscall_arity(h, "close"), None);
        let x86 = "#define __X64_SYS_STUBx(x, name, ...)\t\t\t\t\\\n\t__SYS_STUBx(x64, sys##name,\t\t\t\t\\\n";
        assert_eq!(wrapper_prefix(x86).as_deref(), Some("__x64_"));
        let arm = "\tasmlinkage long __arm64_sys##name(const struct pt_regs *regs);\t\\\n";
        assert_eq!(wrapper_prefix(arm).as_deref(), Some("__arm64_"));
    }
}
