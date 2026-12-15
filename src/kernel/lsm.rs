//! The LSM hooks, as the kernel sources describe them:
//!
//! - `include/linux/lsm_hook_defs.h`: one `LSM_HOOK(ret, default, name, args...)`
//!   per hook, under the `#ifdef CONFIG_...` it needs;
//! - their documentation: kernel-doc comments on the `security_<hook>()`
//!   wrappers in `security/security.c` since v6.4, `@<hook>:` sections of one
//!   big comment in `include/linux/lsm_hooks.h` before;
//! - what BPF may do with them: the BTF ID sets of `kernel/bpf/bpf_lsm.c`.

pub use super::c::Arg;
use super::c::{Conditions, arg_list, is_ident, paren_body, split_top_level, squash};
use std::collections::{BTreeMap, HashMap};

pub const DEFS: &str = "include/linux/lsm_hook_defs.h";
pub const HOOKS_H: &str = "include/linux/lsm_hooks.h";
pub const SECURITY_C: &str = "security/security.c";
pub const BPF_LSM_C: &str = "kernel/bpf/bpf_lsm.c";

/// A hook of `lsm_hook_defs.h`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hook {
    pub name: String,
    pub ret: String,
    pub default: String,
    pub args: Vec<Arg>,
    /// The line of its `LSM_HOOK(`, 1-based.
    pub line: usize,
    /// The preprocessor conditions it is under, e.g. `CONFIG_SECURITY_NETWORK`.
    pub config: Vec<String>,
}

impl Hook {
    /// `int file_open(struct file *file)`
    pub fn prototype(&self) -> String {
        format!("{} {}({})", self.ret, self.name, arg_list(&self.args))
    }
}

/// The hooks of `lsm_hook_defs.h`, in order.
pub fn parse_defs(source: &str) -> Vec<Hook> {
    let mut hooks = Vec::new();
    let mut conditions = Conditions::default();
    let lines: Vec<&str> = source.lines().collect();
    let mut index = 0;
    while index < lines.len() {
        let line = lines[index];
        if conditions.follow(line) || !line.starts_with("LSM_HOOK(") {
            index += 1;
            continue;
        }
        let first = index;
        let mut text = String::new();
        loop {
            text.push_str(lines[index]);
            text.push('\n');
            index += 1;
            if paren_body(&text, "LSM_HOOK".len()).is_some() || index >= lines.len() {
                break;
            }
        }
        let Some(body) = paren_body(&text, "LSM_HOOK".len()) else {
            continue;
        };
        let parts: Vec<&str> = split_top_level(body);
        if parts.len() < 3 {
            continue;
        }
        let args = Arg::parse_list(&parts[3..].join(","));
        hooks.push(Hook {
            ret: squash(parts[0]),
            default: squash(parts[1]),
            name: squash(parts[2]),
            args,
            line: first + 1,
            config: conditions.current(),
        });
    }
    hooks
}

/// The documentation of a hook.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Doc {
    /// The kernel-doc one-liner.
    pub summary: Option<String>,
    /// Each `@name: text`, in order.
    pub params: Vec<(String, String)>,
    /// Paragraphs, lines kept.
    pub description: Vec<String>,
    pub returns: Option<String>,
    /// The file and line the comment starts on, 1-based.
    pub path: &'static str,
    pub line: usize,
    /// The documented function, e.g. `security_file_open`.
    pub function: Option<String>,
    /// The group of hooks, in `lsm_hooks.h`: `Security hooks for file operations`.
    pub group: Option<String>,
}

/// The kernel-doc comments of `security.c`, by the hook they document: the
/// one of the `security_<hook>()` wrapper, else the one of the function
/// calling the hook.
pub fn parse_kernel_doc(source: &str) -> HashMap<String, Doc> {
    let lines: Vec<&str> = source.lines().collect();
    let mut exact: HashMap<String, Doc> = HashMap::new();
    let mut calling: HashMap<String, Doc> = HashMap::new();
    let mut index = 0;
    while index < lines.len() {
        if lines[index].trim() != "/**" {
            index += 1;
            continue;
        }
        let start = index;
        let mut block = Vec::new();
        index += 1;
        while index < lines.len() && !lines[index].trim_start().starts_with("*/") {
            block.push(comment_text(lines[index]));
            index += 1;
        }
        let Some(doc) = parse_kernel_doc_block(&block, start + 1) else {
            continue;
        };
        // the function body: up to the closing brace at the start of a line
        let body_end = (index..lines.len())
            .find(|&i| lines[i].starts_with('}'))
            .unwrap_or(lines.len());
        let body = lines[index.min(body_end)..body_end].join("\n");
        let function = doc.function.clone().unwrap_or_default();
        for hook in called_hooks(&body) {
            calling.entry(hook).or_insert_with(|| doc.clone());
        }
        if let Some(hook) = function.strip_prefix("security_") {
            exact.insert(hook.to_owned(), doc);
        }
        index = body_end;
    }
    for (hook, doc) in calling {
        exact.entry(hook).or_insert(doc);
    }
    exact
}

/// The hooks a function body calls: `call_int_hook(file_open, ...)`.
fn called_hooks(body: &str) -> Vec<String> {
    let mut hooks = Vec::new();
    for marker in [
        "call_int_hook(",
        "call_void_hook(",
        "lsm_for_each_hook(scall, ",
    ] {
        for (i, _) in body.match_indices(marker) {
            let rest = body[i + marker.len()..].trim_start();
            let name: String = rest.chars().take_while(|&c| is_ident(c)).collect();
            if !name.is_empty() && !hooks.contains(&name) {
                hooks.push(name);
            }
        }
    }
    hooks
}

/// A line of a comment without its ` * `.
fn comment_text(line: &str) -> &str {
    let line = line.trim_start();
    let line = line.strip_prefix('*').unwrap_or(line);
    line.strip_prefix(' ').unwrap_or(line)
}

/// `security_file_open() - summary`, `@file: ...`, paragraphs, `Return: ...`.
fn parse_kernel_doc_block(block: &[&str], line: usize) -> Option<Doc> {
    let (head, rest) = block.split_first()?;
    let (function, summary) = head.split_once(" - ").unwrap_or((head, ""));
    // `security_file_open() - ...`, or without the parentheses
    let function = function.trim();
    let function = function.strip_suffix("()").unwrap_or(function);
    if function.is_empty() || !function.chars().all(is_ident) {
        return None;
    }
    let mut doc = Doc {
        summary: Some(summary.trim().to_owned()).filter(|s| !s.is_empty()),
        path: SECURITY_C,
        line,
        function: Some(function.to_owned()),
        ..Doc::default()
    };

    let mut rest = rest.iter().peekable();
    // the parameters, up to the first blank line
    while let Some(line) = rest.next_if(|line| !line.trim().is_empty()) {
        let trimmed = line.trim();
        if let Some(param) = trimmed.strip_prefix('@')
            && let Some((name, text)) = param.split_once(':')
            && name.chars().all(is_ident)
        {
            doc.params.push((name.to_owned(), text.trim().to_owned()));
        } else if let Some((_, text)) = doc.params.last_mut() {
            append_line(text, trimmed);
        }
    }

    // paragraphs, and the Return: section
    let mut paragraph = String::new();
    let mut in_return = false;
    for line in rest {
        let trimmed = line.trim_end();
        if trimmed.trim().is_empty() {
            in_return = false;
            push_paragraph(&mut doc.description, &mut paragraph);
            continue;
        }
        if let Some(text) = trimmed.strip_prefix("Return:") {
            push_paragraph(&mut doc.description, &mut paragraph);
            doc.returns = Some(text.trim().to_owned());
            in_return = true;
        } else if in_return {
            append_line(doc.returns.as_mut().expect("in Return:"), trimmed.trim());
        } else {
            if !paragraph.is_empty() {
                paragraph.push('\n');
            }
            paragraph.push_str(trimmed);
        }
    }
    push_paragraph(&mut doc.description, &mut paragraph);
    Some(doc)
}

fn append_line(text: &mut String, line: &str) {
    if !text.is_empty() {
        text.push(' ');
    }
    text.push_str(line);
}

fn push_paragraph(paragraphs: &mut Vec<String>, paragraph: &mut String) {
    if !paragraph.trim().is_empty() {
        paragraphs.push(std::mem::take(paragraph));
    }
    paragraph.clear();
}

/// The `@hook:` sections of the big comment of `lsm_hooks.h`, before v6.4.
/// `@name` starts the description of a parameter only if it names one of
/// the hook's: `the @child process.` goes on a sentence.
pub fn parse_legacy(source: &str, hooks: &[Hook]) -> HashMap<String, Doc> {
    let args: HashMap<&str, Vec<&str>> = hooks
        .iter()
        .map(|hook| {
            let names = hook.args.iter().map(|arg| arg.name.as_str()).collect();
            (hook.name.as_str(), names)
        })
        .collect();
    let mut docs = HashMap::new();
    let mut group: Option<String> = None;
    let mut current: Option<(String, Doc)> = None;
    let mut paragraph = String::new();
    // what the next lines continue: a parameter, or the return value
    #[derive(PartialEq)]
    enum Mode {
        Text,
        Param,
        Return,
    }
    let mut mode = Mode::Text;

    let finish = |current: &mut Option<(String, Doc)>,
                  paragraph: &mut String,
                  docs: &mut HashMap<String, Doc>| {
        if let Some((name, mut doc)) = current.take() {
            push_paragraph(&mut doc.description, paragraph);
            docs.insert(name, doc);
        }
    };

    for (index, line) in source.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("*/") {
            finish(&mut current, &mut paragraph, &mut docs);
            continue;
        }
        let Some(text) = trimmed.strip_prefix('*') else {
            continue;
        };
        // ` * @file_open:` (or `@mmap_addr :`) opens a hook
        if let Some(name) = text
            .strip_prefix(" @")
            .and_then(|rest| rest.trim_end().strip_suffix(':'))
            .map(str::trim_end)
            .filter(|name| name.chars().all(is_ident))
        {
            finish(&mut current, &mut paragraph, &mut docs);
            current = Some((
                name.to_owned(),
                Doc {
                    path: HOOKS_H,
                    line: index + 1,
                    group: group.clone(),
                    ..Doc::default()
                },
            ));
            mode = Mode::Text;
            continue;
        }
        // ` *\tText`, ` * \tText`, ` *   Text`
        let indented = text
            .strip_prefix(' ')
            .unwrap_or(text)
            .starts_with(char::is_whitespace);
        let content = text.trim();
        if content.is_empty() {
            if let Some((_, doc)) = &mut current {
                push_paragraph(&mut doc.description, &mut paragraph);
            }
            mode = Mode::Text;
            continue;
        }
        if !indented {
            // the text between hooks: a group title, or notes
            finish(&mut current, &mut paragraph, &mut docs);
            if let Some(title) = content.strip_prefix("Security hooks for ") {
                group = Some(format!(
                    "Security hooks for {}",
                    title.trim_end_matches(['.', ':'])
                ));
            }
            continue;
        }
        let Some((hook, doc)) = &mut current else {
            continue;
        };
        let sentence_ended =
            mode != Mode::Text || paragraph.is_empty() || paragraph.ends_with(['.', ':']);
        let param = content.strip_prefix('@').and_then(|rest| {
            let name: String = rest.chars().take_while(|&c| is_ident(c)).collect();
            let after = &rest[name.len()..];
            let is_arg = args
                .get(hook.as_str())
                .is_none_or(|names| names.contains(&name.as_str()));
            (!name.is_empty() && after.starts_with(' ') && is_arg && sentence_ended)
                .then(|| (name, after.trim().to_owned()))
        });
        if let Some(param) = param {
            doc.params.push(param);
            mode = Mode::Param;
        } else if content.starts_with("Return") {
            doc.returns = Some(content.to_owned());
            mode = Mode::Return;
        } else {
            // a new sentence after a parameter or the return value: the
            // description goes on
            let previous = match mode {
                Mode::Param => doc.params.last().map(|(_, text)| text.as_str()),
                Mode::Return => doc.returns.as_deref(),
                Mode::Text => None,
            };
            if previous.is_some_and(|text| text.ends_with('.'))
                && content.starts_with(|c: char| c.is_ascii_uppercase())
            {
                mode = Mode::Text;
            }
            match mode {
                Mode::Param => {
                    append_line(&mut doc.params.last_mut().expect("in a param").1, content)
                }
                Mode::Return => append_line(doc.returns.as_mut().expect("in Return"), content),
                Mode::Text => {
                    if !paragraph.is_empty() {
                        paragraph.push('\n');
                    }
                    paragraph.push_str(content);
                }
            }
        }
    }
    finish(&mut current, &mut paragraph, &mut docs);
    docs
}

/// What BPF may do with the hooks, from `bpf_lsm.c`: its BTF ID sets.
#[derive(Debug, Clone, Default)]
pub struct BpfLsm {
    /// Set name to the hooks in it.
    pub sets: BTreeMap<String, Vec<String>>,
    /// Whether the verifier enforces the return values (since v6.12).
    pub retval_range: bool,
}

impl BpfLsm {
    pub fn parse(source: &str) -> Self {
        let mut sets: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut current: Option<String> = None;
        for line in source.lines() {
            let line = line.trim();
            if let Some(name) = line
                .strip_prefix("BTF_SET_START(")
                .and_then(|rest| rest.strip_suffix(')'))
            {
                current = Some(name.to_owned());
                sets.entry(name.to_owned()).or_default();
            } else if line.starts_with("BTF_SET_END(") {
                current = None;
            } else if let Some(set) = &current
                && let Some(hook) = line
                    .strip_prefix("BTF_ID(func, bpf_lsm_")
                    .and_then(|rest| rest.strip_suffix(')'))
            {
                sets.get_mut(set).expect("opened").push(hook.to_owned());
            }
        }
        Self {
            sets,
            retval_range: source.contains("bpf_lsm_get_retval_range"),
        }
    }

    /// `Some(is in set)`, `None` if the set does not exist at this ref.
    pub fn in_set(&self, set: &str, hook: &str) -> Option<bool> {
        self.sets
            .get(set)
            .map(|hooks| hooks.iter().any(|h| h == hook))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFS_SRC: &str = "\
/*
 *\tLSM_HOOK(<return_type>, <default_value>, <hook_name>, args...)
 */
LSM_HOOK(int, 0, binder_set_context_mgr, const struct cred *mgr)
LSM_HOOK(int, 0, capget, const struct task_struct *target, kernel_cap_t *effective,
\t kernel_cap_t *inheritable, kernel_cap_t *permitted)
#ifdef CONFIG_SECURITY_PATH
LSM_HOOK(int, 0, path_unlink, const struct path *dir, struct dentry *dentry)
#endif /* CONFIG_SECURITY_PATH */
#if defined(CONFIG_SECURITY) && defined(CONFIG_WATCH_QUEUE)
LSM_HOOK(int, 0, post_notification, const struct cred *w_cred,
\t const struct cred *cred, struct watch_notification *n)
#else
LSM_HOOK(void, LSM_RET_VOID, nothing, void)
#endif
LSM_HOOK(int, -EOPNOTSUPP, inode_getsecurity, struct mnt_idmap *idmap,
\t struct inode *inode, const char *name, void **buffer, bool alloc)
";

    #[test]
    fn defs() {
        let hooks = parse_defs(DEFS_SRC);
        let names: Vec<_> = hooks.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "binder_set_context_mgr",
                "capget",
                "path_unlink",
                "post_notification",
                "nothing",
                "inode_getsecurity"
            ]
        );
        assert_eq!(hooks[0].line, 4);
        assert_eq!(
            hooks[1].prototype(),
            "int capget(const struct task_struct *target, kernel_cap_t *effective, \
             kernel_cap_t *inheritable, kernel_cap_t *permitted)"
        );
        assert_eq!(hooks[2].config, ["CONFIG_SECURITY_PATH"]);
        assert_eq!(hooks[3].config, ["CONFIG_SECURITY && CONFIG_WATCH_QUEUE"]);
        assert_eq!(
            hooks[4].config,
            ["!(CONFIG_SECURITY && CONFIG_WATCH_QUEUE)"]
        );
        assert_eq!(hooks[4].prototype(), "void nothing(void)");
        assert!(hooks[5].config.is_empty());
        assert_eq!(hooks[5].default, "-EOPNOTSUPP");
        assert_eq!(hooks[5].args[3].declaration(), "void **buffer");
        assert_eq!(
            super::super::c::named_types(&hooks[1].args),
            ["struct task_struct", "kernel_cap_t"]
        );
    }

    const SECURITY_SRC: &str = "\
/**
 * security_file_open() - Save open() time state for late use by the LSM
 * @file:
 *
 * Save open-time permission checking state for later use upon file_permission,
 * and recheck access if anything has changed since inode_permission.
 *
 * We can check if a file is opened for execution.
 *
 * Return: Returns 0 if permission is granted.
 */
int security_file_open(struct file *file)
{
\treturn call_int_hook(file_open, file);
}

/**
 * security_sb_mount() - Check permission for mounting a filesystem
 * @dev_name: filesystem backing device
 * @flags: mount flags, a
 *         long description
 *
 * Check permission.
 *
 * Return: Returns 0 if
 *         permission is granted.
 */
int security_sb_mount(const char *dev_name, unsigned long flags)
{
\treturn call_int_hook(sb_mount, dev_name, flags);
}

/**
 * security_path_link - Check if creating a hard link is allowed
 */
int security_path_link(void)
{
\treturn call_int_hook(path_link);
}

/**
 * security_inode_create_wrapper() - Wraps
 */
int security_inode_create_wrapper(void)
{
\treturn call_int_hook(inode_create);
}
";

    #[test]
    fn kernel_doc() {
        let docs = parse_kernel_doc(SECURITY_SRC);
        let doc = &docs["file_open"];
        assert_eq!(
            doc.summary.as_deref(),
            Some("Save open() time state for late use by the LSM")
        );
        assert_eq!(doc.params, [("file".to_owned(), String::new())]);
        assert_eq!(doc.description.len(), 2);
        assert!(doc.description[0].ends_with("since inode_permission."));
        assert_eq!(
            doc.returns.as_deref(),
            Some("Returns 0 if permission is granted.")
        );
        assert_eq!(doc.line, 1);

        let doc = &docs["sb_mount"];
        assert_eq!(doc.params[1].1, "mount flags, a long description");
        assert_eq!(
            doc.returns.as_deref(),
            Some("Returns 0 if permission is granted.")
        );
        assert_eq!(
            docs["path_link"].summary.as_deref(),
            Some("Check if creating a hard link is allowed")
        );
        // documented on the function that calls it
        assert_eq!(
            docs["inode_create"].function.as_deref(),
            Some("security_inode_create_wrapper")
        );
    }

    const LEGACY_SRC: &str = "\
/**
 * union security_list_options - Linux Security Module hook function list
 *
 * Security hooks for file operations
 *
 * @file_lock:
 *\tCheck permission before performing file locking operations.
 *\tNote the hook mediates both flock and fcntl style locks.
 *\t@file contains the file structure.
 *\t@cmd contains the posix-translated lock operation to perform
 *\t(e.g. F_RDLCK, F_WRLCK).
 *\tReturn 0 if permission is granted.
 * @file_open:
 * \tSave open-time permission checking state.
 * @ptrace_access_check :
 *\tCheck permission before allowing the current process to trace the
 *\t@child process.
 *\t@child contains the task_struct structure for the target process.
 *
 * Security hooks for task operations.
 *
 * @task_alloc:
 *\t@task task being allocated.
 *\tHandle allocation of task-related resources.
 */
";

    #[test]
    fn legacy() {
        let docs = parse_legacy(LEGACY_SRC, &[]);
        let doc = &docs["file_lock"];
        assert_eq!(doc.description.len(), 1);
        assert!(doc.description[0].starts_with("Check permission"));
        assert_eq!(doc.params.len(), 2);
        assert_eq!(
            doc.params[1].1,
            "contains the posix-translated lock operation to perform (e.g. F_RDLCK, F_WRLCK)."
        );
        assert_eq!(
            doc.returns.as_deref(),
            Some("Return 0 if permission is granted.")
        );
        assert_eq!(
            doc.group.as_deref(),
            Some("Security hooks for file operations")
        );
        assert_eq!(
            docs["file_open"].description,
            ["Save open-time permission checking state."]
        );
        let doc = &docs["ptrace_access_check"];
        assert!(doc.description[0].ends_with("trace the\n@child process."));
        assert_eq!(doc.params[0].0, "child");
        assert_eq!(
            docs["task_alloc"].group.as_deref(),
            Some("Security hooks for task operations")
        );
        assert_eq!(docs["task_alloc"].params[0].1, "task being allocated.");
        assert_eq!(
            docs["task_alloc"].description,
            ["Handle allocation of task-related resources."]
        );
    }

    #[test]
    fn bpf_sets() {
        let bpf = BpfLsm::parse(
            "BTF_SET_START(sleepable_lsm_hooks)\nBTF_ID(func, bpf_lsm_bpf)\n#ifdef X\n\
             BTF_ID(func, bpf_lsm_file_open)\n#endif\nBTF_SET_END(sleepable_lsm_hooks)\n",
        );
        assert_eq!(bpf.in_set("sleepable_lsm_hooks", "file_open"), Some(true));
        assert_eq!(bpf.in_set("sleepable_lsm_hooks", "task_free"), Some(false));
        assert_eq!(bpf.in_set("bool_lsm_hooks", "task_free"), None);
    }
}
