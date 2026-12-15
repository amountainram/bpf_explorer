//! The tracepoints of the trace headers, as `include/linux/tracepoint.h`
//! declares them:
//!
//! - events, in tracefs too: `TRACE_EVENT*(name, TP_PROTO(...), ...)`, and
//!   `DEFINE_EVENT*(class, name, TP_PROTO(...), ...)` of a
//!   `DECLARE_EVENT_CLASS(class, ...)`;
//! - bare tracepoints, only for BPF and modules: `DECLARE_TRACE*(name, ...)`,
//!   which since v6.15 append `_tp` to the name: the suffix is read from the
//!   `tracepoint.h` of the ref;
//! - the `*_SYSCALL` ones are faultable: sleepable programs may attach.
//!
//! Subsystems wrap these macros in their own (`#define DEFINE_XFS_EVENT(name)
//! DEFINE_EVENT(...)`): their invocations are expanded, `##` included.

use super::c::{Arg, Conditions, comment_above, is_ident, paren_body, split_top_level, squash};
use std::collections::HashMap;

pub const TRACEPOINT_H: &str = "include/linux/tracepoint.h";

/// How deep wrapper macros are expanded.
const MAX_EXPANSION: usize = 4;

/// A tracepoint of a trace header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tracepoint {
    /// As BPF names it: `btf_trace_<name>`, `tp_btf/<name>`.
    pub name: String,
    /// The macro declaring it: `TRACE_EVENT`, `DEFINE_EVENT`, `DECLARE_TRACE`...
    pub kind: String,
    /// In tracefs, as `<system>/<name>`.
    pub event: bool,
    /// Faultable: declared by a `*_SYSCALL` macro.
    pub faultable: bool,
    /// `TRACE_SYSTEM`, the tracefs directory of events.
    pub system: Option<String>,
    /// The event class of a `DEFINE_EVENT`.
    pub class: Option<String>,
    pub args: Vec<Arg>,
    pub path: String,
    /// 1-based.
    pub line: usize,
    pub config: Vec<String>,
    /// The comment right above it, else above its class.
    pub comment: Option<String>,
    /// `TP_STRUCT__entry(...)`: the event record, its or its class's.
    pub entry: Option<String>,
    /// `TP_printk(...)`: the event's format, its or its class's.
    pub print: Option<String>,
}

/// The name suffix of each `DECLARE_TRACE*` macro, from `tracepoint.h`:
/// `DECLARE_TRACE` -> `_tp` when it expands to `name##_tp`.
pub fn declare_suffixes(tracepoint_h: &str) -> HashMap<String, String> {
    let mut suffixes = HashMap::new();
    for define in defines(tracepoint_h) {
        if !define.name.starts_with("DECLARE_TRACE") {
            continue;
        }
        let Some(first) = define.params.first() else {
            continue;
        };
        let pasted = format!("{first}##");
        if let Some(at) = define.body.find(&pasted) {
            let suffix: String = define.body[at + pasted.len()..]
                .trim_start()
                .chars()
                .take_while(|&c| is_ident(c))
                .collect();
            if !suffix.is_empty() {
                suffixes.insert(define.name.clone(), suffix);
            }
        }
    }
    suffixes
}

/// Whether `source` may declare tracepoints: worth parsing.
pub fn is_trace_header(source: &str) -> bool {
    source.contains("TRACE_SYSTEM")
        || source
            .lines()
            .any(|line| line.trim_start().starts_with("DECLARE_TRACE"))
}

/// A `#define NAME(params) body`, continuation lines joined.
#[derive(Debug, Clone)]
struct Define {
    name: String,
    params: Vec<String>,
    body: String,
    /// The lines it spans, 0-based, the last excluded.
    lines: std::ops::Range<usize>,
}

/// The function-like macros of `source`.
fn defines(source: &str) -> Vec<Define> {
    let lines: Vec<&str> = source.lines().collect();
    let mut found = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        let start = index;
        let trimmed = lines[index].trim_start();
        let Some(rest) = trimmed
            .strip_prefix('#')
            .map(str::trim_start)
            .and_then(|rest| rest.strip_prefix("define"))
            .filter(|rest| rest.starts_with(char::is_whitespace))
        else {
            index += 1;
            continue;
        };
        let mut text = rest.trim_start().to_owned();
        while text.ends_with('\\') && index + 1 < lines.len() {
            text.pop();
            index += 1;
            text.push('\n');
            text.push_str(lines[index]);
        }
        index += 1;
        let name: String = text.chars().take_while(|&c| is_ident(c)).collect();
        if !text[name.len()..].starts_with('(') {
            continue;
        }
        let Some(params) = paren_body(&text, name.len()) else {
            continue;
        };
        let body = text[name.len() + params.len() + 2..].to_owned();
        found.push(Define {
            params: split_top_level(params)
                .into_iter()
                .map(|p| p.trim().trim_end_matches("...").to_owned())
                .collect(),
            name,
            body,
            lines: start..index,
        });
    }
    found
}

/// Resolves an `#include` of a header: the path and text of the file
/// `(including path, included name)` names, among those read.
pub type Include<'a> = dyn Fn(&str, &str) -> Option<(String, String)> + 'a;

/// How deep `#include` snippets are read.
const MAX_INCLUDE_DEPTH: usize = 3;

/// What a header and the snippets it includes share.
#[derive(Default)]
struct State {
    classes: HashMap<String, Class>,
    found: Vec<Tracepoint>,
    conditions: Conditions,
    system: Option<String>,
}

/// Whether `source` is a snippet: tracepoint macros for the trace header
/// including it (`rv_trace.h` includes `monitors/*/<name>_trace.h`), with no
/// `TRACE_SYSTEM` of its own.
pub fn is_snippet(source: &str) -> bool {
    !is_trace_header(source)
        && source.lines().any(|line| {
            let name: String = line.chars().take_while(|&c| is_ident(c)).collect();
            kind_of(&name).is_some() && line[name.len()..].trim_start().starts_with('(')
        })
}

/// The tracepoints of the header at `path`, and of the snippets it
/// includes, which `include` finds.
pub fn parse_header(
    source: &str,
    path: &str,
    suffixes: &HashMap<String, String>,
    include: &Include,
) -> Vec<Tracepoint> {
    let mut state = State::default();
    parse_into(
        &mut state,
        source,
        path,
        suffixes,
        include,
        &HashMap::new(),
        0,
    );

    // DEFINE_EVENTs take what they lack from their class
    let State {
        classes, mut found, ..
    } = state;
    for tp in &mut found {
        let Some(class) = tp.class.as_ref().and_then(|c| classes.get(c)) else {
            continue;
        };
        if tp.args.is_empty() {
            tp.args = class.args.clone();
        }
        tp.entry = tp.entry.take().or_else(|| class.entry.clone());
        tp.print = tp.print.take().or_else(|| class.print.clone());
        tp.comment = tp.comment.take().or_else(|| class.comment.clone());
    }
    found
}

/// The wrappers of tracepoint macros `source` defines, by name, with those
/// `inherited` from the including header. A macro the header defines is a
/// wrapper whatever its name, as for the preprocessor: ext4's
/// `DEFINE_EVENT_CLASS_DENTRY(create)` expands to a `DEFINE_EVENT`.
fn wrappers_of(
    all_defines: &[Define],
    inherited: &HashMap<String, Define>,
) -> HashMap<String, Define> {
    let mut all = inherited.clone();
    for _ in 0..=MAX_EXPANSION {
        let more: Vec<Define> = all_defines
            .iter()
            .filter(|d| !all.contains_key(&d.name))
            .filter(|d| {
                macro_calls(&d.body)
                    .iter()
                    .any(|(n, _)| n != &d.name && (kind_of(n).is_some() || all.contains_key(n)))
            })
            .cloned()
            .collect();
        if more.is_empty() {
            break;
        }
        for d in more {
            all.insert(d.name.clone(), d);
        }
    }
    all
}

fn parse_into(
    state: &mut State,
    source: &str,
    path: &str,
    suffixes: &HashMap<String, String>,
    include: &Include,
    inherited: &HashMap<String, Define>,
    depth: usize,
) {
    let lines: Vec<&str> = source.lines().collect();
    let all_defines = defines(source);
    let wrappers = wrappers_of(&all_defines, inherited);
    let define_lines: Vec<std::ops::Range<usize>> =
        all_defines.iter().map(|d| d.lines.clone()).collect();

    let mut index = 0;
    while index < lines.len() {
        if define_lines.iter().any(|range| range.contains(&index)) {
            index += 1;
            continue;
        }
        let line = lines[index];
        if let Some(directive) = line.trim_start().strip_prefix('#').map(str::trim_start) {
            if let Some(rest) = directive.strip_prefix("define")
                && let Some(value) = rest.trim().strip_prefix("TRACE_SYSTEM")
                && value.starts_with(char::is_whitespace)
            {
                state.system = Some(value.trim().to_owned());
            }
            if let Some(name) = directive.strip_prefix("include").map(str::trim)
                && depth < MAX_INCLUDE_DEPTH
                && let Some(name) = name
                    .strip_prefix('<')
                    .and_then(|n| n.split('>').next())
                    .or_else(|| name.strip_prefix('"').and_then(|n| n.split('"').next()))
                && let Some((snippet_path, text)) = include(path, name)
                && is_snippet(&text)
            {
                parse_into(
                    state,
                    &text,
                    &snippet_path,
                    suffixes,
                    include,
                    &wrappers,
                    depth + 1,
                );
            }
            state.conditions.follow(line);
            index += 1;
            continue;
        }
        let trimmed = line.trim_start();
        let name: String = trimmed.chars().take_while(|&c| is_ident(c)).collect();
        let is_macro = kind_of(&name).is_some() || wrappers.contains_key(&name);
        if name.is_empty() || !is_macro || !trimmed[name.len()..].trim_start().starts_with('(') {
            index += 1;
            continue;
        }
        // the invocation, over as many lines as its parentheses
        let first = index;
        let mut text = String::new();
        let body = loop {
            text.push_str(lines[index]);
            text.push('\n');
            index += 1;
            let open = text.find('(').expect("checked");
            if let Some(body) = paren_body(&text, open) {
                break Some(body.to_owned());
            }
            if index >= lines.len() || index - first > 400 {
                break None;
            }
        };
        let Some(body) = body else {
            continue;
        };
        let context = Context {
            path,
            line: first + 1,
            // the kernel configuration, not the include guards
            config: state
                .conditions
                .current()
                .into_iter()
                .filter(|c| c.contains("CONFIG_"))
                .collect(),
            system: state.system.clone(),
            comment: comment_above(&lines, first),
            suffixes,
        };
        expand(
            &name,
            &body,
            &wrappers,
            &context,
            0,
            &mut state.classes,
            &mut state.found,
        );
    }
}

/// Where an invocation is.
struct Context<'a> {
    path: &'a str,
    line: usize,
    config: Vec<String>,
    system: Option<String>,
    comment: Option<String>,
    suffixes: &'a HashMap<String, String>,
}

#[derive(Debug, Clone)]
struct Class {
    args: Vec<Arg>,
    entry: Option<String>,
    print: Option<String>,
    comment: Option<String>,
}

/// What a tracepoint macro declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `TRACE_EVENT*`: an event, its name first.
    Event,
    /// `DEFINE_EVENT*`: an event of a class, the class first, then its name.
    ClassEvent,
    /// `DECLARE_EVENT_CLASS`: no tracepoint, a template.
    Class,
    /// `DECLARE_TRACE*`: a bare tracepoint.
    Bare,
}

fn kind_of(name: &str) -> Option<Kind> {
    if name.ends_with("_NOP") {
        // declares nothing
        return None;
    }
    if name == "DECLARE_EVENT_CLASS" {
        Some(Kind::Class)
    } else if name == "TRACE_EVENT" || name.starts_with("TRACE_EVENT_") {
        // TRACE_EVENT_FLAGS and TRACE_EVENT_PERF_PERM only flag an event
        (!matches!(name, "TRACE_EVENT_FLAGS" | "TRACE_EVENT_PERF_PERM")).then_some(Kind::Event)
    } else if name == "DEFINE_EVENT" || name.starts_with("DEFINE_EVENT_") {
        Some(Kind::ClassEvent)
    } else if name == "DECLARE_TRACE" || name.starts_with("DECLARE_TRACE_") {
        Some(Kind::Bare)
    } else {
        None
    }
}

/// The `NAME(...)` calls in `text`, outermost only: name and body.
fn macro_calls(text: &str) -> Vec<(String, String)> {
    let mut calls = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if is_ident(c) && (i == 0 || !is_ident(bytes[i - 1] as char)) {
            let name: String = text[i..].chars().take_while(|&c| is_ident(c)).collect();
            let after = i + name.len();
            let open = text[after..]
                .find(|c: char| !c.is_whitespace())
                .map(|offset| after + offset)
                .filter(|&open| bytes[open] == b'(');
            if let Some(open) = open
                && let Some(body) = paren_body(text, open)
            {
                calls.push((name, body.to_owned()));
                i = open + body.len() + 2;
                continue;
            }
            i = after;
            continue;
        }
        i += 1;
    }
    calls
}

/// Declares what the invocation `name(body)` declares, expanding wrappers.
fn expand(
    name: &str,
    body: &str,
    wrappers: &HashMap<String, Define>,
    context: &Context,
    depth: usize,
    classes: &mut HashMap<String, Class>,
    found: &mut Vec<Tracepoint>,
) {
    let Some(wrapper) = wrappers.get(name) else {
        if let Some(kind) = kind_of(name) {
            declare(name, kind, body, context, classes, found);
        }
        return;
    };
    if depth >= MAX_EXPANSION {
        return;
    }
    let args: Vec<&str> = split_top_level(body).into_iter().map(str::trim).collect();
    let expanded = substitute(&wrapper.body, &wrapper.params, &args);
    for (inner, inner_body) in macro_calls(&expanded) {
        if inner == name {
            continue;
        }
        expand(
            &inner,
            &inner_body,
            wrappers,
            context,
            depth + 1,
            classes,
            found,
        );
    }
}

/// `body` with each parameter replaced by its argument, `##` pasted.
fn substitute(body: &str, params: &[String], args: &[&str]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < body.len() {
        let c = body[i..].chars().next().expect("in bounds");
        if is_ident(c) && (i == 0 || !body[..i].ends_with(is_ident)) {
            let word: String = body[i..].chars().take_while(|&c| is_ident(c)).collect();
            match params.iter().position(|p| *p == word) {
                Some(at) => out.push_str(args.get(at).copied().unwrap_or("")),
                None if word == "__VA_ARGS__" => out.push_str(
                    &args
                        .get(params.len().saturating_sub(1)..)
                        .unwrap_or(&[])
                        .join(", "),
                ),
                None => out.push_str(&word),
            }
            i += word.len();
        } else {
            out.push(c);
            i += c.len_utf8();
        }
    }
    // `a ## b` pastes
    let mut pasted = String::new();
    let mut rest = out.as_str();
    while let Some(at) = rest.find("##") {
        pasted.push_str(rest[..at].trim_end());
        rest = rest[at + 2..].trim_start();
    }
    pasted.push_str(rest);
    pasted
}

/// The argument of `args` that is the call `marker(...)`, its body.
fn find_part(args: &[&str], marker: &str) -> Option<String> {
    args.iter().find_map(|arg| {
        let arg = arg.trim();
        let rest = arg.strip_prefix(marker)?.trim_start();
        rest.starts_with('(')
            .then(|| paren_body(arg, arg.len() - rest.len()).map(dedent))
            .flatten()
    })
}

/// Lines without their common indentation, trimmed.
fn dedent(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let indent = lines
        .iter()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.len() - line.trim_start().len())
        .min()
        .unwrap_or(0);
    let mut out: Vec<String> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if i == 0 {
            out.push(line.trim().to_owned());
        } else {
            out.push(
                line.get(indent..)
                    .unwrap_or(line.trim_start())
                    .trim_end()
                    .to_owned(),
            );
        }
    }
    out.join("\n").trim().to_owned()
}

fn declare(
    macro_name: &str,
    kind: Kind,
    body: &str,
    context: &Context,
    classes: &mut HashMap<String, Class>,
    found: &mut Vec<Tracepoint>,
) {
    let args: Vec<&str> = split_top_level(body);
    let proto = find_part(&args, "TP_PROTO")
        .or_else(|| find_part(&args, "PARAMS"))
        .map(|proto| Arg::parse_list(&squash(&proto)))
        .unwrap_or_default();
    let entry = find_part(&args, "TP_STRUCT__entry");
    let print = find_part(&args, "TP_printk");
    let ident = |at: usize| {
        args.get(at)
            .map(|arg| squash(arg))
            .filter(|name| !name.is_empty() && name.chars().all(is_ident))
    };
    match kind {
        Kind::Class => {
            if let Some(name) = ident(0) {
                classes.insert(
                    name,
                    Class {
                        args: proto,
                        entry,
                        print,
                        comment: context.comment.clone(),
                    },
                );
            }
        }
        Kind::Event | Kind::ClassEvent | Kind::Bare => {
            let (class, name) = match kind {
                Kind::ClassEvent => (ident(0), ident(1)),
                _ => (None, ident(0)),
            };
            let Some(mut name) = name else {
                return;
            };
            if let Some(suffix) = context.suffixes.get(macro_name) {
                name.push_str(suffix);
            }
            found.push(Tracepoint {
                name,
                kind: macro_name.to_owned(),
                event: kind != Kind::Bare,
                faultable: macro_name.ends_with("_SYSCALL"),
                system: context.system.clone(),
                class,
                args: proto,
                path: context.path.to_owned(),
                line: context.line,
                config: context.config.clone(),
                comment: context.comment.clone(),
                entry,
                print,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRACEPOINT_H_SRC: &str = "\
#define DECLARE_TRACE(name, proto, args)\t\t\t\t\\
\t__DECLARE_TRACE(name##_tp, PARAMS(proto), PARAMS(args),\t\t\\
\t\t\tcpu_online(raw_smp_processor_id()))
#define DECLARE_TRACE_EVENT(name, proto, args)\t\\
\t__DECLARE_TRACE(name, PARAMS(proto), PARAMS(args))
#define DECLARE_TRACE_SYSCALL(name, proto, args)\t\\
\t__DECLARE_TRACE_SYSCALL(name##_tp, PARAMS(proto), PARAMS(args))
";

    const HEADER: &str = "\
#undef TRACE_SYSTEM
#define TRACE_SYSTEM sched

#if !defined(_TRACE_SCHED_H) || defined(TRACE_HEADER_MULTI_READ)
#define _TRACE_SCHED_H

/*
 * Tracepoint for task switches:
 */
TRACE_EVENT(sched_switch,

\tTP_PROTO(bool preempt,
\t\t struct task_struct *prev,
\t\t struct task_struct *next),

\tTP_ARGS(preempt, prev, next),

\tTP_STRUCT__entry(
\t\t__array(\tchar,\tprev_comm,\tTASK_COMM_LEN\t)
\t\t__field(\tpid_t,\tprev_pid\t\t\t)
\t),

\tTP_fast_assign(
\t\t__entry->prev_pid = prev->pid;
\t),

\tTP_printk(\"prev_comm=%s (x, prev_pid=%d\", __entry->prev_comm, __entry->prev_pid)
);

/* Wakeups */
DECLARE_EVENT_CLASS(sched_wakeup_template,
\tTP_PROTO(struct task_struct *p),
\tTP_ARGS(p),
\tTP_STRUCT__entry(__field(pid_t, pid)),
\tTP_fast_assign(__entry->pid = p->pid;),
\tTP_printk(\"pid=%d\", __entry->pid)
);

DEFINE_EVENT(sched_wakeup_template, sched_waking,
\t     TP_PROTO(struct task_struct *p),
\t     TP_ARGS(p));

#define DEFINE_WAKE_EVENT(name)\t\t\t\t\t\\
DEFINE_EVENT(sched_wakeup_template, sched_##name,\t\t\\
\tTP_PROTO(struct task_struct *p),\t\t\t\\
\tTP_ARGS(p))
DEFINE_WAKE_EVENT(wakeup);
DEFINE_WAKE_EVENT(wakeup_new);

#define DEFINE_EVENT_CLASS_WAKE(__type)\t\t\t\t\\
DEFINE_EVENT(sched_wakeup_template, sched_x_##__type,\t\t\\
\tTP_PROTO(struct task_struct *p),\t\t\t\\
\tTP_ARGS(p)\t\t\t\t\t\\
)
DEFINE_EVENT_CLASS_WAKE(create);

#ifdef CONFIG_SMP
DECLARE_TRACE(pelt_cfs,
\tTP_PROTO(struct cfs_rq *cfs_rq),
\tTP_ARGS(cfs_rq));
#endif

DECLARE_TRACE_SYSCALL(sys_enter,
\tTP_PROTO(struct pt_regs *regs, long id),
\tTP_ARGS(regs, id));

TRACE_EVENT_NOP(gone, TP_PROTO(int x), TP_ARGS(x), , , );
TRACE_EVENT_FLAGS(sched_switch, TRACE_EVENT_FL_CAP_ANY)
#endif /* _TRACE_SCHED_H */
";

    #[test]
    fn suffixes() {
        let suffixes = declare_suffixes(TRACEPOINT_H_SRC);
        assert_eq!(
            suffixes.get("DECLARE_TRACE").map(String::as_str),
            Some("_tp")
        );
        assert_eq!(
            suffixes.get("DECLARE_TRACE_SYSCALL").map(String::as_str),
            Some("_tp")
        );
        assert_eq!(suffixes.get("DECLARE_TRACE_EVENT"), None);
    }

    #[test]
    fn header() {
        let suffixes = declare_suffixes(TRACEPOINT_H_SRC);
        let tps = parse_header(
            HEADER,
            "include/trace/events/sched.h",
            &suffixes,
            &|_, _| None,
        );
        let names: Vec<_> = tps.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "sched_switch",
                "sched_waking",
                "sched_wakeup",
                "sched_wakeup_new",
                "sched_x_create",
                "pelt_cfs_tp",
                "sys_enter_tp"
            ]
        );

        let switch = &tps[0];
        assert_eq!(switch.system.as_deref(), Some("sched"));
        assert_eq!(switch.line, 10);
        assert!(switch.event && !switch.faultable);
        assert_eq!(
            switch.comment.as_deref(),
            Some("Tracepoint for task switches:")
        );
        assert_eq!(switch.args.len(), 3);
        assert_eq!(switch.args[1].declaration(), "struct task_struct *prev");
        assert!(
            switch
                .entry
                .as_deref()
                .unwrap()
                .starts_with("__array(\tchar,")
        );
        assert_eq!(
            switch.print.as_deref(),
            Some("\"prev_comm=%s (x, prev_pid=%d\", __entry->prev_comm, __entry->prev_pid")
        );

        let wakeup = &tps[2];
        assert_eq!(wakeup.class.as_deref(), Some("sched_wakeup_template"));
        assert_eq!(wakeup.kind, "DEFINE_EVENT");
        assert_eq!(wakeup.comment.as_deref(), Some("Wakeups"));
        assert_eq!(wakeup.print.as_deref(), Some("\"pid=%d\", __entry->pid"));
        assert_eq!(wakeup.args[0].declaration(), "struct task_struct *p");

        let pelt = &tps[5];
        assert!(!pelt.event);
        assert_eq!(pelt.config, ["CONFIG_SMP"]);
        assert!(tps[6].faultable);
    }

    #[test]
    fn snippets() {
        let header = "#define TRACE_SYSTEM rv\n\
DECLARE_EVENT_CLASS(error_da_monitor_id,\n\tTP_PROTO(int id, char *state),\n\tTP_ARGS(id, state),\n\
\tTP_STRUCT__entry(__field(int, id)),\n\tTP_fast_assign(),\n\tTP_printk(\"%d\", __entry->id)\n);\n\
#include <monitors/nomiss/nomiss_trace.h>\n#include <linux/tracepoint.h>\n";
        let snippet = "#ifdef CONFIG_RV_MON_NOMISS\n\
DEFINE_EVENT(error_da_monitor_id, error_nomiss,\n\tTP_PROTO(int id, char *state),\n\tTP_ARGS(id, state));\n#endif\n";
        assert!(is_snippet(snippet) && !is_snippet(header));
        let include = |from: &str, name: &str| {
            assert_eq!(from, "kernel/trace/rv/rv_trace.h");
            (name == "monitors/nomiss/nomiss_trace.h").then(|| {
                (
                    "kernel/trace/rv/monitors/nomiss/nomiss_trace.h".to_owned(),
                    snippet.to_owned(),
                )
            })
        };
        let tps = parse_header(
            header,
            "kernel/trace/rv/rv_trace.h",
            &HashMap::new(),
            &include,
        );
        assert_eq!(tps.len(), 1);
        assert_eq!(tps[0].name, "error_nomiss");
        assert_eq!(tps[0].system.as_deref(), Some("rv"));
        assert_eq!(
            tps[0].path,
            "kernel/trace/rv/monitors/nomiss/nomiss_trace.h"
        );
        assert_eq!(tps[0].line, 2);
        assert_eq!(tps[0].config, ["CONFIG_RV_MON_NOMISS"]);
        assert_eq!(tps[0].print.as_deref(), Some("\"%d\", __entry->id"));
    }

    #[test]
    fn substitution() {
        assert_eq!(
            substitute(
                "DEFINE_EVENT(c, xfs_##name, TP_PROTO(T *name))",
                &["name".to_owned()],
                &["log"]
            ),
            "DEFINE_EVENT(c, xfs_log, TP_PROTO(T *log))"
        );
    }
}
