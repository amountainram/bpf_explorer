//! The kernel structs BPF can implement (`BPF_PROG_TYPE_STRUCT_OPS`): where
//! they are registered, and their members, the ops a program fills in.

use super::c::{self, Arg, is_ident};

/// Before v6.9, the struct_ops types are listed in this header, one
/// `BPF_STRUCT_OPS_TYPE(tcp_congestion_ops)` each.
pub const TYPES_H: &str = "kernel/bpf/bpf_struct_ops_types.h";

/// Files registering struct_ops that GitHub code search does not index (it
/// skips large files): read at the ref, besides those it finds.
pub const KNOWN_FILES: [&str; 3] = [
    "kernel/sched/ext.c",
    // since v7.1
    "kernel/sched/ext/ext.c",
    "net/ipv4/bpf_tcp_ca.c",
];

/// A struct_ops type registered in a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    /// `tcp_congestion_ops`: the struct, without `struct`.
    pub ty: String,
    /// `bpf_tcp_congestion_ops`: its `struct bpf_struct_ops`.
    pub var: String,
    pub line: usize,
}

/// The `register_bpf_struct_ops(&var, type)` of a file (since v6.9).
pub fn registrations(source: &str) -> Vec<Registration> {
    let mask = c::code_mask(source);
    let line_starts: Vec<usize> = std::iter::once(0)
        .chain(source.match_indices('\n').map(|(i, _)| i + 1))
        .collect();
    let mut found: Vec<Registration> = Vec::new();
    for (at, word) in source.match_indices("register_bpf_struct_ops(") {
        if !mask[at] || at > 0 && is_ident(source[..at].chars().next_back().unwrap_or(' ')) {
            continue;
        }
        let Some(args) = c::paren_body(source, at + word.len() - 1) else {
            continue;
        };
        let args: Vec<String> = c::split_top_level(args)
            .into_iter()
            .map(c::squash)
            .collect();
        let [var, ty] = args.as_slice() else {
            continue;
        };
        let Some(var) = var.strip_prefix('&') else {
            continue;
        };
        if !ty.chars().all(is_ident) || found.iter().any(|r| r.ty == *ty) {
            continue;
        }
        found.push(Registration {
            ty: ty.clone(),
            var: var.to_owned(),
            line: line_starts.partition_point(|&start| start <= at),
        });
    }
    found
}

/// The types `bpf_struct_ops_types.h` lists (before v6.9): their
/// `struct bpf_struct_ops` is named `bpf_<type>`.
pub fn listed_types(types_h: &str) -> Vec<String> {
    types_h
        .lines()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix("BPF_STRUCT_OPS_TYPE(")?;
            let ty = rest.strip_suffix(')')?;
            ty.chars().all(is_ident).then(|| ty.to_owned())
        })
        .collect()
}

/// The `struct bpf_struct_ops <var> = { ... }` of a file: the line it is
/// defined at and its `.name`, what user space names the ops struct.
pub fn ops_definition(source: &str, var: &str) -> Option<(usize, Option<String>)> {
    let lines: Vec<&str> = source.lines().collect();
    let index = lines.iter().position(|line| {
        let code = line.split("/*").next().unwrap_or(line);
        code.contains("struct bpf_struct_ops")
            && code.split(|c: char| !is_ident(c)).any(|word| word == var)
            && code.contains('=')
    })?;
    let name = lines[index..]
        .iter()
        .take(60)
        .take_while(|line| !line.trim_start().starts_with("};"))
        .find_map(|line| {
            let rest = line
                .trim()
                .strip_prefix(".name")?
                .trim_start()
                .strip_prefix('=')?;
            let rest = rest.trim().strip_prefix('"')?;
            Some(rest[..rest.find('"')?].to_owned())
        });
    Some((index + 1, name))
}

/// A member of the struct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub name: String,
    /// For an op: its return type and parameters.
    pub op: Option<(String, Vec<Arg>)>,
    /// The declaration, on one line.
    pub declaration: String,
    /// Its comment: the one above it, else the one after it on its line.
    pub comment: Option<String>,
}

impl Member {
    pub fn prototype(&self) -> Option<String> {
        let (ret, args) = self.op.as_ref()?;
        Some(format!("{ret} {}({})", self.name, c::arg_list(args)))
    }
}

/// The members of a struct definition, as `c::find_definition` gives it.
pub fn members(definition: &str) -> Vec<Member> {
    let Some(open) = definition.find('{') else {
        return Vec::new();
    };
    let Some(close) = definition.rfind('}') else {
        return Vec::new();
    };
    // the preprocessor lines blanked: `#ifdef` inside the struct
    let body: String = definition[open + 1..close]
        .lines()
        .map(|line| {
            if line.trim_start().starts_with('#') {
                ""
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let mask = c::code_mask(&body);
    let mut members = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (i, ch) in body.char_indices() {
        if !mask[i] {
            continue;
        }
        match ch {
            '{' | '(' => depth += 1,
            '}' | ')' => depth -= 1,
            ';' if depth == 0 => {
                if let Some(member) = member(&body, &mask, start, i) {
                    members.push(member);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    members
}

/// The member declared in `body[start..end]`.
fn member(body: &str, mask: &[bool], start: usize, end: usize) -> Option<Member> {
    let code: String = (start..end)
        .filter(|&i| mask[i])
        .filter_map(|i| body.get(i..=i))
        .collect();
    let declaration = c::squash(&code);
    if declaration.is_empty() {
        return None;
    }
    // where the code starts: comments before it are the member's
    let code_start = (start..end)
        .find(|&i| mask[i] && !body.as_bytes()[i].is_ascii_whitespace())
        .unwrap_or(end);
    let line_of = |at: usize| body[..at].matches('\n').count();
    // a comment starting on the line of the previous `;` is that member's
    let leading: Vec<(usize, &str)> = comments(body, mask, start, code_start)
        .into_iter()
        .filter(|(at, _)| start == 0 || line_of(*at) != line_of(start.saturating_sub(1)))
        .collect();
    let trailing = comments(body, mask, end, body.len())
        .into_iter()
        .next()
        .filter(|(at, _)| line_of(*at) == line_of(end));
    let comment = leading
        .last()
        .map(|(_, text)| *text)
        .or(trailing.map(|(_, text)| text))
        .and_then(comment_text);

    let op = declaration.find("(*").and_then(|star| {
        let rest = &declaration[star + 2..];
        let name: String = rest
            .trim_start()
            .chars()
            .take_while(|&c| is_ident(c))
            .collect();
        let after = rest.find(')')? + star + 2;
        let params_open = after + declaration[after + 1..].find('(')? + 1;
        let params = c::paren_body(&declaration, params_open)?;
        let args = Arg::parse_list(params);
        Some((name, declaration[..star].trim().to_owned(), args))
    });
    let (name, op) = match op {
        Some((name, ret, args)) => (name, Some((ret, args))),
        None => {
            // `char name[TCP_CA_NAME_MAX]`, `struct module *owner`
            let decl = declaration.split('[').next().unwrap_or(&declaration);
            let decl = decl.split(':').next().unwrap_or(decl).trim_end();
            let name: String = decl
                .chars()
                .rev()
                .take_while(|&c| is_ident(c))
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            (name, None)
        }
    };
    (!name.is_empty()).then_some(Member {
        name,
        op,
        declaration,
        comment,
    })
}

/// The comments in `body[from..to]`: where each starts, and its text.
fn comments<'a>(body: &'a str, mask: &[bool], from: usize, to: usize) -> Vec<(usize, &'a str)> {
    let mut found = Vec::new();
    let mut i = from;
    while i < to.min(body.len()) {
        if !mask[i] && body[i..].starts_with("/*") {
            let end = body[i..].find("*/").map_or(body.len(), |end| i + end + 2);
            found.push((i, &body[i..end]));
            i = end;
        } else if !mask[i] && body[i..].starts_with("//") {
            let end = body[i..].find('\n').map_or(body.len(), |end| i + end);
            found.push((i, &body[i..end]));
            i = end;
        } else {
            i += 1;
        }
    }
    found
}

/// A comment's text: markers, leading stars and kernel-doc's `@name:` dropped.
fn comment_text(comment: &str) -> Option<String> {
    let text = comment
        .trim()
        .trim_start_matches("/**")
        .trim_start_matches("/*")
        .trim_start_matches("//")
        .trim_end_matches("*/");
    let lines: Vec<String> = text
        .lines()
        .map(|line| {
            let line = line.trim();
            line.strip_prefix('*').unwrap_or(line).trim().to_owned()
        })
        .collect();
    let mut text = lines.join("\n").trim().to_owned();
    // kernel-doc: `@select_cpu: Pick the target CPU`
    if let Some(rest) = text.strip_prefix('@')
        && let Some((name, after)) = rest.split_once(':')
        && name.chars().all(is_ident)
    {
        text = after.trim().to_owned();
    }
    (!text.is_empty()).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP_CA_C: &str = "\
static struct bpf_struct_ops bpf_tcp_congestion_ops = {
\t.verifier_ops = &bpf_tcp_ca_verifier_ops,
\t.name = \"tcp_congestion_ops\",
};

static int __init bpf_tcp_ca_kfunc_init(void)
{
\tret = ret ?: register_bpf_struct_ops(&bpf_tcp_congestion_ops, tcp_congestion_ops);
\treturn ret;
}
";

    #[test]
    fn registered() {
        assert_eq!(
            registrations(TCP_CA_C),
            [Registration {
                ty: "tcp_congestion_ops".to_owned(),
                var: "bpf_tcp_congestion_ops".to_owned(),
                line: 8,
            }]
        );
        assert!(registrations("#define register_bpf_struct_ops(st_ops, type)").is_empty());
        assert_eq!(
            ops_definition(TCP_CA_C, "bpf_tcp_congestion_ops"),
            Some((1, Some("tcp_congestion_ops".to_owned())))
        );
        assert_eq!(
            listed_types("#ifdef CONFIG_INET\nBPF_STRUCT_OPS_TYPE(tcp_congestion_ops)\n#endif"),
            ["tcp_congestion_ops"]
        );
    }

    const OPS: &str = "\
struct tcp_congestion_ops {
/* fast path fields are put first to fill one cache line */

\t/* (a) \"classic\" response: calculate new cwnd.
\t */
\tvoid (*cong_avoid)(struct sock *sk, u32 ack, u32 acked);

\t/* return slow start threshold (required) */
\tu32 (*ssthresh)(struct sock *sk);
\tu32 key; /* the key */
#ifdef CONFIG_X
\tchar\t\tname[TCP_CA_NAME_MAX];
#endif
\t/**
\t * @select_cpu: Pick the target CPU
\t */
\ts32 (*select_cpu)(struct task_struct *p, s32 prev_cpu, u64 wake_flags);
};";

    #[test]
    fn struct_members() {
        let members = members(OPS);
        let names: Vec<&str> = members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(
            names,
            ["cong_avoid", "ssthresh", "key", "name", "select_cpu"]
        );
        assert_eq!(
            members[0].prototype().as_deref(),
            Some("void cong_avoid(struct sock *sk, u32 ack, u32 acked)")
        );
        assert_eq!(
            members[0].comment.as_deref(),
            Some("(a) \"classic\" response: calculate new cwnd.")
        );
        assert_eq!(
            members[1].comment.as_deref(),
            Some("return slow start threshold (required)")
        );
        assert_eq!(members[2].comment.as_deref(), Some("the key"));
        assert!(members[2].op.is_none() && members[3].op.is_none());
        assert_eq!(members[3].comment, None);
        assert_eq!(members[4].comment.as_deref(), Some("Pick the target CPU"));
        assert_eq!(
            members[4].op.as_ref().map(|(ret, _)| ret.as_str()),
            Some("s32")
        );
    }
}
