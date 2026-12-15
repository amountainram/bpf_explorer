//! `doc struct_ops`: the kernel structs BPF programs implement
//! (`BPF_PROG_TYPE_STRUCT_OPS`). They are found where the kernel registers
//! them, `register_bpf_struct_ops(&bpf_tcp_congestion_ops,
//! tcp_congestion_ops)` (since v6.9; `bpf_struct_ops_types.h` before), and
//! their members are read from the struct's definition.

use super::{Pattern, first_sentence, suggest, types};
use crate::{
    cli::ListArgs,
    error::{Error, Kind, Result},
    github::Source,
    kernel::{
        c,
        struct_ops::{self, Member, Registration},
        toctou::{self, UserArg},
    },
    model::*,
    output::{self, Output},
};

/// A struct_ops type registered at the ref.
struct Registered {
    reg: Registration,
    /// The file registering it.
    path: String,
    text: String,
}

/// The struct_ops types of a ref, in the files code search finds (on
/// master) and the known ones, read at the ref.
fn registered(source: &Source) -> Result<Vec<Registered>> {
    let tree = source.tree()?;
    let exists: std::collections::HashSet<&str> =
        tree.iter().map(|file| file.path.as_str()).collect();
    let mut paths: Vec<String> = source
        .search_code("\"register_bpf_struct_ops\" language:C", "struct_ops")?
        .into_iter()
        .chain(
            struct_ops::KNOWN_FILES
                .iter()
                .map(|path| (*path).to_owned()),
        )
        .filter(|path| {
            path.ends_with(".c")
                && exists.contains(path.as_str())
                && !super::tp_btf::NOT_KERNEL
                    .iter()
                    .any(|dir| path.starts_with(dir))
        })
        .collect();
    paths.sort();
    paths.dedup();
    let texts = source.fetch_many(&paths)?;
    let mut found: Vec<Registered> = Vec::new();
    for (path, text) in paths.iter().zip(texts) {
        let Some(text) = text else { continue };
        for reg in struct_ops::registrations(&text) {
            if !found.iter().any(|known| known.reg.ty == reg.ty) {
                found.push(Registered {
                    reg,
                    path: path.clone(),
                    text: text.clone(),
                });
            }
        }
    }
    // before v6.9: the types are listed, their files are those defining
    // `struct bpf_struct_ops bpf_<type>`
    if found.is_empty()
        && let Some(types_h) = source.fetch(struct_ops::TYPES_H)?
    {
        for ty in struct_ops::listed_types(&types_h) {
            let var = format!("bpf_{ty}");
            let at = paths
                .iter()
                .zip(source.fetch_many(&paths)?)
                .find_map(|(path, text)| {
                    let text = text?;
                    let (line, _) = struct_ops::ops_definition(&text, &var)?;
                    Some((path.clone(), text, line))
                });
            let (path, text, line) =
                at.unwrap_or_else(|| (struct_ops::TYPES_H.to_owned(), types_h.clone(), 1));
            found.push(Registered {
                reg: Registration { ty, var, line },
                path,
                text,
            });
        }
    }
    found.sort_by(|a, b| a.reg.ty.cmp(&b.reg.ty));
    Ok(found)
}

/// The struct's definition: where, its comment and its members.
struct Definition {
    location: Location,
    comment: Option<String>,
    members: Vec<Member>,
}

fn definition(source: &Source, arch: &str, reg: &Registered) -> Option<Definition> {
    let name = format!("struct {}", reg.reg.ty);
    let start = vec![(reg.path.clone(), reg.text.clone())];
    let doc = types::resolve(source, arch, start, std::slice::from_ref(&name))
        .into_iter()
        .next()?;
    let text = doc.definition?;
    let at = text.find(&name).unwrap_or(0);
    let comment = text[..at]
        .trim()
        .strip_prefix("/*")
        .map(|comment| {
            comment
                .trim_end_matches("*/")
                .lines()
                .map(|line| line.trim().trim_start_matches('*').trim())
                .collect::<Vec<_>>()
                .join("\n")
                .trim()
                .to_owned()
        })
        .filter(|comment| !comment.is_empty());
    Some(Definition {
        location: doc.location?,
        comment,
        members: struct_ops::members(&text[at..]),
    })
}

fn location(source: &Source, path: &str, line: usize) -> Location {
    Location {
        path: path.to_owned(),
        line,
        url: source.blob_url(path, Some(line)),
    }
}

/// `tcp_congestion_ops` and the op, from `struct tcp_congestion_ops`,
/// `tcp_congestion_ops.ssthresh`, `struct_ops/ssthresh`.
fn wanted(name: &str) -> (&str, Option<&str>) {
    let name = name.trim().trim_start_matches("struct ").trim();
    match name.split_once(['.', ':']) {
        Some((ty, op)) => (ty, Some(op.trim_start_matches(':'))),
        None => (name, None),
    }
}

pub(super) fn list(
    source: &Source,
    arch: &str,
    args: &ListArgs,
    output: &Output,
) -> Result<StructOpsList> {
    let all = registered(source)?;
    let pattern = args.pattern.as_deref().map(Pattern::new);
    let mut types = Vec::new();
    for reg in &all {
        if pattern
            .as_ref()
            .is_some_and(|pattern| !pattern.matches_name(&reg.reg.ty))
        {
            continue;
        }
        output::status(
            output.quiet(),
            format_args!("reading struct {}", reg.reg.ty),
        );
        let def = definition(source, arch, reg);
        types.push(StructOpsEntry {
            name: reg.reg.ty.clone(),
            ops: def
                .as_ref()
                .map(|def| def.members.iter().filter(|m| m.op.is_some()).count()),
            registered: location(source, &reg.path, reg.reg.line),
            summary: def
                .and_then(|def| def.comment)
                .map(|comment| first_sentence(&comment)),
        });
    }
    if let Some(pattern) = &args.pattern
        && types.is_empty()
    {
        return Err(Error::NoMatch {
            kind: Kind::StructOps,
            pattern: pattern.clone(),
            git_ref: source.git_ref().to_owned(),
            docs: false,
        });
    }
    Ok(StructOpsList {
        git_ref: source.git_ref().to_owned(),
        pattern: args.pattern.clone(),
        total: all.len(),
        types,
    })
}

/// A program implementing `ops` of `ty`, and the map registering it.
fn program(ty: &str, ops: &[&Member], ops_name: Option<&str>) -> Option<String> {
    let mut text = String::from(
        "#include \"vmlinux.h\"\n#include <bpf/bpf_helpers.h>\n#include <bpf/bpf_tracing.h>\n\n",
    );
    let mut fields = Vec::new();
    for member in ops.iter().take(3) {
        let (ret, args) = member.op.as_ref()?;
        let prog = format!("my_{}", member.name);
        let params = if args.is_empty()
            || args.len() == 1 && args[0].ty == "void" && args[0].name.is_empty()
        {
            String::new()
        } else {
            format!(", {}", c::arg_list(args))
        };
        let body = if ret == "void" { "" } else { "\treturn 0;\n" };
        text.push_str(&format!(
            "SEC(\"struct_ops/{}\")\n{ret} BPF_PROG({prog}{params})\n{{\n{body}}}\n\n",
            member.name
        ));
        fields.push(format!("\t.{} = (void *){prog},\n", member.name));
    }
    if ops_name.is_some() {
        fields.push("\t.name = \"my_ops\",\n".to_owned());
    }
    text.push_str(&format!(
        "SEC(\".struct_ops.link\")\nstruct {ty} my_ops = {{\n{}}};\n\nchar LICENSE[] SEC(\"license\") = \"GPL\";",
        fields.concat()
    ));
    Some(text)
}

pub(super) fn describe(
    source: &Source,
    arch: &str,
    name: &str,
    output: &Output,
) -> Result<StructOpsDoc> {
    let all = registered(source)?;
    let (ty, op) = wanted(name);
    let Some(reg) = all.iter().find(|reg| reg.reg.ty == ty) else {
        return Err(Error::HookNotFound {
            kind: Kind::StructOps,
            name: name.to_owned(),
            git_ref: source.git_ref().to_owned(),
            suggestions: suggest(ty, all.iter().map(|reg| reg.reg.ty.as_str())),
        });
    };
    output::status(
        output.quiet(),
        format_args!("struct {} at {}", reg.reg.ty, source.git_ref()),
    );
    let def = definition(source, arch, reg);
    let ops_name = struct_ops::ops_definition(&reg.text, &reg.reg.var).and_then(|(_, name)| name);
    let members: Vec<&Member> = def.iter().flat_map(|def| &def.members).collect();
    let mut ops: Vec<&Member> = members.iter().copied().filter(|m| m.op.is_some()).collect();
    if let Some(op) = op {
        ops.retain(|member| member.name == op);
        if ops.is_empty() {
            return Err(Error::HookNotFound {
                kind: Kind::StructOps,
                name: name.to_owned(),
                git_ref: source.git_ref().to_owned(),
                suggestions: suggest(
                    op,
                    members
                        .iter()
                        .filter(|m| m.op.is_some())
                        .map(|m| m.name.as_str()),
                )
                .into_iter()
                .map(|op| format!("{ty}.{op}"))
                .collect(),
            });
        }
    }

    // what the ops are handed in user memory
    let user: Vec<UserArg> = ops
        .iter()
        .flat_map(|member| {
            let (_, args) = member.op.as_ref().expect("an op");
            toctou::user_args(&member.name, args)
                .into_iter()
                .map(|arg| UserArg {
                    name: format!("{}: {}", member.name, arg.name),
                    why: arg.why,
                })
        })
        .collect();
    let toctou = Toctou {
        verdict: toctou::verdict(&user, false),
        user_memory: user
            .into_iter()
            .map(|arg| UserMemory {
                arg: arg.name,
                why: arg.why,
            })
            .collect(),
    };

    Ok(StructOpsDoc {
        name: reg.reg.ty.clone(),
        git_ref: source.git_ref().to_owned(),
        ops_name: ops_name.clone(),
        registered: location(source, &reg.path, reg.reg.line),
        defined: def.as_ref().map(|def| def.location.clone()),
        comment: def.as_ref().and_then(|def| def.comment.clone()),
        ops: ops
            .iter()
            .map(|member| OpDoc {
                name: member.name.clone(),
                prototype: member.prototype().unwrap_or_default(),
                comment: member.comment.clone(),
                section: format!("struct_ops/{}", member.name),
            })
            .collect(),
        fields: if op.is_some() {
            Vec::new()
        } else {
            members
                .iter()
                .filter(|m| m.op.is_none())
                .map(|member| FieldDoc {
                    declaration: member.declaration.clone(),
                    comment: member.comment.clone(),
                })
                .collect()
        },
        program: program(&reg.reg.ty, &ops, ops_name.as_deref()),
        skips: super::skips(source, &[crate::kernel::skips::Runner::StructOps])?,
        toctou,
        references: vec![
            Link {
                title: "BPF_PROG_TYPE_STRUCT_OPS on docs.ebpf.io",
                url: STRUCT_OPS_DOCS.to_owned(),
            },
            Link {
                title: "struct_ops in the kernel docs",
                url: format!("{KERNEL_BPF_DOCS}bpf_struct_ops.html"),
            },
        ],
    })
}

/// `doc avail`: the struct_ops type at this ref.
pub(super) fn avail_row(
    source: &Source,
    name: &str,
    arch: &str,
    _output: &Output,
    row: &mut AvailRow,
) -> Result<()> {
    let (ty, _) = wanted(name);
    let all = registered(source)?;
    let Some(reg) = all.iter().find(|reg| reg.reg.ty == ty) else {
        return Ok(());
    };
    let def = definition(source, arch, reg);
    row.available = true;
    row.members = def
        .iter()
        .flat_map(|def| &def.members)
        .filter(|m| m.op.is_some())
        .map(|m| m.name.clone())
        .collect();
    row.prototype = def
        .as_ref()
        .map(|_| format!("struct {ty}: {} ops", row.members.len()));
    row.bpf = struct_ops::ops_definition(&reg.text, &reg.reg.var)
        .and_then(|(_, name)| name)
        .map(|name| format!(".name = \"{name}\""));
    row.defined = Some(location(source, &reg.path, reg.reg.line));
    Ok(())
}

/// The struct_ops types, for completion: those registered, from the cache.
pub(super) fn names(source: &Source) -> Result<super::Names> {
    Ok(registered(source)?
        .into_iter()
        .map(|reg| {
            let file = reg.path.clone();
            (reg.reg.ty, format!("registered in {file}"))
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(
            wanted("struct tcp_congestion_ops"),
            ("tcp_congestion_ops", None)
        );
        assert_eq!(
            wanted("tcp_congestion_ops.ssthresh"),
            ("tcp_congestion_ops", Some("ssthresh"))
        );
        assert_eq!(
            wanted("sched_ext_ops::enqueue"),
            ("sched_ext_ops", Some("enqueue"))
        );
    }

    #[test]
    fn skeleton() {
        let members = struct_ops::members(
            "struct tcp_congestion_ops {\n\tu32 (*ssthresh)(struct sock *sk);\n\tvoid (*release)(struct sock *sk);\n\tchar name[16];\n};",
        );
        let ops: Vec<&Member> = members.iter().filter(|m| m.op.is_some()).collect();
        let text = program("tcp_congestion_ops", &ops, Some("tcp_congestion_ops")).unwrap();
        assert!(text.contains(
            "SEC(\"struct_ops/ssthresh\")\nu32 BPF_PROG(my_ssthresh, struct sock *sk)\n{\n\treturn 0;\n}"
        ));
        assert!(text.contains("void BPF_PROG(my_release, struct sock *sk)\n{\n}"));
        assert!(text.contains("\t.ssthresh = (void *)my_ssthresh,\n"));
        assert!(text.contains("\t.name = \"my_ops\",\n"));
    }
}
