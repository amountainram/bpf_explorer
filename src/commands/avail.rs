//! `doc avail`: whether an attach point is there, and how it is declared,
//! at each of a set of kernel refs (and arches, for tracepoints). Each kind's
//! module fills in its row.

use super::{func, lsm, prog, struct_ops, tp_btf};
use crate::{
    cli::{AvailArgs, ProgType},
    error::{Error, Result},
    github::Source,
    model::*,
    output::{self, Output},
};

/// What one ref, and arch, says.
fn row(source: &Source, ty: ProgType, name: &str, arch: &str, output: &Output) -> Result<AvailRow> {
    let mut row = AvailRow {
        git_ref: source.git_ref().to_owned(),
        arch: ty.per_arch().then(|| arch.to_owned()),
        available: false,
        bpf: None,
        prototype: None,
        defined: None,
        note: None,
        members: Vec::new(),
    };
    match ty {
        ProgType::Lsm => lsm::avail_row(source, name, &mut row)?,
        ProgType::TpBtf => tp_btf::avail_row(source, name, arch, output, &mut row)?,
        ProgType::Fn => func::avail_row(source, name, arch, output, &mut row)?,
        ProgType::StructOps => struct_ops::avail_row(source, name, arch, output, &mut row)?,
        ProgType::Prog => prog::avail_row(source, name, &mut row)?,
    }
    Ok(row)
}

/// What changed from a ref to the next, for each arch: the name coming or
/// going, its prototype.
fn changes(rows: &[AvailRow]) -> Vec<String> {
    let mut changes = Vec::new();
    let mut arches: Vec<Option<&String>> = rows.iter().map(|row| row.arch.as_ref()).collect();
    arches.dedup();
    arches.sort();
    arches.dedup();
    for arch in arches {
        let rows: Vec<&AvailRow> = rows
            .iter()
            .filter(|row| row.arch.as_ref() == arch)
            .collect();
        let on = arch.map(|arch| format!(" on {arch}")).unwrap_or_default();
        for pair in rows.windows(2) {
            let (before, after) = (pair[0], pair[1]);
            let span = format!("{} → {}{on}", before.git_ref, after.git_ref);
            match (before.available, after.available) {
                (false, true) => changes.push(format!("{span}: added")),
                (true, false) => changes.push(format!("{span}: removed")),
                (true, true) if before.members != after.members => {
                    let added: Vec<&str> = after
                        .members
                        .iter()
                        .filter(|m| !before.members.contains(m))
                        .map(String::as_str)
                        .collect();
                    let removed: Vec<&str> = before
                        .members
                        .iter()
                        .filter(|m| !after.members.contains(m))
                        .map(String::as_str)
                        .collect();
                    let mut what = Vec::new();
                    if !added.is_empty() {
                        what.push(format!("added {}", added.join(", ")));
                    }
                    if !removed.is_empty() {
                        what.push(format!("removed {}", removed.join(", ")));
                    }
                    if what.is_empty() {
                        what.push("reordered".to_owned());
                    }
                    changes.push(format!("{span}: {}", what.join("; ")));
                }
                (true, true) if before.prototype != after.prototype => changes.push(format!(
                    "{span}: {} became {}",
                    before.prototype.as_deref().unwrap_or("?"),
                    after.prototype.as_deref().unwrap_or("?")
                )),
                (true, true) if before.bpf != after.bpf => changes.push(format!(
                    "{span}: BPF {} became {}",
                    before.bpf.as_deref().unwrap_or("?"),
                    after.bpf.as_deref().unwrap_or("?")
                )),
                _ => {}
            }
        }
    }
    changes
}

/// `doc avail`: `source` opens a ref.
pub fn avail(
    args: &AvailArgs,
    arch: &str,
    source: impl Fn(&str) -> Source,
    output: &Output,
) -> Result<Availability> {
    let arches: Vec<String> = match &args.arches {
        Some(arches) if args.ty.per_arch() => {
            arches.iter().map(|a| crate::cli::kernel_arch(a)).collect()
        }
        _ => vec![arch.to_owned()],
    };
    let mut rows = Vec::new();
    for git_ref in &args.refs {
        let source = source(git_ref);
        for arch in &arches {
            output::status(
                output.quiet(),
                format_args!(
                    "{}",
                    output::styled(
                        output::style::LABEL,
                        format_args!(
                            "checking {git_ref}{}",
                            if args.ty.per_arch() {
                                format!(" on {arch}")
                            } else {
                                String::new()
                            }
                        )
                    )
                ),
            );
            match row(&source, args.ty, &args.name, arch, output) {
                Ok(row) => rows.push(row),
                Err(Error::RefNotFound(_)) => {
                    rows.push(AvailRow {
                        git_ref: git_ref.clone(),
                        arch: args.ty.per_arch().then(|| arch.clone()),
                        available: false,
                        bpf: None,
                        prototype: None,
                        defined: None,
                        note: Some("no such ref in torvalds/linux".to_owned()),
                        members: Vec::new(),
                    });
                    break;
                }
                Err(err) => return Err(err),
            }
        }
    }
    Ok(Availability {
        name: args.name.clone(),
        kind: args.ty.command(),
        changes: changes(&rows),
        rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(git_ref: &str, prototype: Option<&str>) -> AvailRow {
        AvailRow {
            git_ref: git_ref.to_owned(),
            arch: None,
            available: prototype.is_some(),
            bpf: prototype.map(|_| "yes".to_owned()),
            prototype: prototype.map(str::to_owned),
            defined: None,
            note: None,
            members: Vec::new(),
        }
    }

    #[test]
    fn members_changed() {
        let mut before = row("v6.12", Some("struct s: 2 ops"));
        before.members = vec!["a".to_owned(), "b".to_owned()];
        let mut after = row("master", Some("struct s: 2 ops"));
        after.members = vec!["a".to_owned(), "c".to_owned()];
        assert_eq!(
            changes(&[before, after]),
            ["v6.12 → master: added c; removed b"]
        );
    }

    #[test]
    fn what_changed() {
        let rows = [
            row("v5.4", None),
            row("v5.10", Some("int f(int a)")),
            row("v6.1", Some("int f(int a)")),
            row("v6.6", Some("int f(int a, int b)")),
        ];
        assert_eq!(
            changes(&rows),
            [
                "v5.4 → v5.10: added",
                "v6.1 → v6.6: int f(int a) became int f(int a, int b)"
            ]
        );
    }
}
