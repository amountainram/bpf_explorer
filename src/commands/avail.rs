//! `doc avail`: whether an LSM hook or a tracepoint is there, and how it is
//! declared, at each of a set of kernel refs (and arches, for tracepoints).

use super::{Lsm, hook_name, tp_btf};
use crate::{
    cli::{AvailArgs, ProgType},
    error::{Error, Result},
    github::Source,
    kernel::lsm,
    model::*,
    output::{self, Output},
};

/// What one ref, and arch, says.
fn row(source: &Source, ty: ProgType, name: &str, arch: &str, output: &Output) -> Result<AvailRow> {
    let mut row = AvailRow {
        git_ref: source.git_ref().to_owned(),
        arch: (ty == ProgType::TpBtf).then(|| arch.to_owned()),
        available: false,
        bpf: None,
        prototype: None,
        defined: None,
        note: None,
    };
    match ty {
        ProgType::Lsm => {
            let lsm = match Lsm::load(source) {
                Ok(lsm) => lsm,
                Err(Error::FileNotFound { .. }) => {
                    row.note = Some("no BPF LSM: lsm_hook_defs.h came in v5.7".to_owned());
                    return Ok(row);
                }
                Err(err) => return Err(err),
            };
            let wanted = hook_name(name);
            if let Some(hook) = lsm.hooks.iter().find(|hook| hook.name == wanted) {
                row.available = true;
                row.bpf = Some(lsm.status(&hook.name).as_str().to_owned());
                row.prototype = Some(hook.prototype());
                row.defined = Some(Location {
                    path: lsm::DEFS.to_owned(),
                    line: hook.line,
                    url: source.blob_url(lsm::DEFS, Some(hook.line)),
                });
                if !hook.config.is_empty() {
                    row.note = Some(hook.config.join(" && "));
                }
            }
        }
        ProgType::TpBtf => {
            let tps = match tp_btf::Tracepoints::load(source, arch, output) {
                Ok(tps) => tps,
                Err(Error::UnknownArch { .. }) => {
                    row.note = Some(format!("no arch/{arch}/ at this ref"));
                    return Ok(row);
                }
                Err(err) => return Err(err),
            };
            let wanted = tp_btf::wanted_names(name);
            let found = wanted
                .iter()
                .find_map(|w| tps.list.iter().find(|tp| tp.name == *w));
            if let Some(tp) = found {
                row.available = true;
                row.bpf = Some(
                    if tp.faultable {
                        "tp_btf.s (faultable)"
                    } else {
                        "tp_btf"
                    }
                    .to_owned(),
                );
                row.prototype = Some(format!(
                    "void trace_{}({})",
                    tp.name,
                    crate::kernel::c::arg_list(&tp.args)
                ));
                row.defined = Some(Location {
                    path: tp.path.clone(),
                    line: tp.line,
                    url: source.blob_url(&tp.path, Some(tp.line)),
                });
                let mut notes = Vec::new();
                if let (Some(system), true) = (&tp.system, tp.event) {
                    notes.push(format!("tp/{system}/{}", tp.name));
                }
                if !tp.config.is_empty() {
                    notes.push(tp.config.join(" && "));
                }
                row.note = (!notes.is_empty()).then(|| notes.join("; "));
            }
        }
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
    let arches: Vec<String> = match (&args.arches, args.ty) {
        (_, ProgType::Lsm) => vec![arch.to_owned()],
        (Some(arches), _) => arches.iter().map(|a| crate::cli::kernel_arch(a)).collect(),
        (None, _) => vec![arch.to_owned()],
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
                            match args.ty {
                                ProgType::Lsm => String::new(),
                                ProgType::TpBtf => format!(" on {arch}"),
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
                        arch: (args.ty == ProgType::TpBtf).then(|| arch.clone()),
                        available: false,
                        bpf: None,
                        prototype: None,
                        defined: None,
                        note: Some("no such ref in torvalds/linux".to_owned()),
                    });
                    break;
                }
                Err(err) => return Err(err),
            }
        }
    }
    Ok(Availability {
        name: args.name.clone(),
        kind: match args.ty {
            ProgType::Lsm => "lsm",
            ProgType::TpBtf => "tp_btf",
        },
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
        }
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
