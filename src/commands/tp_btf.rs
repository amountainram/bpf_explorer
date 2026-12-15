//! `doc tp_btf`: the tracepoints of the trace headers of the tree.

use super::{Pattern, first_sentence, suggest, types, wrap_call};
use crate::{
    cli::ListArgs,
    error::{Error, Kind, Result},
    github::{Source, TreeFile},
    kernel::{
        c,
        tracepoint::{self, Tracepoint},
    },
    model::*,
    output::{self, Output},
};
use std::collections::HashMap;

/// The top-level directories with no kernel code: tools, docs, samples.
pub(super) const NOT_KERNEL: [&str; 4] = ["tools/", "Documentation/", "samples/", "scripts/"];

/// The tracepoints of a ref, and the headers they are in.
pub(super) struct Tracepoints {
    pub(super) list: Vec<Tracepoint>,
    /// Path to text, of the headers declaring tracepoints.
    headers: HashMap<String, String>,
    /// Path to text, of every file read, snippets included.
    files: HashMap<String, String>,
    /// The paths of the tree.
    tree: std::collections::HashSet<String>,
}

/// Whether `file` may be a trace header for `arch`: a header named for
/// tracing or events (`xfs_trace.h`, `ras_event.h`), or in a `trace`
/// directory (`include/trace/events/sched.h`), not of another arch. Its text
/// decides.
fn may_be_trace_header(file: &TreeFile, arch: &str) -> bool {
    let path = file.path.as_str();
    if !path.ends_with(".h") || NOT_KERNEL.iter().any(|dir| path.starts_with(dir)) {
        return false;
    }
    if let Some(rest) = path.strip_prefix("arch/")
        && !rest.starts_with(&format!("{arch}/"))
    {
        return false;
    }
    let mut parts = path.split('/').rev();
    let name = parts.next().unwrap_or_default().to_ascii_lowercase();
    name.contains("trace") || name.contains("event") || parts.any(|dir| dir == "trace")
}

impl Tracepoints {
    pub(super) fn load(source: &Source, arch: &str, output: &Output) -> Result<Self> {
        let tree = source.tree()?;
        super::check_arch(arch, &tree)?;
        let mut paths: Vec<String> = tree
            .iter()
            .filter(|file| may_be_trace_header(file, arch))
            .map(|file| file.path.clone())
            .collect();
        if !paths.iter().any(|path| path == tracepoint::TRACEPOINT_H) {
            paths.push(tracepoint::TRACEPOINT_H.to_owned());
        }
        tracing::debug!(candidates = paths.len(), "trace headers");
        let texts = source.fetch_many(&paths)?;
        let files: HashMap<String, String> = paths
            .into_iter()
            .zip(texts)
            .filter_map(|(path, text)| Some((path, text?)))
            .collect();

        let suffixes = files
            .get(tracepoint::TRACEPOINT_H)
            .map(|text| tracepoint::declare_suffixes(text))
            .unwrap_or_default();
        let mut list = Vec::new();
        let mut headers = HashMap::new();
        let mut paths: Vec<&String> = files.keys().collect();
        paths.sort();
        for path in paths {
            let text = &files[path];
            if path == tracepoint::TRACEPOINT_H || !tracepoint::is_trace_header(text) {
                continue;
            }
            // snippets: `#include <monitors/x/x_trace.h>`, by the end of
            // their path, in the includer's directory first
            let include = |from: &str, name: &str| {
                let dir = from.rsplit_once('/').map_or("", |(dir, _)| dir);
                let suffix = format!("/{name}");
                files
                    .iter()
                    .filter(|(path, _)| path.ends_with(&suffix))
                    .min_by_key(|(path, _)| (!path.starts_with(dir), path.len()))
                    .map(|(path, text)| (path.clone(), text.clone()))
            };
            let found = tracepoint::parse_header(text, path, &suffixes, &include);
            if !found.is_empty() {
                headers.insert(path.clone(), text.clone());
                list.extend(found);
            }
        }
        list.sort_by(|a, b| a.name.cmp(&b.name).then(a.path.cmp(&b.path)));
        list.dedup_by(|a, b| a.name == b.name && a.path == b.path);
        output::status(
            output.quiet(),
            format_args!(
                "{} tracepoints in {} trace headers at {} on {arch}",
                list.len(),
                headers.len(),
                source.git_ref()
            ),
        );
        Ok(Self {
            list,
            headers,
            files,
            tree: tree.into_iter().map(|file| file.path).collect(),
        })
    }
}

/// The first line of a comment.
fn summary(tp: &Tracepoint) -> Option<String> {
    tp.comment
        .as_deref()
        .map(first_sentence)
        .filter(|s| !s.is_empty())
}

pub fn list(
    source: &Source,
    arch: &str,
    args: &ListArgs,
    output: &Output,
) -> Result<TracepointList> {
    let tps = Tracepoints::load(source, arch, output)?;
    let pattern = args.pattern.as_deref().map(Pattern::new);
    let tracepoints: Vec<TracepointEntry> = tps
        .list
        .iter()
        .filter(|tp| {
            let Some(pattern) = &pattern else {
                return true;
            };
            pattern.matches_name(&tp.name)
                || args.docs
                    && tp
                        .comment
                        .iter()
                        .chain(tp.system.iter())
                        .chain([&tp.path])
                        .any(|text| pattern.matches_text(text))
        })
        .map(|tp| TracepointEntry {
            name: tp.name.clone(),
            system: tp.system.clone(),
            event: tp.event,
            faultable: tp.faultable,
            path: tp.path.clone(),
            summary: summary(tp),
        })
        .collect();
    if let Some(pattern) = &args.pattern {
        if tracepoints.is_empty() {
            return Err(Error::NoMatch {
                kind: Kind::TpBtf,
                pattern: pattern.clone(),
                git_ref: source.git_ref().to_owned(),
                docs: args.docs,
            });
        }
        output::status(
            output.quiet(),
            format_args!(
                "{} of {} tracepoints match \"{pattern}\"",
                tracepoints.len(),
                tps.list.len()
            ),
        );
    }
    Ok(TracepointList {
        git_ref: source.git_ref().to_owned(),
        arch: arch.to_owned(),
        pattern: args.pattern.clone(),
        total: tps.list.len(),
        headers: tps.headers.len(),
        tracepoints,
    })
}

/// The names `name` may mean: `tp_btf/x`, `btf_trace_x`, `sched/x`, and
/// `x_tp` for a bare tracepoint named without its suffix.
pub(super) fn wanted_names(name: &str) -> Vec<String> {
    let name = name.trim();
    let base = name.rsplit('/').next().unwrap_or(name);
    let mut names = vec![base.to_owned()];
    for prefix in ["btf_trace_", "trace_"] {
        if let Some(rest) = base.strip_prefix(prefix) {
            names.push(rest.to_owned());
        }
    }
    let with_suffix: Vec<String> = names.iter().map(|n| format!("{n}_tp")).collect();
    names.extend(with_suffix);
    names
}

pub fn describe(source: &Source, arch: &str, name: &str, output: &Output) -> Result<TracepointDoc> {
    let tps = Tracepoints::load(source, arch, output)?;
    let wanted = wanted_names(name);
    let Some(found) = wanted
        .iter()
        .find_map(|w| tps.list.iter().find(|tp| tp.name == *w))
    else {
        return Err(Error::HookNotFound {
            kind: Kind::TpBtf,
            name: name.to_owned(),
            git_ref: source.git_ref().to_owned(),
            suggestions: suggest(&wanted[0], tps.list.iter().map(|tp| tp.name.as_str())),
        });
    };
    let location = |tp: &Tracepoint| Location {
        path: tp.path.clone(),
        line: tp.line,
        url: source.blob_url(&tp.path, Some(tp.line)),
    };
    let also_defined = tps
        .list
        .iter()
        .filter(|tp| tp.name == found.name && !std::ptr::eq(*tp, found))
        .map(location)
        .collect();

    // the header, and the file that instantiates its tracepoints, named
    // after it (`fs/xfs/xfs_trace.c`): what is defined before the header is
    // included there is what the tracepoint sees
    let mut start: Vec<(String, String)> = tps
        .files
        .get(&found.path)
        .map(|text| (found.path.clone(), text.clone()))
        .into_iter()
        .collect();
    if let Some(stem) = found.path.strip_suffix(".h") {
        let instance = format!("{stem}.c");
        if tps.tree.contains(&instance)
            && let Ok(Some(text)) = source.fetch(&instance)
        {
            start.push((instance, text));
        }
    }
    let types = types::resolve(source, arch, start, &c::named_types(&found.args));

    let mut sections = vec![format!("tp_btf/{}", found.name)];
    if found.faultable {
        sections.push(format!("tp_btf.s/{}", found.name));
    }
    let mut alternatives = vec![format!(
        "raw_tp/{} (BPF_PROG_TYPE_RAW_TRACEPOINT: the same arguments, untyped u64)",
        found.name
    )];
    if found.event
        && let Some(system) = &found.system
    {
        alternatives.push(format!(
            "tp/{system}/{} (BPF_PROG_TYPE_TRACEPOINT: the event record)",
            found.name
        ));
    }
    let program_args: Vec<String> = std::iter::once(found.name.clone())
        .chain(found.args.iter().map(c::Arg::declaration))
        .collect();
    let program = format!(
        "SEC(\"{}\")\n{}\n{{\n\treturn 0;\n}}",
        sections[0],
        wrap_call("int BPF_PROG(", &program_args, ")", 80)
    );

    Ok(TracepointDoc {
        name: found.name.clone(),
        git_ref: source.git_ref().to_owned(),
        arch: arch.to_owned(),
        prototype: format!("void trace_{}({})", found.name, c::arg_list(&found.args)),
        declared_by: found.kind.clone(),
        event: found
            .event
            .then(|| format!("{}/{}", found.system.as_deref().unwrap_or("?"), found.name)),
        class: found.class.clone(),
        args: found
            .args
            .iter()
            .map(|arg| ArgDoc {
                name: arg.name.clone(),
                ty: arg.ty.clone(),
                description: None,
            })
            .collect(),
        config: (!found.config.is_empty()).then(|| found.config.join(" && ")),
        defined: location(found),
        also_defined,
        comment: found.comment.clone(),
        record: found.entry.clone(),
        format: found.print.clone(),
        toctou: super::toctou(&found.name, &found.args, false),
        bpf: TracingDoc {
            program_type: "BPF_PROG_TYPE_TRACING",
            attach_type: "BPF_TRACE_RAW_TP",
            sections,
            sleepable: found.faultable,
            alternatives,
            return_values: "ignored by the kernel (return 0)",
            program,
            skips: super::skips(source, &{
                use crate::kernel::skips::Runner;
                let mut runners = vec![Runner::RawTp];
                if found.event {
                    runners.push(Runner::TraceCall);
                }
                runners
            })?,
        },
        types,
        references: vec![
            Link {
                title: "BPF_PROG_TYPE_TRACING on docs.ebpf.io",
                url: TRACING_DOCS.to_owned(),
            },
            Link {
                title: "Tracepoints in the kernel documentation",
                url: TRACEPOINTS_KERNEL_DOCS.to_owned(),
            },
            Link {
                title: "include/linux/tracepoint.h",
                url: source.blob_url(tracepoint::TRACEPOINT_H, None),
            },
        ],
    })
}

/// `doc avail`: the tracepoint at this ref, on `arch`.
pub(super) fn avail_row(
    source: &Source,
    name: &str,
    arch: &str,
    output: &Output,
    row: &mut AvailRow,
) -> Result<()> {
    let tps = match Tracepoints::load(source, arch, output) {
        Ok(tps) => tps,
        Err(Error::UnknownArch { .. }) => {
            row.note = Some(format!("no arch/{arch}/ at this ref"));
            return Ok(());
        }
        Err(err) => return Err(err),
    };
    let wanted = wanted_names(name);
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_header_paths() {
        let file = |path: &str| TreeFile {
            path: path.to_owned(),
            size: 0,
        };
        for path in [
            "include/trace/events/sched.h",
            "fs/xfs/xfs_trace.h",
            "arch/x86/include/asm/trace/irq_vectors.h",
            "net/mac80211/trace.h",
            "include/ras/ras_event.h",
        ] {
            assert!(may_be_trace_header(&file(path), "x86"), "{path}");
        }
        assert!(!may_be_trace_header(
            &file("arch/arm64/include/asm/trace/x.h"),
            "x86"
        ));
        assert!(may_be_trace_header(
            &file("arch/arm64/include/asm/trace/x.h"),
            "arm64"
        ));
        for path in [
            "tools/include/trace/events/x.h",
            "fs/xfs/xfs_trace.c",
            "include/linux/fs.h",
            "samples/trace_events/trace-events-sample.h",
        ] {
            assert!(!may_be_trace_header(&file(path), "x86"), "{path}");
        }
    }

    #[test]
    fn names() {
        assert_eq!(wanted_names("tp_btf/sched_switch")[0], "sched_switch");
        assert!(wanted_names("btf_trace_pelt_cfs").contains(&"pelt_cfs_tp".to_owned()));
        assert_eq!(wanted_names("sched/sched_switch")[0], "sched_switch");
    }
}
