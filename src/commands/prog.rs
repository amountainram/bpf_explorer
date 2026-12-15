//! `doc prog`: every program type of a ref (`include/linux/bpf_types.h`),
//! the `SEC()` names libbpf gives it (`section_defs[]` of libbpf.c), what a
//! program is handed and what its return value does.

use super::{Pattern, suggest, types};
use crate::{
    BIN,
    cli::ListArgs,
    error::{Error, Kind, Result},
    github::Source,
    kernel::progs::{self, About, ProgType, SecDef},
    model::*,
    output::{self, Output},
};

/// The program types and sections of a ref.
pub(super) struct Progs {
    pub(super) types: Vec<ProgType>,
    pub(super) sections: Vec<SecDef>,
    /// The uapi header: the return enums.
    uapi: Option<String>,
}

impl Progs {
    pub(super) fn load(source: &Source) -> Result<Self> {
        let mut files = source
            .fetch_all(&[progs::BPF_TYPES_H, progs::LIBBPF_C, progs::UAPI_BPF_H])
            .into_iter();
        let mut next = || files.next().expect("one result per file");
        let (bpf_types_h, libbpf_c, uapi) = (next()?, next()?, next()?);
        let bpf_types_h = bpf_types_h.ok_or_else(|| Error::FileNotFound {
            path: progs::BPF_TYPES_H.to_owned(),
            git_ref: source.git_ref().to_owned(),
            hint: Some("bpf_types.h came in v4.17: try a later --ref"),
        })?;
        let types = progs::parse_types(&bpf_types_h);
        if types.is_empty() {
            return Err(Error::Parse {
                path: progs::BPF_TYPES_H.to_owned(),
                what: "no BPF_PROG_TYPE() in it".to_owned(),
            });
        }
        let sections = libbpf_c
            .as_deref()
            .map(progs::parse_sections)
            .unwrap_or_default();
        tracing::debug!(
            types = types.len(),
            sections = sections.len(),
            "program types"
        );
        Ok(Self {
            types,
            sections,
            uapi,
        })
    }

    /// The sections of a program type, in libbpf's order.
    pub(super) fn sections_of<'a>(&'a self, ty: &'a ProgType) -> impl Iterator<Item = &'a SecDef> {
        self.sections
            .iter()
            .filter(move |sec| sec.prog_type == ty.prog_type)
    }

    /// The type `name` means, and the section if it names one: a type
    /// (`xdp`, `BPF_PROG_TYPE_XDP`, `cg_sock_addr`) or a `SEC()` name
    /// (`cgroup/connect4`, `kprobe/do_unlinkat`).
    fn find(&self, name: &str) -> Option<(&ProgType, Option<&SecDef>)> {
        let name = name
            .trim()
            .trim_start_matches("SEC(")
            .trim_matches(['"', ')']);
        let upper = name.to_ascii_uppercase();
        let by_type = self.types.iter().find(|ty| {
            ty.prog_type == upper
                || ty.prog_type.strip_prefix("BPF_PROG_TYPE_") == Some(upper.as_str())
                || ty.ops == name
        });
        if let Some(ty) = by_type {
            return Some((ty, None));
        }
        // libbpf takes the first entry matching
        let sec = self.sections.iter().find(|sec| sec.matches(name))?;
        let ty = self.types.iter().find(|ty| ty.prog_type == sec.prog_type)?;
        Some((ty, Some(sec)))
    }

    /// Every name a program type goes by, for suggestions.
    fn names(&self) -> Vec<String> {
        self.types
            .iter()
            .map(ProgType::name)
            .chain(self.sections.iter().map(|sec| sec.prefix.clone()))
            .collect()
    }
}

fn location(source: &Source, path: &str, line: usize) -> Location {
    Location {
        path: path.to_owned(),
        line,
        url: source.blob_url(path, Some(line)),
    }
}

/// The section names of a type, as a program writes them.
fn section_names(progs: &Progs, ty: &ProgType) -> Vec<String> {
    progs.sections_of(ty).map(SecDef::section).collect()
}

pub(super) fn list(source: &Source, args: &ListArgs, output: &Output) -> Result<ProgList> {
    let progs = Progs::load(source)?;
    let pattern = args.pattern.as_deref().map(Pattern::new);
    let types: Vec<ProgEntry> = progs
        .types
        .iter()
        .filter(|ty| {
            let Some(pattern) = &pattern else {
                return true;
            };
            let about = progs::about(&ty.prog_type);
            pattern.matches_name(&ty.name())
                || pattern.matches_name(&ty.prog_type)
                || pattern.matches_text(&ty.ctx)
                || progs
                    .sections_of(ty)
                    .any(|sec| pattern.matches_name(&sec.prefix))
                || args.docs
                    && about.is_some_and(|about| {
                        [about.summary, about.runs]
                            .iter()
                            .any(|text| pattern.matches_text(text))
                    })
        })
        .map(|ty| ProgEntry {
            name: ty.name(),
            program_type: ty.prog_type.clone(),
            context: ty.ctx.clone(),
            sections: section_names(&progs, ty),
            summary: progs::about(&ty.prog_type).map(|about| about.summary),
        })
        .collect();
    if let Some(pattern) = &args.pattern
        && types.is_empty()
    {
        return Err(Error::NoMatch {
            kind: Kind::Prog,
            pattern: pattern.clone(),
            git_ref: source.git_ref().to_owned(),
            docs: args.docs,
        });
    }
    output::status(
        output.quiet(),
        format_args!(
            "{} program types and {} SEC() names at {}",
            progs.types.len(),
            progs.sections.len(),
            source.git_ref()
        ),
    );
    Ok(ProgList {
        git_ref: source.git_ref().to_owned(),
        pattern: args.pattern.clone(),
        total: progs.types.len(),
        types,
    })
}

/// The types of a context worth defining: structs and typedefs.
fn context_types(ty: &ProgType) -> Vec<String> {
    [&ty.ctx, &ty.kernel_ctx]
        .into_iter()
        .map(|name| name.trim_end_matches('*').trim().to_owned())
        .filter(|name| {
            !name.is_empty() && !matches!(name.as_str(), "void" | "u64" | "__u64" | "u32" | "__u32")
        })
        .fold(Vec::new(), |mut names, name| {
            if !names.contains(&name) {
                names.push(name);
            }
            names
        })
}

/// Where the context types are defined, or included from: the uapi and
/// kernel headers of most, and those of the few the others do not include.
const CONTEXT_FILES: [&str; 10] = [
    progs::UAPI_BPF_H,
    "include/linux/filter.h",
    "include/linux/bpf.h",
    "include/net/xdp.h",
    "include/net/sock.h",
    "include/linux/skmsg.h",
    "include/uapi/linux/bpf_perf_event.h",
    "include/uapi/asm-generic/bpf_perf_event.h",
    "include/linux/perf_event.h",
    "include/net/netfilter/nf_bpf_link.h",
];

pub(super) fn describe(
    source: &Source,
    arch: &str,
    name: &str,
    output: &Output,
) -> Result<ProgDoc> {
    let progs = Progs::load(source)?;
    let Some((ty, section)) = progs.find(name) else {
        let names = progs.names();
        return Err(Error::HookNotFound {
            kind: Kind::Prog,
            name: name.to_owned(),
            git_ref: source.git_ref().to_owned(),
            suggestions: suggest(&name.to_ascii_lowercase(), names.iter().map(String::as_str)),
        });
    };
    let about: Option<About> = progs::about(&ty.prog_type);

    // the context, as defined: from the uapi header and the kernel's
    let start: Vec<(String, String)> = CONTEXT_FILES
        .iter()
        .zip(source.fetch_all(&CONTEXT_FILES))
        .filter_map(|(path, text)| Some(((*path).to_owned(), text.ok()??)))
        .collect();
    output::status(
        output.quiet(),
        format_args!("{} at {}", ty.prog_type, source.git_ref()),
    );
    let types = types::resolve(source, arch, start, &context_types(ty));

    let return_codes = about
        .as_ref()
        .and_then(|about| about.return_enum)
        .zip(progs.uapi.as_deref())
        .map(|(name, uapi)| progs::enum_values(uapi, name))
        .unwrap_or_default();
    // `kprobe/do_unlinkat`: the target, documented by `doc fn do_unlinkat`
    let target = section
        .filter(|sec| sec.target)
        .and_then(|sec| name.trim().strip_prefix(&sec.prefix)?.strip_prefix('/'))
        .filter(|target| !target.is_empty());
    let attach_points =
        about
            .as_ref()
            .and_then(|about| about.deeper)
            .map(|deeper| match (deeper, target) {
                (deeper, Some(target)) => format!("{BIN} doc {deeper} {target}"),
                ("fn", None) => format!("{BIN} doc fn <function>"),
                (other, None) => format!("{BIN} doc ls --type {other}"),
            });
    let sections = progs
        .sections_of(ty)
        .map(|sec| SectionDoc {
            section: sec.section(),
            attach_type: sec.attach_type.clone(),
            sleepable: sec.sleepable,
            flags: sec.flags.clone(),
            note: sec.comment.clone(),
            defined: location(source, progs::LIBBPF_C, sec.line),
        })
        .collect();

    Ok(ProgDoc {
        name: ty.name(),
        git_ref: source.git_ref().to_owned(),
        program_type: ty.prog_type.clone(),
        context: ty.ctx.clone(),
        kernel_context: ty.kernel_ctx.clone(),
        config: (!ty.config.is_empty()).then(|| ty.config.join(" && ")),
        defined: location(source, progs::BPF_TYPES_H, ty.line),
        summary: about.as_ref().map(|about| about.summary),
        runs: about.as_ref().map(|about| about.runs),
        section: section.map(|sec| {
            if name.contains('/') || !sec.target {
                name.trim().to_owned()
            } else {
                sec.section()
            }
        }),
        sections,
        return_values: about.as_ref().map(|about| about.returns),
        return_codes,
        can_deny: about.as_ref().map(|about| about.can_deny),
        skips: super::skips(
            source,
            &crate::kernel::skips::Runner::of_prog_type(&ty.prog_type),
        )?,
        toctou: about.as_ref().map(|about| about.toctou),
        attach_points,
        types,
        references: vec![
            Link {
                title: "on docs.ebpf.io",
                url: format!("{PROGRAM_TYPES_DOCS}{}/", ty.prog_type),
            },
            Link {
                title: "include/linux/bpf_types.h",
                url: source.blob_url(progs::BPF_TYPES_H, None),
            },
            Link {
                title: "libbpf's SEC() names (section_defs[])",
                url: source.blob_url(progs::LIBBPF_C, None),
            },
        ],
    })
}

/// `doc avail`: the program type, or section, at this ref.
pub(super) fn avail_row(source: &Source, name: &str, row: &mut AvailRow) -> Result<()> {
    let progs = match Progs::load(source) {
        Ok(progs) => progs,
        Err(Error::FileNotFound { .. }) => {
            row.note = Some("no bpf_types.h: it came in v4.17".to_owned());
            return Ok(());
        }
        Err(err) => return Err(err),
    };
    let Some((ty, section)) = progs.find(name) else {
        return Ok(());
    };
    row.available = true;
    row.prototype = Some(ty.ctx.clone());
    row.bpf = Some(match section {
        Some(sec) => sec.section(),
        None => section_names(&progs, ty).join(" "),
    });
    row.defined = Some(location(source, progs::BPF_TYPES_H, ty.line));
    if !ty.config.is_empty() {
        row.note = Some(ty.config.join(" && "));
    }
    Ok(())
}

/// The program types, then the SEC() names, for completion.
pub(super) fn names(source: &Source) -> Result<super::Names> {
    let progs = Progs::load(source)?;
    let mut names: super::Names = progs
        .types
        .iter()
        .map(|ty| {
            let summary = progs::about(&ty.prog_type)
                .map(|about| about.summary.to_owned())
                .unwrap_or_else(|| ty.prog_type.clone());
            (ty.name(), summary)
        })
        .collect();
    for sec in &progs.sections {
        let value = if sec.target {
            format!("{}/", sec.prefix)
        } else {
            sec.prefix.clone()
        };
        if !names.iter().any(|(name, _)| *name == value) {
            names.push((value, sec.prog_type.clone()));
        }
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn progs() -> Progs {
        Progs {
            types: progs::parse_types(
                "BPF_PROG_TYPE(BPF_PROG_TYPE_XDP, xdp, struct xdp_md, struct xdp_buff)\n\
                 BPF_PROG_TYPE(BPF_PROG_TYPE_CGROUP_SOCK_ADDR, cg_sock_addr,\n\
                 \tstruct bpf_sock_addr, struct bpf_sock_addr_kern)\n\
                 BPF_PROG_TYPE(BPF_PROG_TYPE_KPROBE, kprobe, bpf_user_pt_regs_t, struct pt_regs)\n",
            ),
            sections: progs::parse_sections(
                "section_defs[] = {\n\
                 \tSEC_DEF(\"kprobe+\", KPROBE, 0, SEC_NONE, attach_kprobe),\n\
                 \tSEC_DEF(\"xdp\", XDP, BPF_XDP, SEC_ATTACHABLE_OPT),\n\
                 \tSEC_DEF(\"cgroup/connect4\", CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_CONNECT, SEC_ATTACHABLE),\n\
                 };\n",
            ),
            uapi: None,
        }
    }

    #[test]
    fn finds() {
        let progs = progs();
        let name = |wanted: &str| {
            progs
                .find(wanted)
                .map(|(ty, sec)| (ty.name(), sec.is_some()))
        };
        assert_eq!(name("xdp"), Some(("xdp".to_owned(), false)));
        assert_eq!(name("BPF_PROG_TYPE_XDP"), Some(("xdp".to_owned(), false)));
        assert_eq!(
            name("cg_sock_addr"),
            Some(("cgroup_sock_addr".to_owned(), false))
        );
        assert_eq!(
            name("cgroup/connect4"),
            Some(("cgroup_sock_addr".to_owned(), true))
        );
        assert_eq!(
            name("kprobe/do_unlinkat"),
            Some(("kprobe".to_owned(), true))
        );
        assert_eq!(name("SEC(\"xdp\")"), Some(("xdp".to_owned(), false)));
        assert_eq!(name("nope"), None);
        assert_eq!(
            context_types(&progs.types[2]),
            ["bpf_user_pt_regs_t", "struct pt_regs"]
        );
    }
}
