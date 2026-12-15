//! `doc lsm`: the LSM hooks of `lsm_hook_defs.h`, their kernel-doc, and
//! what BPF may do with them (`bpf_lsm.c`).

use super::{Pattern, first_sentence, suggest, toctou, types, wrap_call};
use crate::{
    cli::ListArgs,
    error::{Error, Kind, Result},
    github::Source,
    kernel::{
        c,
        lsm::{self, BpfLsm, Doc, Hook},
    },
    model::*,
    output::Output,
};
use std::collections::HashMap;

/// The LSM sources of a ref, parsed.
pub(super) struct Lsm {
    pub(super) hooks: Vec<Hook>,
    /// `lsm_hooks.h` and `lsm_hook_defs.h`: where type lookups start.
    headers: Vec<(String, String)>,
    docs: HashMap<String, Doc>,
    /// `None` before the BPF LSM (v5.7).
    pub(super) bpf: Option<BpfLsm>,
}

impl Lsm {
    pub(super) fn load(source: &Source) -> Result<Self> {
        let mut files = source
            .fetch_all(&[lsm::DEFS, lsm::SECURITY_C, lsm::HOOKS_H, lsm::BPF_LSM_C])
            .into_iter();
        let mut next = || files.next().expect("one result per file");
        let (defs, security_c, hooks_h, bpf_lsm_c) = (next()?, next()?, next()?, next()?);

        let defs = defs.ok_or_else(|| Error::FileNotFound {
            path: lsm::DEFS.to_owned(),
            git_ref: source.git_ref().to_owned(),
            hint: Some("lsm_hook_defs.h, and the BPF LSM, came in v5.7: try a later --ref"),
        })?;
        let hooks = lsm::parse_defs(&defs);
        if hooks.is_empty() {
            return Err(Error::Parse {
                path: lsm::DEFS.to_owned(),
                what: "no LSM_HOOK() in it".to_owned(),
            });
        }
        // the old comments first: the kernel-doc of security.c wins
        let mut docs = hooks_h
            .as_deref()
            .map(|text| lsm::parse_legacy(text, &hooks))
            .unwrap_or_default();
        docs.extend(
            security_c
                .as_deref()
                .map(lsm::parse_kernel_doc)
                .unwrap_or_default(),
        );
        tracing::debug!(hooks = hooks.len(), docs = docs.len(), "parsed");
        // where the hooks are used: the header including their definitions,
        // and security.c, which calls them; with what they include
        let headers = hooks_h
            .into_iter()
            .map(|text| (lsm::HOOKS_H.to_owned(), text))
            .chain([(lsm::DEFS.to_owned(), defs)])
            .chain(
                security_c
                    .clone()
                    .map(|text| (lsm::SECURITY_C.to_owned(), text)),
            )
            .collect();
        Ok(Self {
            hooks,
            headers,
            docs,
            bpf: bpf_lsm_c.as_deref().map(BpfLsm::parse),
        })
    }

    pub(super) fn status(&self, hook: &str) -> BpfStatus {
        let Some(bpf) = &self.bpf else {
            return BpfStatus::Unavailable;
        };
        if bpf.in_set("bpf_lsm_disabled_hooks", hook) == Some(true) {
            BpfStatus::Disabled
        } else if bpf.in_set("sleepable_lsm_hooks", hook) == Some(true) {
            BpfStatus::Sleepable
        } else {
            BpfStatus::Attachable
        }
    }
}

pub(super) fn list(source: &Source, args: &ListArgs, output: &Output) -> Result<HookList> {
    let lsm = Lsm::load(source)?;
    let pattern = args.pattern.as_deref().map(Pattern::new);
    let hooks: Vec<HookEntry> = lsm
        .hooks
        .iter()
        .filter(|hook| {
            let Some(pattern) = &pattern else {
                return true;
            };
            pattern.matches_name(&hook.name)
                || args.docs
                    && lsm.docs.get(&hook.name).is_some_and(|doc| {
                        doc.summary
                            .iter()
                            .chain(&doc.description)
                            .chain(doc.returns.iter())
                            .chain(doc.params.iter().map(|(_, text)| text))
                            .any(|text| pattern.matches_text(text))
                    })
        })
        .map(|hook| {
            let doc = lsm.docs.get(&hook.name);
            HookEntry {
                name: hook.name.clone(),
                prototype: hook.prototype(),
                summary: doc.and_then(|doc| {
                    doc.summary
                        .clone()
                        .or_else(|| doc.description.first().map(|p| first_sentence(p)))
                }),
                bpf: lsm.status(&hook.name),
            }
        })
        .collect();
    let total = lsm.hooks.len();
    match &args.pattern {
        Some(pattern) if hooks.is_empty() => {
            return Err(Error::NoMatch {
                kind: Kind::Lsm,
                pattern: pattern.clone(),
                git_ref: source.git_ref().to_owned(),
                docs: args.docs,
            });
        }
        Some(pattern) => crate::output::status(
            output.quiet(),
            format_args!("{} of {total} hooks match \"{pattern}\"", hooks.len()),
        ),
        None => crate::output::status(
            output.quiet(),
            format_args!("{total} hooks at {}", source.git_ref()),
        ),
    }
    Ok(HookList {
        git_ref: source.git_ref().to_owned(),
        pattern: args.pattern.clone(),
        total,
        hooks,
    })
}

/// `file_open` from `lsm/file_open`, `lsm.s/file_open`, `security_file_open`
/// or `bpf_lsm_file_open`.
pub(super) fn hook_name(name: &str) -> &str {
    let name = name.trim();
    let name = name.rsplit('/').next().unwrap_or(name);
    name.strip_prefix("security_")
        .or_else(|| name.strip_prefix("bpf_lsm_"))
        .unwrap_or(name)
}

pub(super) fn describe(source: &Source, arch: &str, name: &str) -> Result<HookDoc> {
    let lsm = Lsm::load(source)?;
    let wanted = hook_name(name);
    let Some(hook) = lsm.hooks.iter().find(|hook| hook.name == wanted) else {
        return Err(Error::HookNotFound {
            kind: Kind::Lsm,
            name: name.to_owned(),
            git_ref: source.git_ref().to_owned(),
            suggestions: suggest(wanted, lsm.hooks.iter().map(|h| h.name.as_str())),
        });
    };
    let doc = lsm.docs.get(&hook.name);

    // parameters: by name, else by position when the counts agree
    let positional = doc.is_some_and(|doc| doc.params.len() == hook.args.len());
    let args = hook
        .args
        .iter()
        .enumerate()
        .map(|(i, arg)| {
            let description = doc.and_then(|doc| {
                doc.params
                    .iter()
                    .find(|(name, _)| *name == arg.name)
                    .or_else(|| positional.then(|| &doc.params[i]))
                    .map(|(_, text)| text.clone())
                    .filter(|text| !text.is_empty())
            });
            ArgDoc {
                name: arg.name.clone(),
                ty: arg.ty.clone(),
                description,
            }
        })
        .collect();

    let bpf = bpf_doc(&lsm, hook);
    let skips = {
        use crate::kernel::skips::Runner;
        let mut runners = vec![Runner::Lsm];
        if bpf.sleepable == Some(true) {
            runners.push(Runner::LsmSleepable);
        }
        super::skips(source, &runners)?
    };
    let types = types::resolve(
        source,
        arch,
        lsm.headers.clone(),
        &c::named_types(&hook.args),
    );

    Ok(HookDoc {
        name: hook.name.clone(),
        git_ref: source.git_ref().to_owned(),
        prototype: hook.prototype(),
        returns_type: hook.ret.clone(),
        default: hook.default.clone(),
        args,
        config: (!hook.config.is_empty()).then(|| hook.config.join(" && ")),
        defined: Location {
            path: lsm::DEFS.to_owned(),
            line: hook.line,
            url: source.blob_url(lsm::DEFS, Some(hook.line)),
        },
        doc: doc.map(|doc| HookText {
            summary: doc.summary.clone(),
            description: doc.description.clone(),
            returns: doc.returns.clone(),
            function: doc.function.clone(),
            group: doc.group.clone(),
            location: Location {
                path: doc.path.to_owned(),
                line: doc.line,
                url: source.blob_url(doc.path, Some(doc.line)),
            },
        }),
        bpf: BpfDoc { skips, ..bpf },
        toctou: toctou(&hook.name, &hook.args, true),
        types,
        references: vec![
            Link {
                title: "BPF_PROG_TYPE_LSM on docs.ebpf.io",
                url: LSM_DOCS.to_owned(),
            },
            Link {
                title: "LSM BPF programs in the kernel documentation",
                url: LSM_KERNEL_DOCS.to_owned(),
            },
            Link {
                title: "kernel/bpf/bpf_lsm.c",
                url: source.blob_url(lsm::BPF_LSM_C, None),
            },
        ],
    })
}

fn bpf_doc(lsm: &Lsm, hook: &Hook) -> BpfDoc {
    let status = lsm.status(&hook.name);
    let bpf = lsm.bpf.as_ref();
    let sleepable = bpf.and_then(|bpf| bpf.in_set("sleepable_lsm_hooks", &hook.name));
    let trusted_args = bpf
        .and_then(|bpf| bpf.in_set("untrusted_lsm_hooks", &hook.name))
        .map(|untrusted| !untrusted);
    let is_void = hook.ret == "void";
    let is_bool = bpf.and_then(|bpf| bpf.in_set("bool_lsm_hooks", &hook.name)) == Some(true);
    let enforced = bpf.is_some_and(|bpf| bpf.retval_range);

    let return_values = if is_void {
        "ignored: the hook returns void (return 0)".to_owned()
    } else if is_bool {
        "0 or 1, as the hook returns a boolean (enforced by the verifier)".to_owned()
    } else if enforced {
        "0 to allow, a negative errno (e.g. -EPERM) to deny (enforced by the verifier)".to_owned()
    } else {
        "0 to allow, a negative errno (e.g. -EPERM) to deny".to_owned()
    };

    let mut sections = Vec::new();
    if !matches!(status, BpfStatus::Disabled | BpfStatus::Unavailable) {
        sections.push(format!("lsm/{}", hook.name));
        if sleepable == Some(true) {
            sections.push(format!("lsm.s/{}", hook.name));
        }
    }

    let program = sections.first().map(|section| {
        let mut args: Vec<String> = std::iter::once(hook.name.clone())
            .chain(hook.args.iter().map(lsm::Arg::declaration))
            .collect();
        let body = if is_void {
            "\treturn 0;\n".to_owned()
        } else {
            // the trampoline passes the verdict so far as a last argument
            args.push("int ret".to_owned());
            "\t/* ret: what the previous BPF LSM program returned, 0 if none */\n\
             \tif (ret != 0)\n\t\treturn ret;\n\n\treturn 0;\n"
                .to_owned()
        };
        format!(
            "SEC(\"{section}\")\n{}\n{{\n{body}}}",
            wrap_call("int BPF_PROG(", &args, ")", 80)
        )
    });

    BpfDoc {
        status,
        program_type: "BPF_PROG_TYPE_LSM",
        attach_type: "BPF_LSM_MAC",
        sections,
        sleepable,
        trusted_args,
        return_values,
        program,
        skips: Vec::new(),
    }
}

/// `doc avail`: the hook at this ref.
pub(super) fn avail_row(source: &Source, name: &str, row: &mut AvailRow) -> Result<()> {
    let lsm = match Lsm::load(source) {
        Ok(lsm) => lsm,
        Err(Error::FileNotFound { .. }) => {
            row.note = Some("no BPF LSM: lsm_hook_defs.h came in v5.7".to_owned());
            return Ok(());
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hook_names() {
        for name in [
            "file_open",
            "lsm/file_open",
            "lsm.s/file_open",
            "security_file_open",
            "bpf_lsm_file_open",
        ] {
            assert_eq!(hook_name(name), "file_open");
        }
    }
}
