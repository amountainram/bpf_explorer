//! The data, for humans and as Markdown.

use crate::{
    model::*,
    output::{Cell, Fields, Render, Table, style, styled},
};
use std::fmt::Write as _;

mod drift;
mod graph;
mod highlight;
mod progs;

use highlight::{highlight_c, highlight_line};

impl Render for ProgramTypes {
    fn human(&self, out: &mut String) {
        let mut table = Table::new(vec!["NAME", "PROGRAM TYPE", "SECTIONS", "SUMMARY"]);
        for ty in &self.types {
            table.row(vec![
                Cell::styled(style::HEADER, ty.name),
                Cell::new(ty.program_type),
                Cell::new(ty.sections.join(" ")),
                Cell::new(ty.summary),
            ]);
        }
        table.render(out);
    }

    fn markdown(&self, out: &mut String) {
        out.push_str("# BPF program types\n\n");
        out.push_str("| Name | Program type | Sections | Summary |\n|---|---|---|---|\n");
        for ty in &self.types {
            let sections: Vec<String> = ty.sections.iter().map(|s| code(s)).collect();
            let _ = writeln!(
                out,
                "| [`{}`]({}) | `{}` | {} | {} |",
                ty.name,
                ty.docs,
                ty.program_type,
                sections.join(" "),
                escape(ty.summary)
            );
        }
    }
}

impl Render for HookList {
    fn human(&self, out: &mut String) {
        let mut table = Table::new(vec!["HOOK", "BPF", "SUMMARY"]);
        for hook in &self.hooks {
            let bpf_style = match hook.bpf {
                BpfStatus::Attachable | BpfStatus::Sleepable => style::NONE,
                BpfStatus::Disabled | BpfStatus::Unavailable => style::WARNING,
            };
            table.row(vec![
                Cell::styled(style::HEADER, &hook.name),
                Cell::styled(bpf_style, hook.bpf.as_str()),
                Cell::new(hook.summary.as_deref().map(plain).unwrap_or_default()),
            ]);
        }
        table.render(out);
    }

    fn markdown(&self, out: &mut String) {
        let _ = writeln!(out, "# LSM hooks at `{}`\n", self.git_ref);
        match &self.pattern {
            Some(pattern) => {
                let _ = write!(
                    out,
                    "{} of the {} hooks of `include/linux/lsm_hook_defs.h` match `{pattern}`.",
                    self.hooks.len(),
                    self.total
                );
            }
            None => {
                let _ = write!(
                    out,
                    "The {} hooks of `include/linux/lsm_hook_defs.h`.",
                    self.total
                );
            }
        }
        out.push_str(
            " BPF: whether a `BPF_PROG_TYPE_LSM` program can attach \
             (`sleepable`: also as `lsm.s/`).\n\n",
        );
        out.push_str("| Hook | BPF | Summary |\n|---|---|---|\n");
        for hook in &self.hooks {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} |",
                hook.name,
                hook.bpf.as_str(),
                hook.summary
                    .as_deref()
                    .map(inline_markdown)
                    .unwrap_or_default()
            );
        }
    }
}

impl Render for HookDoc {
    fn human(&self, out: &mut String) {
        let _ = write!(out, "{}", styled(style::TITLE, &self.name));
        if let Some(summary) = self.doc.as_ref().and_then(|doc| doc.summary.as_deref()) {
            let _ = write!(out, "  {}", inline_human(summary));
        }
        out.push_str("\n\n");

        let mut fields = Fields::default();
        fields.field("Hook", [highlight_line(&self.prototype)]);
        fields.field("Default", [self.default.clone()]);
        fields.field("Config", self.config.clone());
        fields.field("Group", self.doc.as_ref().and_then(|doc| doc.group.clone()));
        fields.field("Kernel", [self.git_ref.clone()]);
        fields.field("Defined", [location(&self.defined)]);
        if let Some(doc) = &self.doc {
            let documented = match &doc.function {
                Some(function) => format!("{} ({function})", location(&doc.location)),
                None => location(&doc.location),
            };
            fields.field("Documented", [documented]);
        }
        fields.render(out, 2);

        if !self.args.is_empty() {
            section(out, "Parameters");
            let width = self
                .args
                .iter()
                .map(|a| a.name.chars().count())
                .max()
                .unwrap_or(0);
            for arg in &self.args {
                let pad = width - arg.name.chars().count() + 2;
                let _ = write!(
                    out,
                    "  {}{}{}",
                    styled(style::CODE, &arg.name),
                    " ".repeat(pad),
                    highlight_line(&arg.ty)
                );
                if let Some(description) = &arg.description {
                    let _ = write!(
                        out,
                        "\n  {}{}",
                        " ".repeat(width + 2),
                        inline_human(description)
                    );
                }
                out.push('\n');
            }
        }

        match &self.doc {
            Some(doc) => {
                if !doc.description.is_empty() {
                    section(out, "Description");
                    for (i, paragraph) in doc.description.iter().enumerate() {
                        if i > 0 {
                            out.push('\n');
                        }
                        for line in paragraph.lines() {
                            let _ = writeln!(out, "  {}", inline_human(line));
                        }
                    }
                }
                if let Some(returns) = &doc.returns {
                    section(out, "Returns");
                    let _ = writeln!(out, "  {}", inline_human(returns));
                }
            }
            None => {
                section(out, "Description");
                let _ = writeln!(
                    out,
                    "  {}",
                    styled(
                        style::LABEL,
                        "not documented in the kernel sources at this ref"
                    )
                );
            }
        }

        section(out, "BPF");
        let bpf = &self.bpf;
        let mut fields = Fields::default();
        fields.field(
            "Program",
            [format!("{} ({})", bpf.program_type, bpf.attach_type)],
        );
        match bpf.status {
            BpfStatus::Disabled => fields.field(
                "Attach",
                [styled(
                    style::WARNING,
                    "refused: the hook is in bpf_lsm_disabled_hooks",
                )],
            ),
            BpfStatus::Unavailable => fields.field(
                "Attach",
                [styled(
                    style::WARNING,
                    "no BPF LSM at this ref (it came in v5.7)",
                )],
            ),
            _ => fields.field("Sections", bpf.sections.clone()),
        }
        fields.field(
            "Sleepable",
            bpf.sleepable
                .map(|s| if s { "yes: lsm.s/ too" } else { "no" }.to_owned()),
        );
        fields.field(
            "Arguments",
            bpf.trusted_args.map(|trusted| {
                if trusted {
                    "trusted pointers"
                } else {
                    "untrusted pointers: not for kfuncs that need trusted arguments"
                }
                .to_owned()
            }),
        );
        fields.field("Return", [bpf.return_values.clone()]);
        fields.render(out, 2);
        if let Some(program) = &bpf.program {
            out.push('\n');
            highlight_c(program, 2, out);
        }

        skips_human(&self.bpf.skips, out);
        toctou_human(&self.toctou, out);
        types_human(&self.types, out);
        references_human(&self.references, out);
    }

    fn markdown(&self, out: &mut String) {
        let _ = writeln!(out, "# `{}`\n", self.name);
        if let Some(summary) = self.doc.as_ref().and_then(|doc| doc.summary.as_deref()) {
            let _ = writeln!(out, "> {}\n", inline_markdown(summary));
        }
        let _ = writeln!(out, "```c\n{};\n```\n", self.prototype);

        out.push_str("| | |\n|---|---|\n");
        let _ = writeln!(out, "| Default | `{}` |", self.default);
        if let Some(config) = &self.config {
            let _ = writeln!(out, "| Config | `{}` |", config);
        }
        if let Some(group) = self.doc.as_ref().and_then(|doc| doc.group.as_deref()) {
            let _ = writeln!(out, "| Group | {} |", escape(group));
        }
        let _ = writeln!(out, "| Kernel | `{}` |", self.git_ref);
        let _ = writeln!(out, "| Defined | {} |", link(&self.defined));
        if let Some(doc) = &self.doc {
            let _ = write!(out, "| Documented | {}", link(&doc.location));
            if let Some(function) = &doc.function {
                let _ = write!(out, " (`{function}`)");
            }
            out.push_str(" |\n");
        }
        out.push('\n');

        if !self.args.is_empty() {
            out.push_str("## Parameters\n\n| Name | Type | Description |\n|---|---|---|\n");
            for arg in &self.args {
                let _ = writeln!(
                    out,
                    "| `{}` | `{}` | {} |",
                    arg.name,
                    arg.ty,
                    arg.description
                        .as_deref()
                        .map(inline_markdown)
                        .unwrap_or_default()
                );
            }
            out.push('\n');
        }

        out.push_str("## Description\n\n");
        match &self.doc {
            Some(doc) => {
                for paragraph in &doc.description {
                    for line in paragraph.lines() {
                        let _ = writeln!(out, "{}", inline_markdown(line.trim()));
                    }
                    out.push('\n');
                }
                if let Some(returns) = &doc.returns {
                    let _ = writeln!(out, "**Returns:** {}\n", inline_markdown(returns));
                }
            }
            None => out.push_str("_Not documented in the kernel sources at this ref._\n\n"),
        }

        let bpf = &self.bpf;
        out.push_str("## BPF\n\n");
        let _ = writeln!(
            out,
            "- Program type: `{}` (`{}`)",
            bpf.program_type, bpf.attach_type
        );
        match bpf.status {
            BpfStatus::Disabled => {
                out.push_str("- **Cannot attach**: the hook is in `bpf_lsm_disabled_hooks`\n")
            }
            BpfStatus::Unavailable => {
                out.push_str("- **No BPF LSM** at this ref: it came in v5.7\n")
            }
            _ => {
                let sections: Vec<String> = bpf.sections.iter().map(|s| code(s)).collect();
                let _ = writeln!(out, "- Sections: {}", sections.join(", "));
            }
        }
        if let Some(sleepable) = bpf.sleepable {
            let _ = writeln!(
                out,
                "- Sleepable: {}",
                if sleepable { "yes, `lsm.s/` too" } else { "no" }
            );
        }
        if let Some(trusted) = bpf.trusted_args {
            let _ = writeln!(
                out,
                "- Arguments: {}",
                if trusted {
                    "trusted pointers"
                } else {
                    "untrusted pointers, not for kfuncs that need trusted arguments"
                }
            );
        }
        let _ = writeln!(out, "- Return: {}", escape(&bpf.return_values));
        if let Some(program) = &bpf.program {
            let _ = writeln!(out, "\n```c\n{program}\n```");
        }
        out.push('\n');

        skips_markdown(&self.bpf.skips, out);
        toctou_markdown(&self.toctou, out);
        types_markdown(&self.types, out);
        references_markdown(&self.references, out);
    }
}

impl Render for TracepointList {
    fn human(&self, out: &mut String) {
        let mut table = Table::new(vec!["TRACEPOINT", "SYSTEM", "KIND", "HEADER"]);
        for tp in &self.tracepoints {
            let kind = match (tp.event, tp.faultable) {
                (true, false) => "event",
                (true, true) => "event, faultable",
                (false, false) => "bare",
                (false, true) => "bare, faultable",
            };
            table.row(vec![
                Cell::styled(style::HEADER, &tp.name),
                Cell::new(tp.system.as_deref().unwrap_or("")),
                Cell::new(kind),
                Cell::styled(style::LABEL, &tp.path),
            ]);
        }
        table.render(out);
    }

    fn markdown(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "# Tracepoints at `{}` on {}\n",
            self.git_ref, self.arch
        );
        match &self.pattern {
            Some(pattern) => {
                let _ = write!(
                    out,
                    "{} of the {} tracepoints of {} trace headers match `{pattern}`.",
                    self.tracepoints.len(),
                    self.total,
                    self.headers
                );
            }
            None => {
                let _ = write!(
                    out,
                    "The {} tracepoints of {} trace headers.",
                    self.total, self.headers
                );
            }
        }
        out.push_str(
            " Attach with `SEC(\"tp_btf/<tracepoint>\")`; events are in tracefs too, \
             bare tracepoints only for BPF and modules.\n\n",
        );
        out.push_str("| Tracepoint | System | Kind | Header | Summary |\n|---|---|---|---|---|\n");
        for tp in &self.tracepoints {
            let _ = writeln!(
                out,
                "| `{}` | {} | {}{} | `{}` | {} |",
                tp.name,
                tp.system.as_deref().map(code).unwrap_or_default(),
                if tp.event { "event" } else { "bare" },
                if tp.faultable { ", faultable" } else { "" },
                tp.path,
                tp.summary.as_deref().map(escape).unwrap_or_default()
            );
        }
    }
}

impl Render for TracepointDoc {
    fn human(&self, out: &mut String) {
        let _ = write!(out, "{}", styled(style::TITLE, &self.name));
        if let Some(first) = self.comment.as_deref().and_then(|c| c.lines().next()) {
            let _ = write!(out, "  {first}");
        }
        out.push_str("\n\n");

        let mut fields = Fields::default();
        fields.field("Tracepoint", [highlight_line(&self.prototype)]);
        fields.field("Declared", [self.declared_by.clone()]);
        fields.field(
            "Event",
            [match &self.event {
                Some(event) => format!("{event} in tracefs"),
                None => styled(
                    style::LABEL,
                    "none: a bare tracepoint, for BPF and modules only",
                ),
            }],
        );
        fields.field("Class", self.class.clone());
        fields.field("Config", self.config.clone());
        fields.field("Kernel", [format!("{} on {}", self.git_ref, self.arch)]);
        fields.field("Defined", [location(&self.defined)]);
        fields.field("Also in", self.also_defined.iter().map(location));
        fields.render(out, 2);

        if let Some(comment) = &self.comment
            && comment.lines().count() > 1
        {
            section(out, "Description");
            for line in comment.lines() {
                let _ = writeln!(out, "  {}", inline_human(line));
            }
        }

        if !self.args.is_empty() {
            section(out, "Parameters");
            let width = self
                .args
                .iter()
                .map(|a| a.name.chars().count())
                .max()
                .unwrap_or(0);
            for arg in &self.args {
                let pad = width - arg.name.chars().count() + 2;
                let _ = writeln!(
                    out,
                    "  {}{}{}",
                    styled(style::CODE, &arg.name),
                    " ".repeat(pad),
                    highlight_line(&arg.ty)
                );
            }
        }

        section(out, "BPF");
        let bpf = &self.bpf;
        let mut fields = Fields::default();
        fields.field(
            "Program",
            [format!("{} ({})", bpf.program_type, bpf.attach_type)],
        );
        fields.field("Sections", bpf.sections.clone());
        fields.field(
            "Sleepable",
            [if bpf.sleepable {
                "yes: the tracepoint is faultable"
            } else {
                "no"
            }
            .to_owned()],
        );
        fields.field("Also", bpf.alternatives.clone());
        fields.field("Return", [bpf.return_values.to_owned()]);
        fields.render(out, 2);
        out.push('\n');
        highlight_c(&bpf.program, 2, out);

        if let Some(record) = &self.record {
            section(out, "Event record (TP_STRUCT__entry)");
            highlight_c(record, 2, out);
        }
        if let Some(format) = &self.format {
            section(out, "Event format (TP_printk)");
            highlight_c(format, 2, out);
        }

        skips_human(&self.bpf.skips, out);
        toctou_human(&self.toctou, out);
        types_human(&self.types, out);
        references_human(&self.references, out);
    }

    fn markdown(&self, out: &mut String) {
        let _ = writeln!(out, "# `{}`\n", self.name);
        if let Some(first) = self.comment.as_deref().and_then(|c| c.lines().next()) {
            let _ = writeln!(out, "> {}\n", inline_markdown(first));
        }
        let _ = writeln!(out, "```c\n{};\n```\n", self.prototype);

        out.push_str("| | |\n|---|---|\n");
        let _ = writeln!(out, "| Declared | `{}` |", self.declared_by);
        match &self.event {
            Some(event) => {
                let _ = writeln!(out, "| Event | `{event}` in tracefs |");
            }
            None => out.push_str("| Event | none: a bare tracepoint, for BPF and modules only |\n"),
        }
        if let Some(class) = &self.class {
            let _ = writeln!(out, "| Class | `{class}` |");
        }
        if let Some(config) = &self.config {
            let _ = writeln!(out, "| Config | `{config}` |");
        }
        let _ = writeln!(out, "| Kernel | `{}` on {} |", self.git_ref, self.arch);
        let _ = writeln!(out, "| Defined | {} |", link(&self.defined));
        for other in &self.also_defined {
            let _ = writeln!(out, "| Also in | {} |", link(other));
        }
        out.push('\n');

        if let Some(comment) = &self.comment
            && comment.lines().count() > 1
        {
            out.push_str("## Description\n\n");
            for line in comment.lines() {
                let _ = writeln!(out, "{}", inline_markdown(line));
            }
            out.push('\n');
        }

        if !self.args.is_empty() {
            out.push_str("## Parameters\n\n| Name | Type |\n|---|---|\n");
            for arg in &self.args {
                let _ = writeln!(out, "| `{}` | `{}` |", arg.name, arg.ty);
            }
            out.push('\n');
        }

        let bpf = &self.bpf;
        out.push_str("## BPF\n\n");
        let _ = writeln!(
            out,
            "- Program type: `{}` (`{}`)",
            bpf.program_type, bpf.attach_type
        );
        let sections: Vec<String> = bpf.sections.iter().map(|s| code(s)).collect();
        let _ = writeln!(out, "- Sections: {}", sections.join(", "));
        let _ = writeln!(
            out,
            "- Sleepable: {}",
            if bpf.sleepable {
                "yes, the tracepoint is faultable"
            } else {
                "no"
            }
        );
        for alternative in &bpf.alternatives {
            let _ = writeln!(out, "- Also: {}", escape(alternative));
        }
        let _ = writeln!(out, "- Return: {}", escape(bpf.return_values));
        let _ = writeln!(out, "\n```c\n{}\n```\n", bpf.program);

        if let Some(record) = &self.record {
            let _ = writeln!(
                out,
                "## Event record\n\n`TP_STRUCT__entry`: what `tp/` programs read.\n\n```c\n{record}\n```\n"
            );
        }
        if let Some(format) = &self.format {
            let _ = writeln!(
                out,
                "## Event format\n\n`TP_printk`:\n\n```c\n{format}\n```\n"
            );
        }

        skips_markdown(&self.bpf.skips, out);
        toctou_markdown(&self.toctou, out);
        types_markdown(&self.types, out);
        references_markdown(&self.references, out);
    }
}

/// The Types section: each definition, or why there is none.
fn types_human(types: &[TypeDoc], out: &mut String) {
    if types.is_empty() {
        return;
    }
    section(out, "Types");
    for (i, ty) in types.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let _ = write!(out, "{}", styled(style::HEADER, &ty.name));
        match (&ty.location, &ty.definition) {
            (Some(location), Some(definition)) => {
                let _ = writeln!(out, "  {}", styled(style::LABEL, self::location(location)));
                out.push('\n');
                highlight_c(definition, 0, out);
            }
            _ => {
                let why = ty.note.as_deref().unwrap_or("not found");
                let _ = writeln!(out, "  {}", styled(style::WARNING, why));
            }
        }
    }
}

fn types_markdown(types: &[TypeDoc], out: &mut String) {
    if types.is_empty() {
        return;
    }
    out.push_str("## Types\n\n");
    for ty in types {
        let _ = writeln!(out, "### `{}`\n", ty.name);
        match (&ty.location, &ty.definition) {
            (Some(location), Some(definition)) => {
                let _ = writeln!(out, "Defined in {}.\n", link(location));
                let _ = writeln!(out, "```c\n{definition}\n```\n");
            }
            _ => {
                let why = ty.note.as_deref().unwrap_or("not found");
                let _ = writeln!(out, "_{}._\n", escape(why));
            }
        }
    }
}

fn references_human(references: &[Link], out: &mut String) {
    section(out, "See also");
    let width = references
        .iter()
        .map(|l| l.title.chars().count())
        .max()
        .unwrap_or(0);
    for link in references {
        let pad = width - link.title.chars().count() + 2;
        let _ = writeln!(
            out,
            "  {}{}{}",
            link.title,
            " ".repeat(pad),
            styled(style::LABEL, &link.url)
        );
    }
}

fn references_markdown(references: &[Link], out: &mut String) {
    out.push_str("## See also\n\n");
    for link in references {
        let _ = writeln!(out, "- [{}]({})", escape(link.title), link.url);
    }
}

impl Render for Availability {
    fn human(&self, out: &mut String) {
        let tracepoints = self.kind == "tp_btf";
        let mut header = vec!["REF"];
        if tracepoints {
            header.push("ARCH");
        }
        header.extend(["THERE", "BPF", "PROTOTYPE", "NOTE"]);
        let mut table = Table::new(header);
        let mut last: Option<&str> = None;
        for row in &self.rows {
            let mut cells = vec![Cell::styled(style::HEADER, &row.git_ref)];
            if tracepoints {
                cells.push(Cell::new(row.arch.clone().unwrap_or_default()));
            }
            cells.push(if row.available {
                Cell::styled(style::SUCCESS, "yes")
            } else {
                Cell::styled(style::WARNING, "no")
            });
            cells.push(Cell::new(row.bpf.clone().unwrap_or_default()));
            // only when it changes: the matrix stays narrow
            let prototype = match (&row.prototype, last) {
                (Some(prototype), Some(last)) if prototype == last => {
                    Cell::styled(style::LABEL, "same")
                }
                (Some(prototype), _) => Cell::new(prototype.clone()),
                (None, _) => Cell::new(""),
            };
            cells.push(prototype);
            cells.push(Cell::styled(
                style::LABEL,
                row.note.clone().unwrap_or_default(),
            ));
            table.row(cells);
            if row.prototype.is_some() {
                last = row.prototype.as_deref();
            }
        }
        let _ = writeln!(
            out,
            "{}  {}\n",
            styled(style::TITLE, &self.name),
            styled(style::LABEL, self.kind)
        );
        table.render(out);
        if !self.changes.is_empty() {
            section(out, "Changes");
            for change in &self.changes {
                let _ = writeln!(out, "  {change}");
            }
        }
    }

    fn markdown(&self, out: &mut String) {
        let _ = writeln!(out, "# `{}` ({}) across kernels\n", self.name, self.kind);
        out.push_str(
            "| Ref | Arch | There | BPF | Prototype | Note |\n|---|---|---|---|---|---|\n",
        );
        for row in &self.rows {
            let prototype = match (&row.prototype, &row.defined) {
                (Some(prototype), Some(defined)) => format!("`{prototype}` {}", link(defined)),
                (Some(prototype), None) => format!("`{prototype}`"),
                _ => String::new(),
            };
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} | {} | {} |",
                row.git_ref,
                row.arch.as_deref().unwrap_or("any"),
                if row.available { "yes" } else { "no" },
                row.bpf.as_deref().unwrap_or(""),
                prototype,
                escape(row.note.as_deref().unwrap_or(""))
            );
        }
        if !self.changes.is_empty() {
            out.push_str("\n## Changes\n\n");
            for change in &self.changes {
                let _ = writeln!(out, "- {}", escape(change));
            }
        }
    }
}

/// Whether what a program reads is what the kernel uses.
/// Whether the kernel may skip the programs, per kind of section.
fn skips_human(skips: &[SkipDoc], out: &mut String) {
    if skips.is_empty() {
        return;
    }
    section(out, "Skipped");
    for skip in skips {
        let (answer, answer_style) = if skip.skipped {
            ("may be skipped", style::WARNING)
        } else {
            ("never skipped", style::SUCCESS)
        };
        let _ = writeln!(
            out,
            "  {}  {}",
            styled(style::CODE, skip.sections),
            styled(answer_style, answer)
        );
        let when = skip.when.strip_prefix("never: ").unwrap_or(&skip.when);
        for line in wrap(when, 74) {
            let _ = writeln!(out, "    {line}");
        }
        let place = [
            skip.counter.map(|counter| format!("misses: {counter}")),
            skip.defined.as_ref().map(location),
        ];
        for text in place.into_iter().flatten() {
            let _ = writeln!(out, "    {}", styled(style::LABEL, text));
        }
    }
}

fn skips_markdown(skips: &[SkipDoc], out: &mut String) {
    if skips.is_empty() {
        return;
    }
    out.push_str(
        "## Skipped\n\nWhether the kernel may skip a program without running it.\n\n\
         | Sections | Skipped | When | Misses | Decided in |\n|---|---|---|---|---|\n",
    );
    for skip in skips {
        let _ = writeln!(
            out,
            "| `{}` | {} | {} | {} | {} |",
            skip.sections,
            if skip.skipped { "**may be**" } else { "no" },
            escape(&skip.when),
            skip.counter.map(escape).unwrap_or_default(),
            skip.defined.as_ref().map(link).unwrap_or_default()
        );
    }
    out.push('\n');
}

fn toctou_human(toctou: &Toctou, out: &mut String) {
    section(out, "TOCTOU");
    let verdict_style = if toctou.user_memory.is_empty() {
        style::NONE
    } else {
        style::WARNING
    };
    for line in wrap(&toctou.verdict, 78) {
        let _ = writeln!(out, "  {}", styled(verdict_style, line));
    }
    for arg in &toctou.user_memory {
        let _ = writeln!(
            out,
            "  {}  {}",
            styled(style::CODE, &arg.arg),
            styled(style::LABEL, arg.why)
        );
    }
}

fn toctou_markdown(toctou: &Toctou, out: &mut String) {
    let _ = writeln!(
        out,
        "## TOCTOU

{}
",
        toctou.verdict
    );
    for arg in &toctou.user_memory {
        let _ = writeln!(out, "- `{}`: {}", arg.arg, arg.why);
    }
    if !toctou.user_memory.is_empty() {
        out.push('\n');
    }
}

/// `text` in lines of `width` at most, at spaces.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for word in text.split_whitespace() {
        match lines.last_mut() {
            Some(line) if line.chars().count() + 1 + word.chars().count() <= width => {
                line.push(' ');
                line.push_str(word);
            }
            _ => lines.push(word.to_owned()),
        }
    }
    lines
}

fn section(out: &mut String, title: &str) {
    let _ = writeln!(out, "\n{}", styled(style::HEADER, title));
}

fn location(location: &Location) -> String {
    format!("{}:{}", location.path, location.line)
}

fn link(location: &Location) -> String {
    format!("[`{}:{}`]({})", location.path, location.line, location.url)
}

fn code(text: &str) -> String {
    format!("`{text}`")
}

/// Kernel-doc markup: `@arg`, `%CONST`, `&struct name`, `func()`.
#[derive(Debug, PartialEq, Eq)]
enum Segment<'a> {
    Text(&'a str),
    Code(String),
}

fn segments(text: &str) -> Vec<Segment<'_>> {
    let bytes = text.as_bytes();
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let ident_end = |from: usize| {
        let mut end = from;
        while end < bytes.len() && is_ident(bytes[end]) {
            end += 1;
        }
        end
    };
    let mut segments = Vec::new();
    let mut text_start = 0;
    let mut i = 0;
    while i < bytes.len() {
        let at_word_start = i == 0 || !is_ident(bytes[i - 1]);
        let mut found: Option<(usize, String)> = None;
        match bytes[i] {
            b'@' | b'%' if bytes.get(i + 1).is_some_and(|&b| is_ident(b)) => {
                // `@bprm->cred->security`, `@sb.s_flags`
                let mut end = ident_end(i + 1);
                loop {
                    let rest = &text[end..];
                    let step = if rest.starts_with("->") {
                        2
                    } else if rest.starts_with('.') {
                        1
                    } else {
                        break;
                    };
                    if !bytes.get(end + step).is_some_and(|&b| is_ident(b)) {
                        break;
                    }
                    end = ident_end(end + step);
                }
                found = Some((end, text[i + 1..end].to_owned()));
            }
            b'&' => {
                for kind in ["struct ", "union ", "enum "] {
                    let start = i + 1 + kind.len();
                    if text[i + 1..].starts_with(kind)
                        && bytes.get(start).is_some_and(|&b| is_ident(b))
                    {
                        let end = ident_end(start);
                        found = Some((end, text[i + 1..end].to_owned()));
                    }
                }
            }
            b if at_word_start && is_ident(b) && !b.is_ascii_digit() => {
                let end = ident_end(i);
                if text[end..].starts_with("()") {
                    found = Some((end + 2, text[i..end + 2].to_owned()));
                } else {
                    i = end;
                    continue;
                }
            }
            _ => {}
        }
        match found {
            Some((end, code)) => {
                if text_start < i {
                    segments.push(Segment::Text(&text[text_start..i]));
                }
                segments.push(Segment::Code(code));
                i = end;
                text_start = end;
            }
            None => i += 1,
        }
    }
    if text_start < text.len() {
        segments.push(Segment::Text(&text[text_start..]));
    }
    segments
}

/// Kernel-doc text with its markup styled.
fn inline_human(text: &str) -> String {
    segments(text)
        .into_iter()
        .map(|segment| match segment {
            Segment::Text(text) => text.to_owned(),
            Segment::Code(code) => styled(style::CODE, code),
        })
        .collect()
}

/// Kernel-doc text with its markup dropped.
fn plain(text: &str) -> String {
    segments(text)
        .into_iter()
        .map(|segment| match segment {
            Segment::Text(text) => text.to_owned(),
            Segment::Code(code) => code,
        })
        .collect()
}

/// Kernel-doc text as Markdown: markup as code, the rest escaped.
fn inline_markdown(text: &str) -> String {
    segments(text)
        .into_iter()
        .map(|segment| match segment {
            Segment::Text(text) => escape(text),
            Segment::Code(code) => format!("`{code}`"),
        })
        .collect()
}

/// `text` as literal Markdown, also inside a table cell.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (i, c) in text.chars().enumerate() {
        match c {
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '|' => {
                out.push('\\');
                out.push(c);
            }
            '#' | '+' | '-' | '>' if i == 0 => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_doc_markup() {
        assert_eq!(
            segments("set @bprm->cred->security. Use %NULL, &struct file and fput()."),
            [
                Segment::Text("set "),
                Segment::Code("bprm->cred->security".to_owned()),
                Segment::Text(". Use "),
                Segment::Code("NULL".to_owned()),
                Segment::Text(", "),
                Segment::Code("struct file".to_owned()),
                Segment::Text(" and "),
                Segment::Code("fput()".to_owned()),
                Segment::Text("."),
            ]
        );
        assert_eq!(
            inline_markdown("file->f_flags & __FMODE_EXEC with @file."),
            "file->f\\_flags & \\_\\_FMODE\\_EXEC with `file`."
        );
    }
}
