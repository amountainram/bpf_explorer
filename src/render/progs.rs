//! The program types, kernel functions and struct_ops, for humans and as
//! Markdown; and the listings and docs of every kind, dispatched.

use super::{
    code, escape, highlight_c, highlight_line, inline_human, inline_markdown, link, location,
    references_human, references_markdown, section, skips_human, skips_markdown, toctou_human,
    toctou_markdown, types_human, types_markdown, wrap,
};
use crate::{
    model::*,
    output::{Cell, Fields, Render, Table, style, styled},
};
use std::fmt::Write as _;

impl Render for Listing {
    fn human(&self, out: &mut String) {
        match self {
            Self::Lsm(list) => list.human(out),
            Self::TpBtf(list) => list.human(out),
            Self::Fn(list) => list.human(out),
            Self::StructOps(list) => list.human(out),
            Self::Prog(list) => list.human(out),
        }
    }

    fn markdown(&self, out: &mut String) {
        match self {
            Self::Lsm(list) => list.markdown(out),
            Self::TpBtf(list) => list.markdown(out),
            Self::Fn(list) => list.markdown(out),
            Self::StructOps(list) => list.markdown(out),
            Self::Prog(list) => list.markdown(out),
        }
    }
}

impl Render for Described {
    fn human(&self, out: &mut String) {
        match self {
            Self::Lsm(doc) => doc.human(out),
            Self::TpBtf(doc) => doc.human(out),
            Self::Fn(doc) => doc.human(out),
            Self::StructOps(doc) => doc.human(out),
            Self::Prog(doc) => doc.human(out),
        }
    }

    fn markdown(&self, out: &mut String) {
        match self {
            Self::Lsm(doc) => doc.markdown(out),
            Self::TpBtf(doc) => doc.markdown(out),
            Self::Fn(doc) => doc.markdown(out),
            Self::StructOps(doc) => doc.markdown(out),
            Self::Prog(doc) => doc.markdown(out),
        }
    }
}

/// A paragraph, wrapped and indented.
fn paragraph_human(text: &str, out: &mut String) {
    for line in text.lines() {
        if line.trim().is_empty() {
            out.push('\n');
            continue;
        }
        for line in wrap(line, 78) {
            let _ = writeln!(out, "  {}", inline_human(&line));
        }
    }
}

/// `allowed` sections in the default style, the others in warning.
fn verdict(allowed: bool) -> (&'static str, anstyle::Style) {
    if allowed {
        ("yes", style::SUCCESS)
    } else {
        ("no", style::WARNING)
    }
}

impl Render for ProgList {
    fn human(&self, out: &mut String) {
        let mut table = Table::new(vec!["TYPE", "CONTEXT", "SECTIONS", "SUMMARY"]);
        for ty in &self.types {
            let mut sections = ty.sections.clone();
            if sections.len() > 4 {
                let more = sections.len() - 3;
                sections.truncate(3);
                sections.push(format!("+{more}"));
            }
            table.row(vec![
                Cell::styled(style::HEADER, &ty.name),
                Cell::new(&ty.context),
                Cell::new(sections.join(" ")),
                Cell::new(ty.summary.unwrap_or_default()),
            ]);
        }
        table.render(out);
    }

    fn markdown(&self, out: &mut String) {
        let _ = writeln!(out, "# BPF program types at `{}`\n", self.git_ref);
        match &self.pattern {
            Some(pattern) => {
                let _ = writeln!(
                    out,
                    "{} of the {} program types of `include/linux/bpf_types.h` match `{pattern}`.\n",
                    self.types.len(),
                    self.total
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "The {} program types of `include/linux/bpf_types.h`, and their libbpf \
                     `SEC()` names.\n",
                    self.total
                );
            }
        }
        out.push_str(
            "| Type | Program type | Context | Sections | Summary |\n|---|---|---|---|---|\n",
        );
        for ty in &self.types {
            let sections: Vec<String> = ty.sections.iter().map(|s| code(s)).collect();
            let _ = writeln!(
                out,
                "| `{}` | `{}` | `{}` | {} | {} |",
                ty.name,
                ty.program_type,
                ty.context,
                sections.join(" "),
                escape(ty.summary.unwrap_or_default())
            );
        }
    }
}

impl Render for ProgDoc {
    fn human(&self, out: &mut String) {
        let _ = write!(out, "{}", styled(style::TITLE, &self.program_type));
        if let Some(summary) = self.summary {
            let _ = write!(out, "  {summary}");
        }
        out.push_str("\n\n");

        let mut fields = Fields::default();
        fields.field("Section", self.section.clone());
        fields.field("Context", [highlight_line(&self.context)]);
        fields.field("Kernel", [highlight_line(&self.kernel_context)]);
        fields.field("Config", self.config.clone());
        fields.field("Ref", [self.git_ref.clone()]);
        fields.field("Defined", [location(&self.defined)]);
        fields.render(out, 2);

        if let Some(runs) = self.runs {
            section(out, "Runs");
            paragraph_human(runs, out);
        }
        if let Some(returns) = self.return_values {
            section(out, "Returns");
            paragraph_human(returns, out);
            if !self.return_codes.is_empty() {
                let _ = writeln!(
                    out,
                    "  {}",
                    styled(style::CODE, self.return_codes.join("  "))
                );
            }
            if let Some(can_deny) = self.can_deny {
                let (text, style) = if can_deny {
                    ("can deny, or drop", style::DENY)
                } else {
                    ("observes, or acts beside the kernel", style::OBSERVE)
                };
                let _ = writeln!(out, "  {}", styled(style, text));
            }
        }

        if !self.sections.is_empty() {
            section(out, "Sections");
            let mut table = Table::new(vec!["SEC()", "ATTACH TYPE", "FLAGS", "NOTE"]);
            for sec in &self.sections {
                let highlight = self.section.as_deref().is_some_and(|wanted| {
                    sec.section == wanted
                        || sec
                            .section
                            .strip_suffix("/<target>")
                            .is_some_and(|prefix| wanted.starts_with(&format!("{prefix}/")))
                });
                let flags: Vec<&str> = sec
                    .flags
                    .iter()
                    .map(|flag| flag.trim_start_matches("SEC_"))
                    .collect();
                table.row(vec![
                    Cell::styled(
                        if highlight { style::TITLE } else { style::CODE },
                        &sec.section,
                    ),
                    Cell::new(sec.attach_type.as_deref().unwrap_or("-")),
                    Cell::styled(style::LABEL, flags.join(" ").to_lowercase()),
                    Cell::new(sec.note.as_deref().unwrap_or_default()),
                ]);
            }
            let mut text = String::new();
            table.render(&mut text);
            for line in text.lines() {
                let _ = writeln!(out, "  {line}");
            }
        } else {
            section(out, "Sections");
            let _ = writeln!(
                out,
                "  {}",
                styled(style::LABEL, "none in libbpf's section_defs[] at this ref")
            );
        }

        skips_human(&self.skips, out);
        if let Some(toctou) = self.toctou {
            section(out, "TOCTOU");
            paragraph_human(toctou, out);
        }
        if let Some(command) = &self.attach_points {
            section(out, "Attach points");
            let _ = writeln!(out, "  {}", styled(style::CODE, command));
        }
        types_human(&self.types, out);
        references_human(&self.references, out);
    }

    fn markdown(&self, out: &mut String) {
        let _ = writeln!(out, "# `{}`\n", self.program_type);
        if let Some(summary) = self.summary {
            let _ = writeln!(out, "> {}\n", escape(summary));
        }
        out.push_str("| | |\n|---|---|\n");
        if let Some(section) = &self.section {
            let _ = writeln!(out, "| Section | `{section}` |");
        }
        let _ = writeln!(out, "| Context | `{}` |", self.context);
        let _ = writeln!(out, "| Kernel context | `{}` |", self.kernel_context);
        if let Some(config) = &self.config {
            let _ = writeln!(out, "| Config | `{config}` |");
        }
        let _ = writeln!(out, "| Kernel | `{}` |", self.git_ref);
        let _ = writeln!(out, "| Defined | {} |\n", link(&self.defined));

        if let Some(runs) = self.runs {
            let _ = writeln!(out, "## Runs\n\n{}\n", escape(runs));
        }
        if let Some(returns) = self.return_values {
            let _ = writeln!(out, "## Returns\n\n{}\n", escape(returns));
            if !self.return_codes.is_empty() {
                let codes: Vec<String> = self.return_codes.iter().map(|c| code(c)).collect();
                let _ = writeln!(out, "Values: {}\n", codes.join(", "));
            }
            if let Some(can_deny) = self.can_deny {
                let _ = writeln!(
                    out,
                    "{}\n",
                    if can_deny {
                        "**Can deny**, or drop."
                    } else {
                        "**Observes**, or acts beside the kernel."
                    }
                );
            }
        }
        out.push_str("## Sections\n\n");
        if self.sections.is_empty() {
            out.push_str("_None in libbpf's `section_defs[]` at this ref._\n\n");
        } else {
            out.push_str("| `SEC()` | Attach type | Flags | Note |\n|---|---|---|---|\n");
            for sec in &self.sections {
                let flags: Vec<String> = sec.flags.iter().map(|f| code(f)).collect();
                let _ = writeln!(
                    out,
                    "| [`{}`]({}) | {} | {} | {} |",
                    sec.section,
                    sec.defined.url,
                    sec.attach_type.as_deref().map(code).unwrap_or_default(),
                    flags.join(" "),
                    sec.note.as_deref().map(escape).unwrap_or_default()
                );
            }
            out.push('\n');
        }
        skips_markdown(&self.skips, out);
        if let Some(toctou) = self.toctou {
            let _ = writeln!(out, "## TOCTOU\n\n{}\n", escape(toctou));
        }
        if let Some(command) = &self.attach_points {
            let _ = writeln!(out, "## Attach points\n\n`{command}`\n");
        }
        types_markdown(&self.types, out);
        references_markdown(&self.references, out);
    }
}

impl Render for FunctionList {
    fn human(&self, out: &mut String) {
        let mut table = Table::new(vec!["FUNCTION", "KIND", "ATTACH", "DEFINED"]);
        for function in &self.functions {
            let attach = if function.attach.is_empty() {
                Cell::styled(style::WARNING, "none")
            } else {
                Cell::new(function.attach.join(" "))
            };
            table.row(vec![
                Cell::styled(style::HEADER, &function.name),
                Cell::new(function.kind),
                attach,
                Cell::styled(style::LABEL, location(&function.defined)),
            ]);
        }
        table.render(out);
    }

    fn markdown(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "# Kernel functions matching `{}` at `{}`\n",
            self.pattern, self.git_ref
        );
        let _ = writeln!(
            out,
            "In {} files. Attach: the attach points the sources allow.\n",
            self.files
        );
        out.push_str("| Function | Kind | Attach | Defined |\n|---|---|---|---|\n");
        for function in &self.functions {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} |",
                function.name,
                function.kind,
                function.attach.join(", "),
                link(&function.defined)
            );
        }
    }
}

impl Render for FunctionDoc {
    fn human(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "{}  {}\n",
            styled(style::TITLE, &self.name),
            styled(style::LABEL, self.kind)
        );
        let mut fields = Fields::default();
        fields.field("Function", [highlight_line(&self.prototype)]);
        if !self.attributes.is_empty() {
            fields.field("Attributes", [self.attributes.join(" ")]);
        }
        fields.field(
            "Injection",
            self.error_injection
                .as_ref()
                .map(|ty| format!("ALLOW_ERROR_INJECTION ({ty})")),
        );
        fields.field("Kernel", [format!("{} ({})", self.git_ref, self.arch)]);
        fields.field("Defined", [location(&self.defined)]);
        fields.render(out, 2);

        if let Some(comment) = &self.comment {
            section(out, "Comment");
            paragraph_human(comment, out);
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

        section(out, "Attach");
        let width = self
            .attach
            .iter()
            .map(|point| point.section.chars().count())
            .max()
            .unwrap_or(0);
        for point in &self.attach {
            let (answer, answer_style) = verdict(point.allowed);
            let pad = width - point.section.chars().count() + 2;
            let _ = writeln!(
                out,
                "  {}{}{}  {}",
                styled(
                    if point.allowed {
                        style::CODE
                    } else {
                        style::LABEL
                    },
                    &point.section
                ),
                " ".repeat(pad),
                styled(answer_style, format!("{answer:<3}")),
                styled(style::LABEL, &point.why)
            );
        }
        let _ = writeln!(
            out,
            "  {}",
            styled(
                style::LABEL,
                format!(
                    "in the running kernel's BTF? bpftool btf dump file /sys/kernel/btf/vmlinux \
                     | grep -w {}",
                    self.name
                )
            )
        );

        skips_human(&self.skips, out);
        toctou_human(&self.toctou, out);
        types_human(&self.types, out);
        references_human(&self.references, out);
    }

    fn markdown(&self, out: &mut String) {
        let _ = writeln!(out, "# `{}`\n", self.name);
        let _ = writeln!(out, "```c\n{}\n```\n", self.prototype);
        out.push_str("| | |\n|---|---|\n");
        let _ = writeln!(out, "| Kind | {} |", self.kind);
        if !self.attributes.is_empty() {
            let attributes: Vec<String> = self.attributes.iter().map(|a| code(a)).collect();
            let _ = writeln!(out, "| Attributes | {} |", attributes.join(" "));
        }
        if let Some(ty) = &self.error_injection {
            let _ = writeln!(out, "| Error injection | `{ty}` |");
        }
        let _ = writeln!(out, "| Kernel | `{}` ({}) |", self.git_ref, self.arch);
        let _ = writeln!(out, "| Defined | {} |\n", link(&self.defined));
        if let Some(comment) = &self.comment {
            out.push_str("## Comment\n\n");
            for line in comment.lines() {
                let _ = writeln!(out, "{}", inline_markdown(line.trim()));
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
        out.push_str("## Attach\n\n| Section | Allowed | Why |\n|---|---|---|\n");
        for point in &self.attach {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} |",
                point.section,
                if point.allowed { "yes" } else { "**no**" },
                escape(&point.why)
            );
        }
        out.push_str(&format!(
            "\nIn the running kernel's BTF? \
                 `bpftool btf dump file /sys/kernel/btf/vmlinux | grep -w {}`\n\n",
            self.name
        ));
        skips_markdown(&self.skips, out);
        toctou_markdown(&self.toctou, out);
        types_markdown(&self.types, out);
        references_markdown(&self.references, out);
    }
}

impl Render for StructOpsList {
    fn human(&self, out: &mut String) {
        let mut table = Table::new(vec!["STRUCT", "OPS", "REGISTERED", "SUMMARY"]);
        for ty in &self.types {
            table.row(vec![
                Cell::styled(style::HEADER, &ty.name),
                Cell::new(ty.ops.map(|ops| ops.to_string()).unwrap_or("?".to_owned())),
                Cell::styled(style::LABEL, location(&ty.registered)),
                Cell::new(ty.summary.as_deref().map(super::plain).unwrap_or_default()),
            ]);
        }
        table.render(out);
    }

    fn markdown(&self, out: &mut String) {
        let _ = writeln!(out, "# struct_ops types at `{}`\n", self.git_ref);
        let _ = writeln!(
            out,
            "The kernel structs a `BPF_PROG_TYPE_STRUCT_OPS` program implements ({} \
             registered).\n",
            self.total
        );
        out.push_str("| Struct | Ops | Registered | Summary |\n|---|---|---|---|\n");
        for ty in &self.types {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} |",
                ty.name,
                ty.ops.map(|ops| ops.to_string()).unwrap_or("?".to_owned()),
                link(&ty.registered),
                ty.summary
                    .as_deref()
                    .map(inline_markdown)
                    .unwrap_or_default()
            );
        }
    }
}

impl Render for StructOpsDoc {
    fn human(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "{}\n",
            styled(style::TITLE, format!("struct {}", self.name))
        );
        let mut fields = Fields::default();
        fields.field("Program", ["BPF_PROG_TYPE_STRUCT_OPS".to_owned()]);
        fields.field(
            "Name",
            self.ops_name
                .as_ref()
                .map(|name| format!(".name = \"{name}\"")),
        );
        fields.field("Kernel", [self.git_ref.clone()]);
        fields.field("Registered", [location(&self.registered)]);
        fields.field("Defined", self.defined.as_ref().map(location));
        fields.render(out, 2);
        if let Some(comment) = &self.comment {
            section(out, "Comment");
            paragraph_human(comment, out);
        }

        section(out, "Ops");
        if self.ops.is_empty() {
            let _ = writeln!(
                out,
                "  {}",
                styled(style::WARNING, "the struct's definition was not found")
            );
        }
        for (i, op) in self.ops.iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            let _ = writeln!(
                out,
                "  {}  {}",
                highlight_line(&op.prototype),
                styled(style::LABEL, &op.section)
            );
            if let Some(comment) = &op.comment {
                for line in comment.lines() {
                    if line.trim().is_empty() {
                        out.push('\n');
                    }
                    for line in wrap(line, 74) {
                        let _ = writeln!(out, "      {}", inline_human(&line));
                    }
                }
            }
        }
        if !self.fields.is_empty() {
            section(out, "Fields");
            for field in &self.fields {
                let _ = write!(out, "  {}", highlight_line(&field.declaration));
                if let Some(comment) = &field.comment {
                    let _ = write!(
                        out,
                        "  {}",
                        styled(style::LABEL, comment.replace('\n', " "))
                    );
                }
                out.push('\n');
            }
        }
        if let Some(program) = &self.program {
            section(out, "Program");
            highlight_c(program, 2, out);
        }
        skips_human(&self.skips, out);
        toctou_human(&self.toctou, out);
        references_human(&self.references, out);
    }

    fn markdown(&self, out: &mut String) {
        let _ = writeln!(out, "# `struct {}`\n", self.name);
        out.push_str("| | |\n|---|---|\n");
        out.push_str("| Program type | `BPF_PROG_TYPE_STRUCT_OPS` |\n");
        if let Some(name) = &self.ops_name {
            let _ = writeln!(out, "| Name | `{name}` |");
        }
        let _ = writeln!(out, "| Kernel | `{}` |", self.git_ref);
        let _ = writeln!(out, "| Registered | {} |", link(&self.registered));
        if let Some(defined) = &self.defined {
            let _ = writeln!(out, "| Defined | {} |", link(defined));
        }
        out.push('\n');
        if let Some(comment) = &self.comment {
            for line in comment.lines() {
                let _ = writeln!(out, "{}", inline_markdown(line.trim()));
            }
            out.push('\n');
        }
        out.push_str("## Ops\n\n");
        for op in &self.ops {
            let _ = writeln!(out, "### `{}`\n\n```c\n{};\n```\n", op.name, op.prototype);
            let _ = writeln!(out, "Section: `{}`\n", op.section);
            if let Some(comment) = &op.comment {
                for line in comment.lines() {
                    let _ = writeln!(out, "{}", inline_markdown(line.trim()));
                }
                out.push('\n');
            }
        }
        if !self.fields.is_empty() {
            out.push_str("## Fields\n\n| Declaration | Comment |\n|---|---|\n");
            for field in &self.fields {
                let _ = writeln!(
                    out,
                    "| `{}` | {} |",
                    field.declaration,
                    field
                        .comment
                        .as_deref()
                        .map(|c| escape(&c.replace('\n', " ")))
                        .unwrap_or_default()
                );
            }
            out.push('\n');
        }
        if let Some(program) = &self.program {
            let _ = writeln!(out, "## Program\n\n```c\n{program}\n```\n");
        }
        skips_markdown(&self.skips, out);
        toctou_markdown(&self.toctou, out);
        references_markdown(&self.references, out);
    }
}
