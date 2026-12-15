//! `drift`, for humans and as Markdown.

use super::escape;
use crate::{
    model::*,
    output::{Render, style, styled},
};
use std::fmt::Write as _;

/// How many diff lines a change shows in the terminal.
const HUMAN_DIFF: usize = 16;

fn class_style(class: &str) -> anstyle::Style {
    match class {
        "behavior" | "presence" => style::WARNING,
        "documentation" => style::CODE,
        _ => style::LABEL,
    }
}

/// `before → after`, `+ after`, `− before`.
fn change_text(change: &DriftChange) -> String {
    if change.class == "presence" {
        return match &change.after {
            Some(why) if change.before.is_some() => format!("gone: {why}"),
            _ => "appears".to_owned(),
        };
    }
    match (&change.before, &change.after) {
        (Some(before), Some(after)) => format!("{before} → {after}"),
        (None, Some(after)) => format!("+ {after}"),
        (Some(before), None) => format!("− {before}"),
        (None, None) => String::new(),
    }
}

fn field(change: &DriftChange) -> &str {
    if change.class == "presence" {
        ""
    } else if change.field.is_empty() {
        "(the doc)"
    } else {
        &change.field
    }
}

impl Render for Drift {
    fn human(&self, out: &mut String) {
        let _ = write!(
            out,
            "{}  {}",
            styled(style::TITLE, &self.name),
            styled(style::LABEL, self.kind)
        );
        if let Some(arch) = &self.arch {
            let _ = write!(out, " {}", styled(style::LABEL, format!("on {arch}")));
        }
        out.push_str("\n\n");
        let refs: Vec<String> = self
            .refs
            .iter()
            .map(|r| {
                if r.present {
                    r.git_ref.clone()
                } else {
                    styled(style::LABEL, format!("({})", r.git_ref))
                }
            })
            .collect();
        let _ = writeln!(out, "  {}", refs.join("  "));

        let drifted = self.steps.iter().filter(|s| !s.changes.is_empty()).count();
        for step in &self.steps {
            let span = format!("{} → {}", step.from, step.to);
            if step.changes.is_empty() {
                let _ = writeln!(
                    out,
                    "\n{}  {}",
                    styled(style::HEADER, span),
                    styled(style::LABEL, "no drift")
                );
                continue;
            }
            let _ = writeln!(out, "\n{}", styled(style::HEADER, span));
            for change in &step.changes {
                let _ = write!(
                    out,
                    "  {}",
                    styled(class_style(change.class), format!("{:<13}", change.class)),
                );
                if !field(change).is_empty() {
                    let _ = write!(out, "  {}", styled(style::CODE, field(change)));
                }
                let text = change_text(change);
                match (&change.before, &change.after) {
                    // too long for one line: before and after under it
                    (Some(before), Some(after)) if text.chars().count() > 80 => {
                        out.push('\n');
                        for (mark, line, line_style) in
                            [("-", before, style::ERROR), ("+", after, style::SUCCESS)]
                        {
                            let _ = writeln!(
                                out,
                                "{}{}",
                                " ".repeat(17),
                                styled(line_style, format!("{mark} {line}"))
                            );
                        }
                    }
                    _ if !text.is_empty() => {
                        let _ = writeln!(out, "  {text}");
                    }
                    _ => out.push('\n'),
                }
                for line in change.diff.iter().take(HUMAN_DIFF) {
                    let line_style = if line.starts_with('+') {
                        style::SUCCESS
                    } else if line.starts_with('-') {
                        style::ERROR
                    } else {
                        style::LABEL
                    };
                    let _ = writeln!(out, "{}{}", " ".repeat(17), styled(line_style, line));
                }
                if change.diff.len() > HUMAN_DIFF {
                    let _ = writeln!(
                        out,
                        "{}{}",
                        " ".repeat(17),
                        styled(
                            style::LABEL,
                            format!("… {} more lines (-o json)", change.diff.len() - HUMAN_DIFF)
                        )
                    );
                }
            }
        }
        out.push('\n');
        let _ = writeln!(
            out,
            "{}",
            styled(
                style::LABEL,
                format!("drifted in {drifted} of {} steps", self.steps.len())
            )
        );
        // why a (ref) is not there, once per reason
        let mut reasons: Vec<(Vec<&str>, &str)> = Vec::new();
        for r in &self.refs {
            let Some(note) = r.note.as_deref() else {
                continue;
            };
            match reasons.iter_mut().find(|(_, known)| *known == note) {
                Some((refs, _)) => refs.push(&r.git_ref),
                None => reasons.push((vec![&r.git_ref], note)),
            }
        }
        for (refs, note) in reasons {
            let _ = writeln!(
                out,
                "{}",
                styled(style::LABEL, format!("({}): {note}", refs.join(", ")))
            );
        }
    }

    fn markdown(&self, out: &mut String) {
        let _ = writeln!(out, "# Drift of `{}` ({})\n", self.name, self.kind);
        out.push_str("| Ref | There | Note |\n|---|---|---|\n");
        for r in &self.refs {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} |",
                r.git_ref,
                if r.present { "yes" } else { "no" },
                r.note.as_deref().map(escape).unwrap_or_default()
            );
        }
        out.push('\n');
        for step in &self.steps {
            let _ = writeln!(out, "## `{}` → `{}`\n", step.from, step.to);
            if step.changes.is_empty() {
                out.push_str("No drift.\n\n");
                continue;
            }
            out.push_str("| Class | Field | Change |\n|---|---|---|\n");
            let mut diffs = Vec::new();
            for change in &step.changes {
                let text = if change.diff.is_empty() {
                    escape(&change_text(change))
                } else {
                    diffs.push(change);
                    format!("{} lines, below", change.diff.len())
                };
                let _ = writeln!(out, "| {} | `{}` | {} |", change.class, field(change), text);
            }
            out.push('\n');
            for change in diffs {
                let _ = writeln!(
                    out,
                    "`{}`:\n\n```diff\n{}\n```\n",
                    field(change),
                    change
                        .diff
                        .iter()
                        .map(|line| line.replacen("- ", "-", 1).replacen("+ ", "+", 1))
                        .collect::<Vec<_>>()
                        .join("\n")
                );
            }
        }
    }
}
