//! `graph`: the kernel's path in execution order on the left, the BPF hooks
//! it runs on the right, for humans (boxes in the terminal), as a Mermaid
//! flowchart (alone or in Markdown) and as an SVG picture.
//!
//! Only the functions running a hook themselves get a box: those in between
//! are named on the arrow leading to it ("via a → b").

use super::link;
use crate::{
    model::*,
    output::{Render, style, styled},
};
use std::fmt::Write as _;

/// A box of the left column: a function where hooks run.
struct Stage<'a> {
    node: usize,
    kind: StageKind,
    /// The function returned to since the box above, if not this one.
    from: Option<usize>,
    /// The functions entered since the box above, or since `from`.
    via: Vec<usize>,
    hooks: Vec<&'a HookPoint>,
    /// The calls copying user memory in, in this stretch of the function.
    copies: Vec<&'a str>,
}

enum StageKind {
    /// User space calling the syscall, or getting its result.
    User { start: bool },
    /// The function, from its start to its first call.
    Enter,
    /// The function again, once `after` returned.
    Resume { after: usize },
    /// Called again: its hooks, and those of what it calls, run again.
    Again,
}

impl<'a> Stage<'a> {
    fn user(start: bool) -> Self {
        Self {
            node: 0,
            kind: StageKind::User { start },
            from: None,
            via: Vec::new(),
            hooks: Vec::new(),
            copies: Vec::new(),
        }
    }
}

/// What a stretch of a function does: its hooks, its copies of user memory.
#[derive(Default)]
struct Marks<'a> {
    hooks: Vec<&'a HookPoint>,
    copies: Vec<&'a str>,
}

impl Marks<'_> {
    fn is_empty(&self) -> bool {
        self.hooks.is_empty() && self.copies.is_empty()
    }
}

/// The path of the kernel, depth first in the order of the code, cut into
/// the stages where hooks run.
fn stages(graph: &CallGraph) -> Vec<Stage<'_>> {
    struct Walk<'a> {
        graph: &'a CallGraph,
        drawn: Vec<bool>,
        /// The functions entered.
        stack: Vec<usize>,
        /// The stack at the last box, its function included.
        last: Vec<usize>,
        stages: Vec<Stage<'a>>,
    }

    impl<'a> Walk<'a> {
        fn push(&mut self, node: usize, kind: StageKind, marks: Marks<'a>) {
            let mut stack = self.stack.clone();
            if matches!(kind, StageKind::Again) {
                stack.push(node);
            }
            let common = stack
                .iter()
                .zip(&self.last)
                .take_while(|(a, b)| a == b)
                .count();
            // returned to `stack[common - 1]` since the last box
            let from = (common < self.last.len() && common > 0)
                .then(|| stack[common - 1])
                .filter(|&from| from != node);
            let via = stack[common.min(stack.len() - 1)..stack.len() - 1].to_vec();
            self.last = stack;
            self.stages.push(Stage {
                node,
                kind,
                from,
                via,
                hooks: marks.hooks,
                copies: marks.copies,
            });
        }

        fn walk(&mut self, node: usize) {
            if self.drawn[node] {
                let hooks = subtree_hooks(self.graph, node);
                let marks = Marks {
                    hooks,
                    copies: Vec::new(),
                };
                self.push(node, StageKind::Again, marks);
                return;
            }
            self.drawn[node] = true;
            self.stack.push(node);
            let graph = self.graph;
            let mut marks = Marks::default();
            let mut last_call = None;
            // the root has a box, hooks or not
            let mut forced = node == 0;
            for step in &graph.nodes[node].steps {
                match step {
                    GraphStep::Hook(hook) => marks.hooks.push(hook),
                    GraphStep::UserCopy { function } => marks.copies.push(function),
                    GraphStep::Call { node: callee } => {
                        if forced || !marks.is_empty() {
                            self.flush(node, last_call, std::mem::take(&mut marks));
                            forced = false;
                        }
                        self.walk(*callee);
                        last_call = Some(*callee);
                    }
                }
            }
            if forced || !marks.is_empty() {
                self.flush(node, last_call, marks);
            }
            self.stack.pop();
        }

        fn flush(&mut self, node: usize, last_call: Option<usize>, marks: Marks<'a>) {
            let kind = match last_call {
                None => StageKind::Enter,
                Some(after) => StageKind::Resume { after },
            };
            self.push(node, kind, marks);
        }
    }

    if graph.nodes.is_empty() {
        return Vec::new();
    }
    let mut walk = Walk {
        graph,
        drawn: vec![false; graph.nodes.len()],
        stack: Vec::new(),
        last: Vec::new(),
        stages: Vec::new(),
    };
    if graph.syscall {
        walk.stages.push(Stage::user(true));
    }
    walk.walk(0);
    if graph.syscall {
        walk.stages.push(Stage::user(false));
    }
    walk.stages
}

/// The hooks a function runs, itself or in what it calls, once each.
fn subtree_hooks(graph: &CallGraph, node: usize) -> Vec<&HookPoint> {
    fn walk<'a>(
        graph: &'a CallGraph,
        node: usize,
        seen: &mut [bool],
        hooks: &mut Vec<&'a HookPoint>,
    ) {
        if std::mem::replace(&mut seen[node], true) {
            return;
        }
        for step in &graph.nodes[node].steps {
            match step {
                GraphStep::Hook(hook) => {
                    if !hooks.iter().any(|h| h.section == hook.section) {
                        hooks.push(hook);
                    }
                }
                GraphStep::Call { node } => walk(graph, *node, seen, hooks),
                GraphStep::UserCopy { .. } => {}
            }
        }
    }
    let mut hooks = Vec::new();
    walk(graph, node, &mut vec![false; graph.nodes.len()], &mut hooks);
    hooks
}

/// The two lines of a stage's box.
fn stage_text(graph: &CallGraph, stage: &Stage) -> (String, String) {
    let node = &graph.nodes[stage.node];
    let location = if node.kind == "inline" {
        format!("{}:{} · inline", node.location.path, node.location.line)
    } else {
        format!("{}:{}", node.location.path, node.location.line)
    };
    match stage.kind {
        StageKind::User { start: true } => ("user space".to_owned(), format!("{}()", graph.name)),
        StageKind::User { start: false } => ("user space".to_owned(), "gets the result".to_owned()),
        StageKind::Enter => (node.name.clone(), location),
        StageKind::Resume { after } => (
            format!("{}, after {}", node.name, graph.nodes[after].name),
            location,
        ),
        StageKind::Again => (format!("{} again", node.name), location),
    }
}

/// The lines of a stage's box under its two: the copies of user memory,
/// the parameters still in user memory.
fn stage_notes(graph: &CallGraph, stage: &Stage) -> Vec<String> {
    let mut notes = Vec::new();
    let node = &graph.nodes[stage.node];
    if matches!(stage.kind, StageKind::Enter) && !node.user_params.is_empty() {
        notes.push(format!("⚠ __user {}", node.user_params.join(", ")));
    }
    let mut copies: Vec<(&str, usize)> = Vec::new();
    for copy in &stage.copies {
        match copies.iter_mut().find(|(name, _)| name == copy) {
            Some((_, count)) => *count += 1,
            None => copies.push((copy, 1)),
        }
    }
    for (copy, count) in copies {
        let times = if count > 1 {
            format!(" ×{count}")
        } else {
            String::new()
        };
        notes.push(format!("⇣ {copy}{times}: user memory copied in"));
    }
    notes
}

/// The arrow into a stage: "back in a, via b → c", the middle of long
/// paths left out.
fn arrow_text(graph: &CallGraph, stage: &Stage) -> Option<String> {
    let name = |n: usize| graph.nodes[n].name.as_str();
    let names: Vec<&str> = stage.via.iter().map(|&n| name(n)).collect();
    let names = match names.len() {
        0..=3 => names,
        n => vec![names[0], "…", names[n - 2], names[n - 1]],
    };
    let via = (!names.is_empty()).then(|| format!("via {}", names.join(" → ")));
    match (stage.from, via) {
        (Some(from), Some(via)) => Some(format!("back in {}, {via}", name(from))),
        (Some(from), None) => Some(format!("back in {}", name(from))),
        (None, via) => via,
    }
}

/// A box of the right column.
struct HookBox {
    title: String,
    sub: String,
    deny: bool,
    /// The hooks of a function called again, together.
    again: bool,
    /// It reads user memory.
    toctou: bool,
}

/// The boxes of a stage's hooks: one each, or one for them all when the
/// function is called again, tracepoints of a family as one.
fn hook_boxes(stage: &Stage) -> Vec<HookBox> {
    if !matches!(stage.kind, StageKind::Again) {
        return stage
            .hooks
            .iter()
            .map(|hook| HookBox {
                title: hook.section.clone(),
                sub: hook_notes(hook).join(" · "),
                deny: hook.can_deny,
                again: false,
                toctou: !hook.user_memory.is_empty(),
            })
            .collect();
    }
    if stage.hooks.is_empty() {
        return Vec::new();
    }
    // `tp_btf/writeback_mark_inode_dirty` is of the family `tp_btf/writeback_`
    let family = |hook: &HookPoint| {
        let (kind, name) = hook.section.split_once('/').unwrap_or(("", &hook.section));
        match name.split_once('_') {
            Some((family, _)) if hook.kind == "tp_btf" => format!("{kind}/{family}_*"),
            _ => hook.section.clone(),
        }
    };
    // family, count, can deny, the first hook
    let mut groups: Vec<(String, usize, bool, &str)> = Vec::new();
    for hook in &stage.hooks {
        let name = family(hook);
        match groups.iter_mut().find(|(group, ..)| *group == name) {
            Some(group) => group.1 += 1,
            None => groups.push((name, 1, hook.can_deny, &hook.section)),
        }
    }
    let label = |(name, count, _, first): &(String, usize, bool, &str)| match count {
        1 => (*first).to_owned(),
        n => format!("{name} ×{n}"),
    };
    let deny: Vec<String> = groups.iter().filter(|g| g.2).map(label).collect();
    let observe: Vec<String> = groups.iter().filter(|g| !g.2).map(label).collect();
    let (title, sub) = match (deny.is_empty(), observe.is_empty()) {
        (false, false) => (deny.join(", "), observe.join(", ")),
        (false, true) => (deny.join(", "), "again".to_owned()),
        _ => (observe.join(", "), "again".to_owned()),
    };
    vec![HookBox {
        title,
        sub,
        deny: !deny.is_empty(),
        again: true,
        toctou: stage.hooks.iter().any(|hook| !hook.user_memory.is_empty()),
    }]
}

fn hooks(graph: &CallGraph) -> impl Iterator<Item = (&GraphNode, &HookPoint)> {
    graph.nodes.iter().flat_map(|node| {
        node.steps.iter().filter_map(move |step| match step {
            GraphStep::Hook(hook) => Some((node, hook)),
            GraphStep::Call { .. } | GraphStep::UserCopy { .. } => None,
        })
    })
}

/// "TOCTOU: …", "can deny", "lsm.s/x too", the note.
fn hook_notes(hook: &HookPoint) -> Vec<String> {
    let mut notes = Vec::new();
    if !hook.user_memory.is_empty() {
        notes.push(format!(
            "⚠ TOCTOU: user memory {}",
            hook.user_memory.join(", ")
        ));
    }
    if hook.can_deny {
        notes.push("can deny".to_owned());
    }
    if let Some(sleepable) = &hook.sleepable {
        notes.push(format!("{sleepable} too"));
    }
    if let Some(skipped) = &hook.skipped {
        notes.push(format!("⤼ {skipped}"));
    }
    notes.extend(hook.note.clone());
    notes
}

fn title(graph: &CallGraph) -> String {
    if graph.syscall {
        format!("{} syscall", graph.name)
    } else {
        graph.nodes[0].name.clone()
    }
}

/// The count, and what is not followed.
fn summary(graph: &CallGraph) -> String {
    let count = hooks(graph).count();
    let mut text = format!(
        "{count} hook{} along {} functions; any function not inline also takes fentry/fexit; \
         function pointers and --exclude dirs not followed",
        if count == 1 { "" } else { "s" },
        graph.nodes.len(),
    );
    if graph.stats.truncated {
        text.push_str("; stopped at --max-functions");
    }
    text
}

/// The marks of the TOCTOU analysis, under the swatches of the legend.
const LEGEND_MARKS: [&str; 3] = [
    "⚠ reads user memory: TOCTOU",
    "⇣ user memory copied in",
    "⤼ the kernel may skip the program",
];

const LEGEND: [(&str, &str); 3] = [
    ("fn", "kernel code path"),
    ("observe", "BPF hook, observes"),
    ("deny", "BPF hook, can deny the call"),
];

fn width_of(text: &str) -> usize {
    text.chars().count()
}

impl Render for CallGraph {
    fn human(&self, out: &mut String) {
        let stages = stages(self);
        let texts: Vec<(String, String)> = stages.iter().map(|s| stage_text(self, s)).collect();
        let notes: Vec<Vec<String>> = stages.iter().map(|s| stage_notes(self, s)).collect();
        let inner = texts
            .iter()
            .map(|(title, sub)| width_of(title).max(width_of(sub)))
            .chain(notes.iter().flatten().map(|note| width_of(note)))
            .max()
            .unwrap_or(0)
            .max(20);
        // "│ " text " │"
        let mid = (inner + 4) / 2;
        for (i, (stage, (title, sub))) in stages.iter().zip(&texts).enumerate() {
            if i > 0 {
                let label = arrow_text(self, stage)
                    .map(|via| format!("  {}", styled(style::LABEL, via)))
                    .unwrap_or_default();
                let _ = writeln!(out, "{}▼{label}", " ".repeat(mid));
            }
            let (h, v) = if matches!(stage.kind, StageKind::Again) {
                ('┄', '┆')
            } else {
                ('─', '│')
            };
            let line = |middle: char| {
                let mut line: String = std::iter::repeat_n(h, inner + 2).collect();
                if middle != h {
                    line.replace_range(
                        line.char_indices().nth(mid - 1).map_or(0, |(at, _)| at)
                            ..line
                                .char_indices()
                                .nth(mid)
                                .map_or(line.len(), |(at, _)| at),
                        &middle.to_string(),
                    );
                }
                line
            };
            let _ = writeln!(out, "╭{}╮", line(h));
            let boxes = hook_boxes(stage);
            let notes = &notes[i];
            let rows = boxes.len().max(2 + notes.len());
            for row in 0..rows {
                let note = row.checked_sub(2).and_then(|n| notes.get(n));
                let text = match (row, note) {
                    (0, _) => styled(style::HEADER, title),
                    (1, _) => styled(style::LABEL, sub),
                    (_, Some(note)) => styled(style::WARNING, note),
                    _ => String::new(),
                };
                let used = match (row, note) {
                    (0, _) => width_of(title),
                    (1, _) => width_of(sub),
                    (_, Some(note)) => width_of(note),
                    _ => 0,
                };
                let _ = write!(out, "{v} {text}{} {v}", " ".repeat(inner - used));
                if let Some(hook) = boxes.get(row) {
                    let (mark, hook_style) = if hook.deny {
                        ("◆ ", style::DENY)
                    } else {
                        ("◇ ", style::OBSERVE)
                    };
                    let _ = write!(
                        out,
                        " ╌╌▶ {}",
                        styled(hook_style, format_args!("{mark}{}", hook.title))
                    );
                    if !hook.sub.is_empty() {
                        let sub_style = if hook.toctou {
                            style::WARNING
                        } else {
                            style::LABEL
                        };
                        let _ = write!(out, "  {}", styled(sub_style, &hook.sub));
                    }
                }
                out.push('\n');
            }
            let bottom = if i + 1 < stages.len() { '┬' } else { h };
            let _ = writeln!(out, "╰{}╯", line(bottom));
        }
        let _ = writeln!(
            out,
            "\n{} can deny the call  {} observes  {} reads user memory (TOCTOU)  \
             {} user memory copied in  {} the kernel may skip the program",
            styled(style::DENY, "◆"),
            styled(style::OBSERVE, "◇"),
            styled(style::WARNING, "⚠"),
            styled(style::WARNING, "⇣"),
            styled(style::WARNING, "⤼"),
        );
        let _ = writeln!(out, "{}", styled(style::LABEL, summary(self)));
    }

    fn markdown(&self, out: &mut String) {
        let root = &self.nodes[0];
        let _ = writeln!(out, "# `{}`: the BPF hooks on its path\n", self.name);
        let _ = writeln!(
            out,
            "The path of `{}` ({}) at `{}` on {}, in the order it runs, and the BPF hooks \
             on the way. Only the functions running hooks have a box; those in between are \
             on the arrows.\n",
            root.name,
            link(&root.location),
            self.git_ref,
            self.arch
        );
        out.push_str("```mermaid\n");
        self.mermaid(out);
        out.push_str("```\n\n## Hooks\n\n| Hook | Run in | Notes |\n|---|---|---|\n");
        for (node, hook) in hooks(self) {
            let _ = writeln!(
                out,
                "| `{}` | `{}` {} | {} |",
                hook.section,
                node.name,
                link(&node.location),
                hook_notes(hook).join(", ")
            );
        }
        let _ = writeln!(out, "\n_{}._", summary(self));
    }

    fn mermaid(&self, out: &mut String) -> bool {
        out.push_str("flowchart TD\n");
        out.push_str("  classDef fn fill:#f1efe8,stroke:#888780,color:#2c2c2a\n");
        out.push_str(
            "  classDef again fill:#f1efe8,stroke:#888780,color:#2c2c2a,stroke-dasharray:4 3\n",
        );
        out.push_str("  classDef observe fill:#eeedfe,stroke:#7f77dd,color:#26215c\n");
        out.push_str("  classDef deny fill:#faece7,stroke:#d85a30,color:#4a1b0c\n");
        let mut hook_id = 0;
        for (i, stage) in stages(self).iter().enumerate() {
            let (title, sub) = stage_text(self, stage);
            let class = if matches!(stage.kind, StageKind::Again) {
                "again"
            } else {
                "fn"
            };
            let notes: String = stage_notes(self, stage)
                .iter()
                .map(|note| format!("<br/><small>{}</small>", mermaid_text(note)))
                .collect();
            let _ = writeln!(
                out,
                "  s{i}[\"<b>{}</b><br/><small>{}</small>{notes}\"]:::{class}",
                mermaid_text(&title),
                mermaid_text(&sub)
            );
            if i > 0 {
                match arrow_text(self, stage) {
                    Some(via) => {
                        let _ = writeln!(out, "  s{} -->|\"{}\"| s{i}", i - 1, mermaid_text(&via));
                    }
                    None => {
                        let _ = writeln!(out, "  s{} --> s{i}", i - 1);
                    }
                }
            }
            for hook in hook_boxes(stage) {
                let (class, open, close) = if hook.deny {
                    ("deny", "{{", "}}")
                } else {
                    ("observe", "([", "])")
                };
                let label = if hook.again {
                    format!(
                        "{}<br/><small>{}</small>",
                        mermaid_text(&hook.title),
                        mermaid_text(&hook.sub)
                    )
                } else if hook.toctou {
                    format!("⚠ {}", mermaid_text(&hook.title))
                } else {
                    mermaid_text(&hook.title)
                };
                let _ = writeln!(out, "  h{hook_id}{open}\"{}\"{close}:::{class}", label);
                let _ = writeln!(out, "  s{i} -.-> h{hook_id}");
                hook_id += 1;
            }
        }
        true
    }

    fn svg(&self, out: &mut String) -> bool {
        svg(self, out);
        true
    }
}

/// Quotes and angle brackets, for Mermaid's quoted labels.
fn mermaid_text(text: &str) -> String {
    text.replace('"', "#quot;")
        .replace('<', "#lt;")
        .replace('>', "#gt;")
}

/// `&`, `<`, `>` and quotes for XML.
fn xml(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

const BOX: f64 = 42.0;
/// Between the hooks of a stage.
const HOOK_GAP: f64 = 10.0;
/// Between stages, for the arrow down.
const GAP: f64 = 30.0;
/// Between the columns, for the dashed arrows.
const COLUMN_GAP: f64 = 72.0;
const MARGIN: f64 = 24.0;
/// The width of a character of the monospace font, at 13px and 11px.
const CHAR: f64 = 7.9;
const SMALL_CHAR: f64 = 6.7;
const HEADER: f64 = 134.0;

/// A box's width for its two lines.
fn width(title: &str, subtitle: &str) -> f64 {
    (width_of(title) as f64 * CHAR).max(width_of(subtitle) as f64 * SMALL_CHAR) + 28.0
}

/// The height of a line of text in a box: a title, a small line.
const TITLE_LINE: f64 = 18.0;
const SMALL_LINE: f64 = 15.0;

/// The height of a stage: its box grows with its hooks and its notes.
fn stage_height(graph: &CallGraph, stage: &Stage) -> f64 {
    let hooks = hook_boxes(stage).len() as f64;
    let notes = stage_notes(graph, stage).len() as f64;
    (hooks * BOX + (hooks - 1.0).max(0.0) * HOOK_GAP).max(BOX + notes * SMALL_LINE)
}

/// A box, its lines centred: the title, then small lines of `class`.
fn draw_box(
    out: &mut String,
    class: &str,
    x: f64,
    y: f64,
    (w, h): (f64, f64),
    title: &str,
    small: &[(&str, &str)],
) {
    let cx = x + w / 2.0;
    let _ = write!(
        out,
        r#"<g class="{class}"><rect x="{x:.1}" y="{y:.1}" width="{w:.1}" height="{h:.1}" rx="7" stroke-width="0.8"/>"#
    );
    let small: Vec<&(&str, &str)> = small.iter().filter(|(text, _)| !text.is_empty()).collect();
    let total = TITLE_LINE + small.len() as f64 * SMALL_LINE;
    let mut line_y = y + (h - total) / 2.0;
    let _ = write!(
        out,
        r#"<text class="th" x="{cx:.1}" y="{:.1}" text-anchor="middle" dominant-baseline="central">{}</text>"#,
        line_y + TITLE_LINE / 2.0,
        xml(title)
    );
    line_y += TITLE_LINE;
    for (text, text_class) in small {
        let _ = write!(
            out,
            r#"<text class="{text_class}" x="{cx:.1}" y="{:.1}" text-anchor="middle" dominant-baseline="central">{}</text>"#,
            line_y + SMALL_LINE / 2.0,
            xml(text)
        );
        line_y += SMALL_LINE;
    }
    out.push_str("</g>\n");
}

/// Two columns: the kernel's stages down the left, joined by arrows, and
/// the hooks each runs on the right, joined by dashed arrows.
fn svg(graph: &CallGraph, out: &mut String) {
    let stages = stages(graph);
    let texts: Vec<(String, String)> = stages.iter().map(|s| stage_text(graph, s)).collect();

    let notes: Vec<Vec<String>> = stages.iter().map(|s| stage_notes(graph, s)).collect();
    let kernel_width = texts
        .iter()
        .map(|(title, sub)| width(title, sub))
        .chain(notes.iter().flatten().map(|note| width("", note)))
        .fold(240.0_f64, f64::max);
    let hook_x = MARGIN + kernel_width + COLUMN_GAP;
    let hook_width = stages
        .iter()
        .flat_map(hook_boxes)
        .map(|hook| width(&hook.title, &hook.sub))
        .fold(260.0_f64, f64::max);
    let via_width = stages
        .iter()
        .filter_map(|stage| arrow_text(graph, stage))
        .map(|via| MARGIN + kernel_width / 2.0 + 12.0 + width_of(&via) as f64 * SMALL_CHAR)
        .fold(0.0_f64, f64::max);
    let legend_width = LEGEND
        .iter()
        .map(|(_, text)| width_of(text) as f64 * SMALL_CHAR + 30.0)
        .chain(
            LEGEND_MARKS
                .iter()
                .map(|text| width_of(text) as f64 * SMALL_CHAR + 30.0),
        )
        .fold(0.0, f64::max);
    let summary = summary(graph);
    let total_width = (hook_x + hook_width + MARGIN)
        .max(via_width + MARGIN)
        .max(MARGIN * 2.0 + width_of(&summary) as f64 * SMALL_CHAR)
        .max(MARGIN * 3.0 + width_of(&title(graph)) as f64 * 10.0 + legend_width);
    let mut tops = Vec::with_capacity(stages.len());
    let mut y = HEADER;
    for stage in &stages {
        tops.push(y);
        y += stage_height(graph, stage) + GAP;
    }
    let total_height = y - GAP + 52.0;

    let _ = writeln!(
        out,
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{total_width:.0}" height="{total_height:.0}" viewBox="0 0 {total_width:.0} {total_height:.0}" role="img" aria-label="{}">"##,
        xml(&format!("{}: the BPF hooks on its path", title(graph)))
    );
    out.push_str("<title>");
    out.push_str(&xml(&format!(
        "{}: the BPF hooks on its path at {} on {}",
        title(graph),
        graph.git_ref,
        graph.arch
    )));
    out.push_str("</title>\n");
    out.push_str(
        r##"<defs><marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path class="head" d="M2 1L8 5L2 9" fill="none" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></marker></defs>
<style>
  .bg { fill: #ffffff; }
  text { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; fill: #2c2c2a; }
  .th { font-size: 13px; font-weight: 600; }
  .ts { font-size: 11px; fill: #5f5e5a; }
  .tw { font-size: 11px; fill: #a32d2d; font-weight: 600; }
  .h1 { font-size: 16px; font-weight: 700; }
  .fn rect { fill: #f1efe8; stroke: #888780; }
  .again rect { stroke-dasharray: 4 3; }
  .observe rect { fill: #eeedfe; stroke: #7f77dd; }
  .observe text { fill: #26215c; } .observe .ts { fill: #534ab7; } .observe .tw { fill: #a32d2d; }
  .deny rect { fill: #faece7; stroke: #d85a30; }
  .deny text { fill: #4a1b0c; } .deny .ts { fill: #993c1d; } .deny .tw { fill: #a32d2d; }
  .down, .arr { stroke: #888780; fill: none; stroke-width: 1; }
  .arr { stroke-dasharray: 4 3; }
  .head { stroke: #888780; }
  a:hover rect { stroke-width: 1.6; }
  @media (prefers-color-scheme: dark) {
    .bg { fill: #1f1f1d; }
    text { fill: #e8e6df; }
    .ts { fill: #b4b2a9; }
    .tw { fill: #f09595; }
    .fn rect { fill: #3d3d3a; stroke: #6b6a66; }
    .observe rect { fill: #3c3489; stroke: #7f77dd; }
    .observe text { fill: #eeedfe; } .observe .ts { fill: #cecbf6; } .observe .tw { fill: #f7c1c1; }
    .deny rect { fill: #712b13; stroke: #d85a30; }
    .deny text { fill: #faece7; } .deny .ts { fill: #f5c4b3; } .deny .tw { fill: #f7c1c1; }
    .down, .arr, .head { stroke: #888780; }
  }
</style>
"##,
    );
    let _ = writeln!(out, r#"<rect class="bg" width="100%" height="100%"/>"#);
    let _ = writeln!(
        out,
        r#"<text class="h1" x="{MARGIN}" y="34">{}</text>"#,
        xml(&title(graph))
    );
    let _ = writeln!(
        out,
        r#"<text class="ts" x="{MARGIN}" y="54">{}</text>"#,
        xml(&format!("at {} on {}", graph.git_ref, graph.arch))
    );
    let legend_x = total_width - MARGIN - legend_width;
    for (i, (class, text)) in LEGEND.iter().enumerate() {
        let y = 18.0 + i as f64 * 22.0;
        let _ = writeln!(
            out,
            r#"<g class="{class}"><rect x="{legend_x:.1}" y="{y:.1}" width="14" height="14" rx="3" stroke-width="0.8"/></g><text class="ts" x="{:.1}" y="{:.1}" dominant-baseline="central">{text}</text>"#,
            legend_x + 22.0,
            y + 7.0
        );
    }
    for (i, text) in LEGEND_MARKS.iter().enumerate() {
        let y = 18.0 + (LEGEND.len() + i) as f64 * 18.0 + 6.0;
        let (mark, rest) = text.split_at(text.char_indices().nth(1).map_or(0, |(at, _)| at));
        let _ = writeln!(
            out,
            r#"<text class="tw" x="{:.1}" y="{:.1}" text-anchor="middle" dominant-baseline="central">{mark}</text><text class="ts" x="{:.1}" y="{:.1}" dominant-baseline="central">{}</text>"#,
            legend_x + 7.0,
            y + 7.0,
            legend_x + 22.0,
            y + 7.0,
            xml(rest.trim_start())
        );
    }

    let center = MARGIN + kernel_width / 2.0;
    for (i, (stage, (title, sub))) in stages.iter().zip(&texts).enumerate() {
        let top = tops[i];
        let height = stage_height(graph, stage);
        if i > 0 {
            let from = tops[i - 1] + stage_height(graph, &stages[i - 1]);
            let _ = writeln!(
                out,
                r#"<line class="down" x1="{center:.1}" y1="{:.1}" x2="{center:.1}" y2="{:.1}" marker-end="url(#arrow)"/>"#,
                from + 2.0,
                top - 2.0
            );
            if let Some(via) = arrow_text(graph, stage) {
                let _ = writeln!(
                    out,
                    r#"<text class="ts" x="{:.1}" y="{:.1}" dominant-baseline="central">{}</text>"#,
                    center + 12.0,
                    (from + top) / 2.0,
                    xml(&via)
                );
            }
        }
        let user = matches!(stage.kind, StageKind::User { .. });
        let class = if matches!(stage.kind, StageKind::Again) {
            "fn again"
        } else {
            "fn"
        };
        if !user {
            let _ = write!(
                out,
                r#"<a href="{}" target="_blank">"#,
                xml(&graph.nodes[stage.node].location.url)
            );
        }
        let mut small = vec![(sub.as_str(), "ts")];
        small.extend(notes[i].iter().map(|note| (note.as_str(), "tw")));
        draw_box(
            out,
            class,
            MARGIN,
            top,
            (kernel_width, height),
            title,
            &small,
        );
        if !user {
            out.push_str("</a>\n");
        }
        for (j, hook) in hook_boxes(stage).iter().enumerate() {
            let y = top + j as f64 * (BOX + HOOK_GAP);
            let _ = writeln!(
                out,
                r#"<line class="arr" x1="{:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" marker-end="url(#arrow)"/>"#,
                MARGIN + kernel_width + 2.0,
                y + BOX / 2.0,
                hook_x - 2.0,
                y + BOX / 2.0
            );
            let class = match (hook.deny, hook.again) {
                (true, false) => "deny",
                (true, true) => "deny again",
                (false, false) => "observe",
                (false, true) => "observe again",
            };
            let sub_class = if hook.toctou { "tw" } else { "ts" };
            draw_box(
                out,
                class,
                hook_x,
                y,
                (hook_width, BOX),
                &hook.title,
                &[(&hook.sub, sub_class)],
            );
        }
    }
    let _ = writeln!(
        out,
        r#"<text class="ts" x="{MARGIN}" y="{:.1}">{}</text>"#,
        total_height - 22.0,
        xml(&summary)
    );
    out.push_str("</svg>\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str, steps: Vec<GraphStep>) -> GraphNode {
        GraphNode {
            name: name.to_owned(),
            location: Location {
                path: "fs/open.c".to_owned(),
                line: 1,
                url: "https://x/<a>&b".to_owned(),
            },
            kind: "function",
            user_params: Vec::new(),
            attach: Vec::new(),
            steps,
        }
    }

    fn hook(section: &str, can_deny: bool) -> GraphStep {
        GraphStep::Hook(HookPoint {
            section: section.to_owned(),
            kind: "lsm",
            can_deny,
            sleepable: None,
            note: None,
            user_memory: Vec::new(),
            skipped: None,
        })
    }

    /// sys_openat → do_sys_open (no hooks) → vfs_open, then vfs_open again.
    fn graph() -> CallGraph {
        CallGraph {
            name: "openat".to_owned(),
            syscall: true,
            git_ref: "master".to_owned(),
            arch: "x86".to_owned(),
            nodes: vec![
                node(
                    "sys_openat",
                    vec![
                        hook("tp_btf/sys_enter", false),
                        GraphStep::Call { node: 1 },
                        GraphStep::Call { node: 2 },
                        hook("tp_btf/sys_exit", false),
                    ],
                ),
                node("do_sys_open", vec![GraphStep::Call { node: 2 }]),
                node(
                    "vfs_open",
                    vec![
                        hook("lsm/inode_permission", true),
                        hook("lsm/file_open", true),
                    ],
                ),
            ],
            excluded: Vec::new(),
            stats: GraphStats {
                functions: 9,
                files: 3,
                unresolved: 0,
                truncated: false,
                max_depth: 12,
            },
        }
    }

    #[test]
    fn trail() {
        let graph = graph();
        let stages = stages(&graph);
        let texts: Vec<(String, Option<String>)> = stages
            .iter()
            .map(|stage| (stage_text(&graph, stage).0, arrow_text(&graph, stage)))
            .collect();
        assert_eq!(
            texts,
            [
                ("user space".to_owned(), None),
                ("sys_openat".to_owned(), None),
                ("vfs_open".to_owned(), Some("via do_sys_open".to_owned())),
                (
                    "vfs_open again".to_owned(),
                    Some("back in sys_openat".to_owned())
                ),
                ("sys_openat, after vfs_open".to_owned(), None),
                ("user space".to_owned(), None),
            ]
        );
        let hooks: Vec<usize> = stages.iter().map(|stage| hook_boxes(stage).len()).collect();
        assert_eq!(hooks, [0, 1, 2, 1, 1, 0]);
        let again = &hook_boxes(&stages[3])[0];
        assert_eq!(
            (again.title.as_str(), again.sub.as_str()),
            ("lsm/inode_permission, lsm/file_open", "again")
        );
    }

    #[test]
    fn terminal() {
        let mut out = String::new();
        graph().human(&mut out);
        let plain = anstream::adapter::strip_str(&out).to_string();
        let lines: Vec<&str> = plain.lines().collect();
        assert_eq!(lines[0], "╭────────────────────────────╮");
        assert_eq!(lines[1], "│ user space                 │");
        assert_eq!(lines[2], "│ openat()                   │");
        assert_eq!(lines[3], "╰──────────────┬─────────────╯");
        assert_eq!(lines[4], "               ▼");
        assert_eq!(
            lines[6],
            "│ sys_openat                 │ ╌╌▶ ◇ tp_btf/sys_enter"
        );
        assert_eq!(lines[9], "               ▼  via do_sys_open");
        assert_eq!(
            lines[11],
            "│ vfs_open                   │ ╌╌▶ ◆ lsm/inode_permission  can deny"
        );
        assert!(plain.contains("┆ vfs_open again"));
        assert!(plain.contains("▼  back in sys_openat"));
    }

    #[test]
    fn pictures() {
        let graph = graph();
        let mut svg = String::new();
        assert!(graph.svg(&mut svg));
        assert!(svg.starts_with("<svg ") && svg.trim_end().ends_with("</svg>"));
        assert!(svg.contains("https://x/&lt;a&gt;&amp;b"));
        // two hooks and the legend, then the hooks again
        assert_eq!(svg.matches(r#"class="deny""#).count(), 3);
        assert_eq!(svg.matches(r#"class="deny again""#).count(), 1);
        assert!(svg.contains(">via do_sys_open<"));
        let mut mermaid = String::new();
        assert!(graph.mermaid(&mut mermaid));
        assert!(
            mermaid.contains("s1 -->|\"via do_sys_open\"| s2"),
            "{mermaid}"
        );
        assert!(mermaid.contains("h1{{\"lsm/inode_permission\"}}:::deny"));
    }
}
