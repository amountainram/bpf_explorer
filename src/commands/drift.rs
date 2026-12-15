//! `drift`: the doc of an attach point at each ref, compared with the
//! previous ref's, field by field. Line numbers, URLs and what is generated
//! from the rest (program skeletons, TOCTOU verdicts) are left out, so what
//! remains is what the kernel changed.

use super::describe;
use crate::{
    cli::{DriftArgs, DriftClass, ProgType},
    error::{Error, Result},
    github::Source,
    model::*,
    output::{self, Output},
};
use serde_json::Value;

/// The refs of `--refs`: ranges of releases expanded, duplicates dropped.
fn expand(refs: &[String], releases: impl FnOnce() -> Result<Vec<String>>) -> Result<Vec<String>> {
    let mut releases = Some(releases);
    let mut known: Option<Vec<String>> = None;
    let mut out: Vec<String> = Vec::new();
    for item in refs
        .iter()
        .map(|item| item.trim())
        .filter(|item| !item.is_empty())
    {
        let Some((from, to)) = item.split_once("..") else {
            out.push(item.to_owned());
            continue;
        };
        if known.is_none() {
            known = Some((releases.take().expect("listed once"))()?);
        }
        let all = known.as_ref().expect("listed");
        let Some(start) = all.iter().position(|tag| tag == from) else {
            return Err(Error::Usage(format!(
                "--refs {item}: a range starts at a release tag (v6.1), not `{from}`"
            )));
        };
        match all.iter().position(|tag| tag == to) {
            Some(end) if end >= start => out.extend(all[start..=end].iter().cloned()),
            Some(_) => {
                return Err(Error::Usage(format!(
                    "--refs {item}: `{to}` comes before `{from}`"
                )));
            }
            // `v6.1..` or `v6.1..master`: the releases since, then the ref
            None => {
                out.extend(all[start..].iter().cloned());
                if !to.is_empty() {
                    out.push(to.to_owned());
                }
            }
        }
    }
    let mut seen = std::collections::HashSet::new();
    out.retain(|git_ref| seen.insert(git_ref.clone()));
    Ok(out)
}

/// The fields that change with every ref, or are made from the others.
const NOISE: [&str; 7] = [
    "url",
    "line",
    "git_ref",
    "arch",
    "references",
    "program",
    "verdict",
];

/// `doc` as JSON, without [`NOISE`].
fn normalize(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for key in NOISE {
                map.remove(key);
            }
            map.values_mut().for_each(normalize);
        }
        Value::Array(items) => items.iter_mut().for_each(normalize),
        _ => {}
    }
}

/// The fields identifying an element of a list, in order of preference.
const KEYS: [&str; 5] = ["name", "section", "sections", "arg", "declaration"];

fn key_of(items: &[Value]) -> Option<&'static str> {
    KEYS.into_iter().find(|key| {
        items
            .iter()
            .all(|item| item.get(key).is_some_and(Value::is_string))
    })
}

/// A value on one line: strings as they are, the rest as JSON.
fn text(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::String(text) => Some(text.clone()),
        Value::Bool(yes) => Some(if *yes { "yes" } else { "no" }.to_owned()),
        other => Some(other.to_string()),
    }
}

/// An element of a list, in a few words: its key, whether it is allowed
/// or skipped, and what it is.
fn summary(item: &Value, key: &str) -> String {
    let name = item.get(key).and_then(text).unwrap_or_default();
    match record(item) {
        Some(what) => format!("{name}: {what}"),
        None => name,
    }
}

/// What a record says, without its key.
fn record(item: &Value) -> Option<String> {
    let status = [
        ("allowed", "allowed", "not allowed"),
        ("skipped", "may be skipped", ""),
    ]
    .iter()
    .find_map(|(field, yes, no)| {
        let value = item.get(*field)?.as_bool()?;
        Some(if value { *yes } else { *no })
    })
    .filter(|status| !status.is_empty());
    let what = ["prototype", "type", "attach_type", "why", "when"]
        .iter()
        .find_map(|field| item.get(*field).and_then(text));
    match (status, what) {
        (Some(status), Some(what)) => Some(format!("{status}, {what}")),
        (status, what) => what.or(status.map(str::to_owned)),
    }
}

/// The lists whose elements are small records: a changed one is one change,
/// its summary before and after.
const RECORDS: [&str; 2] = ["skips", "attach"];

/// `text` with its runs of whitespace as one space: re-wrapping and
/// re-indenting is no drift.
fn squash(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_long(text: &str) -> bool {
    text.contains('\n') || text.chars().count() > 100
}

/// What class a field is in, from its path.
fn class(field: &str) -> &'static str {
    let segments: Vec<&str> = field
        .split(['.', '['])
        .map(|segment| segment.trim_end_matches(']'))
        .collect();
    let last = segments.last().copied().unwrap_or_default();
    let location = ["defined", "location", "registered", "also_defined"];
    if field.starts_with("types") {
        "types"
    } else if last == "path" || segments.iter().any(|s| location.contains(s)) {
        "location"
    } else if segments.first() == Some(&"doc")
        || ["description", "comment", "summary"].contains(&last)
    {
        "documentation"
    } else {
        "behavior"
    }
}

/// The lines of `before` removed and of `after` added, in order.
fn line_diff(before: &str, after: &str) -> Vec<String> {
    let (before_lines, after_lines): (Vec<&str>, Vec<&str>) =
        (before.lines().collect(), after.lines().collect());
    // compared without their whitespace, shown as they are
    let a: Vec<String> = before_lines.iter().map(|line| squash(line)).collect();
    let b: Vec<String> = after_lines.iter().map(|line| squash(line)).collect();
    if a.len() * b.len() > 4_000_000 {
        let removed = (0..a.len()).filter(|&i| !b.contains(&a[i]));
        let added = (0..b.len()).filter(|&j| !a.contains(&b[j]));
        return removed
            .map(|i| format!("- {}", before_lines[i]))
            .chain(added.map(|j| format!("+ {}", after_lines[j])))
            .collect();
    }
    // the longest common subsequence, from the end
    let mut lcs = vec![vec![0u32; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            lcs[i][j] = if a[i] == b[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut out = Vec::new();
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            i += 1;
            j += 1;
        } else if j < b.len() && (i == a.len() || lcs[i][j + 1] > lcs[i + 1][j]) {
            out.push(format!("+ {}", after_lines[j]));
            j += 1;
        } else {
            out.push(format!("- {}", before_lines[i]));
            i += 1;
        }
    }
    out
}

/// How many diff lines a change keeps.
const MAX_DIFF: usize = 200;

/// The changes from `a` to `b`, the field at `path`.
fn diff(path: &str, a: &Value, b: &Value, out: &mut Vec<DriftChange>) {
    if a == b {
        return;
    }
    let child = |key: &str| {
        if path.is_empty() {
            key.to_owned()
        } else {
            format!("{path}.{key}")
        }
    };
    let change = |before: Option<String>, after: Option<String>| DriftChange {
        class: class(path),
        field: path.to_owned(),
        before,
        after,
        diff: Vec::new(),
    };
    match (a, b) {
        (Value::Object(a), Value::Object(b)) => {
            let null = Value::Null;
            let keys = a.keys().chain(b.keys().filter(|key| !a.contains_key(*key)));
            for key in keys {
                diff(
                    &child(key),
                    a.get(key).unwrap_or(&null),
                    b.get(key).unwrap_or(&null),
                    out,
                );
            }
        }
        (Value::Array(a), Value::Array(b)) => diff_list(path, a, b, out),
        (Value::String(a), Value::String(b)) if is_long(a) || is_long(b) => {
            // prose re-wrapped is the same prose
            if path.starts_with("doc") && squash(a) == squash(b) {
                return;
            }
            let mut lines = line_diff(a, b);
            if lines.is_empty() {
                return;
            }
            if lines.len() > MAX_DIFF {
                let more = lines.len() - MAX_DIFF;
                lines.truncate(MAX_DIFF);
                lines.push(format!("… {more} more lines"));
            }
            out.push(DriftChange {
                diff: lines,
                ..change(None, None)
            });
        }
        (a, b) => out.push(change(text(a), text(b))),
    }
}

fn diff_list(path: &str, a: &[Value], b: &[Value], out: &mut Vec<DriftChange>) {
    let both: Vec<Value> = a.iter().chain(b).cloned().collect();
    let strings = both.iter().all(Value::is_string);
    // paragraphs: compared as one text
    if strings && both.iter().any(|item| item.as_str().is_some_and(is_long)) {
        let join = |items: &[Value]| {
            items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("\n\n")
        };
        return diff(path, &Value::String(join(a)), &Value::String(join(b)), out);
    }
    let entry = |before: Option<String>, after: Option<String>| DriftChange {
        class: class(path),
        field: path.to_owned(),
        before,
        after,
        diff: Vec::new(),
    };
    if strings {
        for item in a.iter().filter(|item| !b.contains(item)) {
            out.push(entry(text(item), None));
        }
        for item in b.iter().filter(|item| !a.contains(item)) {
            out.push(entry(None, text(item)));
        }
        return;
    }
    if let Some(key) = key_of(&both) {
        let id = |item: &Value| item.get(key).and_then(text).unwrap_or_default();
        for item in a {
            match b.iter().find(|other| id(other) == id(item)) {
                Some(other) if RECORDS.iter().any(|list| path.ends_with(list)) => {
                    if record(item) != record(other) {
                        out.push(DriftChange {
                            field: format!("{path}[{}]", id(item)),
                            ..entry(record(item), record(other))
                        });
                    }
                }
                Some(other) => diff(&format!("{path}[{}]", id(item)), item, other, out),
                None => out.push(DriftChange {
                    class: class(&format!("{path}[{}]", id(item))),
                    ..entry(Some(summary(item, key)), None)
                }),
            }
        }
        for item in b
            .iter()
            .filter(|item| !a.iter().any(|other| id(other) == id(item)))
        {
            out.push(DriftChange {
                class: class(&format!("{path}[{}]", id(item))),
                ..entry(None, Some(summary(item, key)))
            });
        }
        return;
    }
    if a.len() == b.len() {
        for (i, (a, b)) in a.iter().zip(b).enumerate() {
            diff(&format!("{path}[{i}]"), a, b, out);
        }
    } else {
        out.push(entry(
            Some(Value::Array(a.to_vec()).to_string()),
            Some(Value::Array(b.to_vec()).to_string()),
        ));
    }
}

/// The doc at one ref, or why there is none.
fn at(
    ty: ProgType,
    source: &Source,
    arch: &str,
    name: &str,
    output: &Output,
) -> Result<std::result::Result<Value, String>> {
    match describe(ty, source, arch, name, output) {
        Ok(doc) => {
            let mut value = serde_json::to_value(&doc).map_err(|err| Error::Parse {
                path: String::new(),
                what: err.to_string(),
            })?;
            normalize(&mut value);
            Ok(Ok(value))
        }
        Err(Error::RefNotFound(_)) => Ok(Err("no such ref in torvalds/linux".to_owned())),
        Err(
            err @ (Error::HookNotFound { .. }
            | Error::FunctionNotFound { .. }
            | Error::FileNotFound { .. }
            | Error::UnknownArch { .. }),
        ) => Ok(Err(err.to_string())),
        Err(err) => Err(err),
    }
}

/// The classes, in the order changes are listed.
const CLASSES: [&str; 5] = ["presence", "behavior", "documentation", "types", "location"];

/// How many refs to read before saying it may take a while.
const MANY_REFS: usize = 12;

pub fn drift(
    args: &DriftArgs,
    arch: &str,
    source: impl Fn(&str) -> Source,
    output: &Output,
) -> Result<Drift> {
    let refs = expand(&args.refs, || source("master").releases())?;
    if refs.is_empty() {
        return Err(Error::Usage("--refs: no ref to read".to_owned()));
    }
    if refs.len() > MANY_REFS {
        output::status(
            output.quiet(),
            format_args!(
                "{} refs: each is read once, then cached{}",
                refs.len(),
                if args.ty == ProgType::TpBtf {
                    " (tracepoints: ~600 headers a ref)"
                } else {
                    ""
                }
            ),
        );
    }
    let mut docs = Vec::with_capacity(refs.len());
    for git_ref in &refs {
        output::status(
            output.quiet(),
            format_args!(
                "{}",
                output::styled(output::style::LABEL, format_args!("reading {git_ref}"))
            ),
        );
        let quiet = Output::new(crate::cli::Format::Json, true, None, true);
        docs.push(at(args.ty, &source(git_ref), arch, &args.name, &quiet)?);
    }
    if docs.iter().all(|doc| doc.is_err()) {
        return Err(Error::HookNotFound {
            kind: args.ty,
            name: args.name.clone(),
            git_ref: refs.join(", "),
            suggestions: Vec::new(),
        });
    }

    let wanted =
        |class: &str| args.only.is_empty() || args.only.iter().any(|only| only.as_str() == class);
    let mut steps = Vec::new();
    for i in 1..docs.len() {
        let changes = match (&docs[i - 1], &docs[i]) {
            (Ok(before), Ok(after)) => {
                let mut changes = Vec::new();
                diff("", before, after, &mut changes);
                // what a program sees first; stable: fields stay in order
                changes.sort_by_key(|change| CLASSES.iter().position(|c| *c == change.class));
                changes
            }
            (Err(_), Ok(_)) => vec![presence(None, Some("there"))],
            (Ok(_), Err(why)) => vec![presence(Some("there"), Some(why))],
            (Err(_), Err(_)) => Vec::new(),
        };
        steps.push(DriftStep {
            from: refs[i - 1].clone(),
            to: refs[i].clone(),
            changes: changes
                .into_iter()
                .filter(|change| wanted(change.class))
                .collect(),
        });
    }
    Ok(Drift {
        name: args.name.clone(),
        kind: args.ty.command(),
        arch: args.ty.per_arch().then(|| arch.to_owned()),
        refs: refs
            .iter()
            .zip(&docs)
            .map(|(git_ref, doc)| DriftRef {
                git_ref: git_ref.clone(),
                present: doc.is_ok(),
                note: doc.as_ref().err().cloned(),
            })
            .collect(),
        steps,
    })
}

fn presence(before: Option<&str>, after: Option<&str>) -> DriftChange {
    DriftChange {
        class: DriftClass::Presence.as_str(),
        field: String::new(),
        before: before.map(str::to_owned),
        after: after.map(str::to_owned),
        diff: Vec::new(),
    }
}

/// For tests: the release list, without GitHub.
#[cfg(test)]
fn releases() -> Result<Vec<String>> {
    let mut tags: Vec<(Vec<u32>, &str)> = ["v6.10", "v6.2", "v6.1", "v5.15", "v6.9"]
        .into_iter()
        .filter_map(|tag| Some((crate::github::release_key(tag)?, tag)))
        .collect();
    tags.sort();
    Ok(tags.into_iter().map(|(_, tag)| tag.to_owned()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn refs(items: &[&str]) -> Result<Vec<String>> {
        expand(
            &items
                .iter()
                .map(|item| (*item).to_owned())
                .collect::<Vec<_>>(),
            releases,
        )
    }

    #[test]
    fn ranges() {
        assert_eq!(refs(&["v6.1..v6.9"]).unwrap(), ["v6.1", "v6.2", "v6.9"]);
        assert_eq!(
            refs(&["v5.15", "v6.2..", "master"]).unwrap(),
            ["v5.15", "v6.2", "v6.9", "v6.10", "master"]
        );
        assert_eq!(
            refs(&["v6.9..master"]).unwrap(),
            ["v6.9", "v6.10", "master"]
        );
        assert!(matches!(refs(&["master..v6.9"]), Err(Error::Usage(_))));
        assert!(matches!(refs(&["v6.9..v6.1"]), Err(Error::Usage(_))));
        // no listing without a range
        assert_eq!(
            expand(&["v6.1".to_owned()], || -> Result<Vec<String>> {
                panic!("listed")
            })
            .unwrap(),
            ["v6.1"]
        );
    }

    #[test]
    fn changes() {
        let mut before = json!({
            "name": "f", "git_ref": "v6.1",
            "prototype": "int f(int a)",
            "defined": {"path": "a.h", "line": 3, "url": "u"},
            "doc": {"description": ["one\ntwo", "three"]},
            "args": [{"name": "a", "type": "int"}],
            "bpf": {"status": "yes", "sections": ["lsm/f"]},
            "types": [{"name": "struct s", "definition": "struct s {\n\tint a;\n};"}]
        });
        let mut after = json!({
            "name": "f", "git_ref": "v6.6",
            "prototype": "int f(int a, int b)",
            "defined": {"path": "b.h", "line": 9, "url": "v"},
            "doc": {"description": ["one\ntwo", "four"]},
            "args": [{"name": "a", "type": "int"}, {"name": "b", "type": "int"}],
            "bpf": {"status": "sleepable", "sections": ["lsm/f", "lsm.s/f"]},
            "types": [{"name": "struct s", "definition": "struct s {\n\tint a;\n\tint b;\n};"}]
        });
        normalize(&mut before);
        normalize(&mut after);
        let mut changes = Vec::new();
        diff("", &before, &after, &mut changes);
        changes.sort_by_key(|change| CLASSES.iter().position(|c| *c == change.class));
        let found: Vec<(&str, &str, Option<&str>, Option<&str>)> = changes
            .iter()
            .map(|c| {
                (
                    c.class,
                    c.field.as_str(),
                    c.before.as_deref(),
                    c.after.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            found,
            [
                ("behavior", "args", None, Some("b: int")),
                ("behavior", "bpf.sections", None, Some("lsm.s/f")),
                ("behavior", "bpf.status", Some("yes"), Some("sleepable")),
                (
                    "behavior",
                    "prototype",
                    Some("int f(int a)"),
                    Some("int f(int a, int b)")
                ),
                ("documentation", "doc.description", None, None),
                ("types", "types[struct s].definition", None, None),
                ("location", "defined.path", Some("a.h"), Some("b.h")),
            ]
        );
        assert_eq!(changes[4].diff, ["- three", "+ four"]);
        assert_eq!(changes[5].diff, ["+ \tint b;"]);
    }
}
