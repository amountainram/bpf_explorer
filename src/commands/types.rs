//! The definitions of the types a hook or tracepoint takes, found the way
//! the compiler finds them: in the file that uses them, then in what it
//! `#include`s, level by level. Each level comes in a few GraphQL queries,
//! hence a token is needed past the first files.

use crate::{
    error::Error,
    github::Source,
    kernel::{c, includes},
    model::{Location, TypeDoc},
};
use std::collections::{HashMap, HashSet};

/// How many `#include` levels deep to look.
const MAX_DEPTH: usize = 4;
/// How many headers to read at most.
const MAX_FILES: usize = 1500;

/// The definition of each of `names`, looked for from the `start` files
/// (path and text) through their includes.
pub fn resolve(
    source: &Source,
    arch: &str,
    start: Vec<(String, String)>,
    names: &[String],
) -> Vec<TypeDoc> {
    if names.is_empty() {
        return Vec::new();
    }
    let origin = start
        .first()
        .map(|(path, _)| path.clone())
        .unwrap_or_default();
    let mut found: HashMap<String, TypeDoc> = HashMap::new();
    let mut pending: Vec<String> = names.to_vec();
    let mut visited: HashSet<String> = start.iter().map(|(path, _)| path.clone()).collect();
    let mut level = start;
    let mut failure: Option<String> = None;
    let mut depth = 0;

    // the files of the tree: includes resolve to those that exist
    let mut tree: Option<HashSet<String>> = None;
    // the `-I` of each directory's Makefile
    let mut dir_flags: HashMap<String, Vec<String>> = HashMap::new();

    loop {
        for (path, text) in &level {
            pending.retain(|name| match c::find_definition(text, name) {
                Some(def) => {
                    found.insert(
                        name.clone(),
                        TypeDoc {
                            name: name.clone(),
                            location: Some(Location {
                                url: source.blob_url(path, Some(def.line)),
                                path: path.clone(),
                                line: def.line,
                            }),
                            definition: Some(def.text),
                            note: None,
                        },
                    );
                    false
                }
                None => true,
            });
        }
        if pending.is_empty() || depth == MAX_DEPTH || visited.len() >= MAX_FILES {
            break;
        }
        if tree.is_none() {
            match source
                .tree()
                .and_then(|files| super::check_arch(arch, &files).map(|()| files))
            {
                Ok(files) => tree = Some(files.into_iter().map(|file| file.path).collect()),
                Err(err) => {
                    failure = Some(err.to_string());
                    break;
                }
            }
        }
        let exists = tree.as_ref().expect("listed");

        // the Makefiles of the level's directories, not read yet
        let dir_of = |path: &str| {
            path.rsplit_once('/')
                .map_or(String::new(), |(d, _)| d.to_owned())
        };
        let mut makefiles: Vec<String> = Vec::new();
        for (path, _) in &level {
            let dir = dir_of(path);
            let makefile = format!("{dir}/Makefile");
            if let std::collections::hash_map::Entry::Vacant(entry) = dir_flags.entry(dir) {
                entry.insert(Vec::new());
                if exists.contains(&makefile) {
                    makefiles.push(makefile);
                }
            }
        }
        if !makefiles.is_empty()
            && let Ok(texts) = source.fetch_many(&makefiles)
        {
            for (makefile, text) in makefiles.iter().zip(texts) {
                let dir = dir_of(makefile);
                let dirs = text
                    .map(|text| includes::makefile_dirs(&text, &dir))
                    .unwrap_or_default();
                dir_flags.insert(dir, dirs);
            }
        }

        let mut next: Vec<String> = Vec::new();
        for (path, text) in &level {
            let extra = dir_flags
                .get(&dir_of(path))
                .map(Vec::as_slice)
                .unwrap_or_default();
            for candidates in includes::includes(text, path, arch, extra) {
                if let Some(file) = candidates.into_iter().find(|file| exists.contains(file))
                    && visited.insert(file.clone())
                {
                    next.push(file);
                }
            }
        }
        if next.is_empty() {
            break;
        }
        next.truncate(MAX_FILES.saturating_sub(visited.len() - next.len()));
        tracing::debug!(
            depth = depth + 1,
            headers = next.len(),
            "following includes"
        );
        match source.fetch_many(&next) {
            Ok(texts) => {
                level = next
                    .into_iter()
                    .zip(texts)
                    .filter_map(|(path, text)| Some((path, text?)))
                    .collect();
            }
            // the cache answers without a token, as far as it goes
            Err(Error::NeedsToken { .. }) => {
                failure = Some(
                    "following #include further needs a GitHub token: log in with \
                     `gh auth login`, or set GITHUB_TOKEN"
                        .to_owned(),
                );
                break;
            }
            Err(err) => {
                crate::output::warn(format_args!("{err}"));
                failure = Some(err.to_string());
                break;
            }
        }
        depth += 1;
    }

    let note = failure.unwrap_or_else(|| {
        format!(
            "not found in the {} files {origin} includes, {depth} levels deep",
            visited.len()
        )
    });
    names
        .iter()
        .map(|name| {
            found.remove(name).unwrap_or_else(|| TypeDoc {
                name: name.clone(),
                location: None,
                definition: None,
                note: Some(note.clone()),
            })
        })
        .collect()
}
