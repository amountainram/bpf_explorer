//! The kernel sources, file by file, from the GitHub API of torvalds/linux,
//! cached on disk:
//!
//! - a tag (`v6.12`) or a commit id never changes: once fetched, a file is
//!   read from the cache, without any request;
//! - a branch (`master`) does: a file fetched within the hour is read from
//!   the cache; an older one is asked again with its ETag, and a 304 reads
//!   the cache (without a token GitHub counts the 304s against the 60
//!   requests an hour, hence the hour);
//! - when GitHub refuses (rate limit) or cannot be reached, a cached copy,
//!   however old, is used with a warning;
//! - `--refresh` asks for every file again.
//!
//! Requests are authenticated, for 5000 an hour instead of 60, with the first
//! token found: `GITHUB_TOKEN`, `GH_TOKEN`, then the GitHub CLI's
//! (`gh auth token`) if `gh` is installed and logged in. Else anonymous. The
//! token is looked for at the first request: a run the cache serves never
//! starts `gh`.
//!
//! Many files at once (all the trace headers, the headers a type may be in)
//! come in batches through the GraphQL API, which needs a token. The list
//! of the files of the tree comes from the trees API, a request per
//! top-level directory: the whole tree is more than one listing holds.
//!
//! The cache is `bpf_explorer/linux/<ref>/<path>` in the OS cache dir, the
//! tree listings `bpf_explorer/linux/.trees/<sha>`: a tree id names its
//! content, which never changes.

use crate::{
    error::{Error, Result},
    output,
};
use std::{
    fs,
    io::{self, Read as _},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::OnceLock,
    time::{Duration, Instant},
};

const REPO: &str = "torvalds/linux";
const API: &str = "https://api.github.com";
const TOKEN_ENVS: [&str; 2] = ["GITHUB_TOKEN", "GH_TOKEN"];
/// How long `gh auth token` may take: it reads a file or the keychain.
const GH_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a file of a branch is used without asking GitHub.
const FRESH: Duration = Duration::from_secs(3600);
/// Files per GraphQL query.
const BATCH: usize = 40;
/// GraphQL queries at once.
const PARALLEL: usize = 4;
/// How long a code search result is used: it searches the default branch.
const SEARCH_FRESH: Duration = Duration::from_secs(24 * 3600);
/// Files fetched one request each, without a token, before giving up: the
/// anonymous budget is 60 an hour.
const ANONYMOUS_MAX: usize = 12;

/// A file of the tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeFile {
    pub path: String,
    pub size: u64,
}

/// Reads the files of one kernel ref.
pub struct Source {
    agent: ureq::Agent,
    /// Looked for at the first request, see [`find_token`].
    token: OnceLock<Option<String>>,
    git_ref: String,
    cache: Option<PathBuf>,
    refresh: bool,
    quiet: bool,
    /// Only the cache, whatever its age: never GitHub (shell completion).
    offline: bool,
}

impl Source {
    pub fn new(git_ref: &str, timeout: u64, refresh: bool, quiet: bool) -> Self {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(timeout)))
            .http_status_as_error(false)
            .user_agent(concat!(
                env!("CARGO_PKG_NAME"),
                "/",
                env!("CARGO_PKG_VERSION")
            ))
            .build()
            .into();
        let cache = dirs::cache_dir().map(|dir| {
            dir.join(env!("CARGO_PKG_NAME"))
                .join("linux")
                .join(encode_ref(git_ref))
        });
        Self {
            agent,
            token: OnceLock::new(),
            git_ref: git_ref.to_owned(),
            cache,
            refresh,
            quiet,
            offline: false,
        }
    }

    /// Reads only the cache, however old, and never asks GitHub: what is not
    /// cached is [`Error::NotCached`].
    pub fn offline(git_ref: &str) -> Self {
        Self {
            offline: true,
            ..Self::new(git_ref, 1, false, true)
        }
    }

    fn not_cached(&self, what: &str) -> Result<()> {
        match self.offline {
            true => Err(Error::NotCached(what.to_owned())),
            false => Ok(()),
        }
    }

    /// The token of the requests, found once for all the threads.
    fn token(&self) -> Option<&str> {
        // no `gh auth token` to run when completing
        if self.offline {
            return None;
        }
        self.token.get_or_init(find_token).as_deref()
    }

    /// Whether a cached `file` can be used without asking GitHub.
    fn usable(&self, file: &Path) -> bool {
        !self.refresh
            && age(file).is_some_and(|age| self.offline || self.immutable() || age < FRESH)
    }

    /// The rate limit error a response means, if any.
    fn rate_limited(&self, response: &ureq::http::Response<ureq::Body>) -> Option<Error> {
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
        };
        let status = response.status().as_u16();
        let limited = matches!(status, 403 | 429)
            && (header("x-ratelimit-remaining") == Some("0") || header("retry-after").is_some());
        if !limited {
            return None;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        let reset = header("x-ratelimit-reset")
            .and_then(|reset| reset.parse().ok())
            .or_else(|| {
                header("retry-after")
                    .and_then(|secs| secs.parse::<u64>().ok())
                    .map(|secs| now + secs)
            });
        Some(Error::RateLimited {
            reset,
            authenticated: self.token().is_some(),
        })
    }

    /// A JSON GET of the REST API: `None` on 404.
    fn get_json(&self, url: &str) -> Result<Option<serde_json::Value>> {
        self.not_cached(url)?;
        tracing::info!(%url, "GET");
        let mut request = self
            .agent
            .get(url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(token) = self.token() {
            request = request.header("Authorization", &format!("Bearer {token}"));
        }
        let mut response = request.call().map_err(|source| Error::Network {
            url: url.to_owned(),
            source: Box::new(source),
        })?;
        if let Some(err) = self.rate_limited(&response) {
            return Err(err);
        }
        let status = response.status().as_u16();
        match status {
            200 => {
                let body = response
                    .body_mut()
                    .with_config()
                    .limit(64 * 1024 * 1024)
                    .read_to_string()
                    .map_err(|source| Error::Network {
                        url: url.to_owned(),
                        source: Box::new(source),
                    })?;
                serde_json::from_str(&body)
                    .map(Some)
                    .map_err(|err| Error::Http {
                        url: url.to_owned(),
                        status,
                        message: format!("invalid JSON: {err}"),
                    })
            }
            404 | 422 => Ok(None),
            _ => Err(Error::Http {
                url: url.to_owned(),
                status,
                message: api_message(&mut response),
            }),
        }
    }

    /// Every file of the tree at the ref.
    pub fn tree(&self) -> Result<Vec<TreeFile>> {
        let root_cache = self.cache.as_ref().map(|dir| dir.join(".tree"));
        let root = match root_cache.as_deref().filter(|file| self.usable(file)) {
            Some(file) => read_cache(file).map(|text| parse_listing(&text)),
            None => None,
        };
        let root = match root {
            Some(root) => root,
            None => {
                output::status(
                    self.quiet,
                    output::styled(
                        output::style::LABEL,
                        format_args!("listing the tree at {}", self.git_ref),
                    ),
                );
                let url = format!(
                    "{API}/repos/{REPO}/git/trees/{}",
                    encode_query(&self.git_ref)
                );
                let json = self
                    .get_json(&url)?
                    .ok_or_else(|| Error::RefNotFound(self.git_ref.clone()))?;
                let root = listing(&json, "");
                if let Some(file) = &root_cache {
                    write_cache(file, &format_listing(&root));
                }
                root
            }
        };

        let mut files: Vec<TreeFile> = Vec::new();
        let mut dirs: Vec<(String, String)> = Vec::new();
        for entry in root {
            match entry {
                Entry::File(file) => files.push(file),
                Entry::Dir { path, sha } => dirs.push((path, sha)),
            }
        }
        let subtrees: Vec<Result<Vec<TreeFile>>> = std::thread::scope(|scope| {
            let handles: Vec<_> = dirs
                .iter()
                .map(|(path, sha)| scope.spawn(move || self.subtree(path, sha)))
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("listing panicked"))
                .collect()
        });
        for subtree in subtrees {
            files.extend(subtree?);
        }
        Ok(files)
    }

    /// The files under the tree `sha`, at `prefix`, from the cache or GitHub.
    fn subtree(&self, prefix: &str, sha: &str) -> Result<Vec<TreeFile>> {
        let cached = self
            .cache
            .as_ref()
            .and_then(|dir| dir.parent())
            .map(|dir| dir.join(".trees").join(sha));
        if let Some(text) = cached.as_deref().and_then(read_cache) {
            return Ok(parse_listing(&text)
                .into_iter()
                .filter_map(|entry| match entry {
                    Entry::File(file) => Some(file),
                    Entry::Dir { .. } => None,
                })
                .collect());
        }
        let url = format!("{API}/repos/{REPO}/git/trees/{sha}?recursive=1");
        let json = self.get_json(&url)?.ok_or_else(|| Error::Http {
            url: url.clone(),
            status: 404,
            message: "tree not found".to_owned(),
        })?;
        let mut files = Vec::new();
        if json["truncated"].as_bool() == Some(true) {
            // too big for one listing: its directories one by one
            let url = format!("{API}/repos/{REPO}/git/trees/{sha}");
            let json = self.get_json(&url)?.unwrap_or_default();
            for entry in listing(&json, prefix) {
                match entry {
                    Entry::File(file) => files.push(file),
                    Entry::Dir { path, sha } => files.extend(self.subtree(&path, &sha)?),
                }
            }
        } else {
            files.extend(
                listing(&json, prefix)
                    .into_iter()
                    .filter_map(|entry| match entry {
                        Entry::File(file) => Some(file),
                        Entry::Dir { .. } => None,
                    }),
            );
        }
        if let Some(file) = &cached {
            let entries: Vec<Entry> = files.iter().cloned().map(Entry::File).collect();
            write_cache(file, &format_listing(&entries));
        }
        Ok(files)
    }

    /// The text of each of `paths`, in order, `None` for those not in the
    /// tree: from the cache, else by GraphQL in batches. Without a token, a
    /// request each, up to a few.
    pub fn fetch_many(&self, paths: &[String]) -> Result<Vec<Option<String>>> {
        let mut texts: Vec<Option<Option<String>>> = vec![None; paths.len()];
        let mut missing: Vec<usize> = Vec::new();
        for (i, path) in paths.iter().enumerate() {
            let cached = self.cache.as_ref().map(|dir| dir.join(path));
            if let Some(file) = cached.as_deref().filter(|file| self.usable(file))
                && let Some(text) = read_source(file)
            {
                texts[i] = Some(Some(text));
            } else if cached
                .as_deref()
                .map(|file| sidecar(file, "missing"))
                .is_some_and(|file| self.usable(&file))
            {
                texts[i] = Some(None);
            } else {
                missing.push(i);
            }
        }
        if missing.is_empty() {
            return Ok(texts.into_iter().map(Option::unwrap_or_default).collect());
        }
        self.not_cached(&paths[missing[0]])?;
        tracing::debug!(
            cached = paths.len() - missing.len(),
            missing = missing.len(),
            "fetch_many"
        );

        if self.token().is_none() {
            if missing.len() > ANONYMOUS_MAX {
                return Err(Error::NeedsToken {
                    files: missing.len(),
                });
            }
            let wanted: Vec<&str> = missing.iter().map(|&i| paths[i].as_str()).collect();
            for (&i, result) in missing.iter().zip(self.fetch_all(&wanted)) {
                texts[i] = Some(result?);
            }
            return Ok(texts.into_iter().map(Option::unwrap_or_default).collect());
        }

        output::status(
            self.quiet,
            output::styled(
                output::style::LABEL,
                format_args!("fetching {} files at {}", missing.len(), self.git_ref),
            ),
        );
        let batches: Vec<&[usize]> = missing.chunks(BATCH).collect();
        for group in batches.chunks(PARALLEL) {
            let results: Vec<Result<Vec<Option<String>>>> = std::thread::scope(|scope| {
                let handles: Vec<_> = group
                    .iter()
                    .map(|batch| {
                        let batch_paths: Vec<&str> =
                            batch.iter().map(|&i| paths[i].as_str()).collect();
                        scope.spawn(move || self.graphql_files(&batch_paths))
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| handle.join().expect("graphql panicked"))
                    .collect()
            });
            for (batch, result) in group.iter().zip(results) {
                for (&i, text) in batch.iter().zip(result?) {
                    if let Some(file) = self.cache.as_ref().map(|dir| dir.join(&paths[i])) {
                        match &text {
                            Some(text) => write_cache(&file, text),
                            None => write_cache(&sidecar(&file, "missing"), ""),
                        }
                    }
                    texts[i] = Some(text);
                }
            }
        }
        Ok(texts.into_iter().map(Option::unwrap_or_default).collect())
    }

    /// One GraphQL query for the text of `paths` at the ref.
    fn graphql_files(&self, paths: &[&str]) -> Result<Vec<Option<String>>> {
        self.not_cached(paths.first().copied().unwrap_or("files"))?;
        let mut query = String::from("query { repository(owner: \"torvalds\", name: \"linux\") {");
        for (i, path) in paths.iter().enumerate() {
            let expression = format!("{}:{path}", self.git_ref);
            query.push_str(&format!(
                " f{i}: object(expression: {}) {{ ... on Blob {{ text isTruncated }} }}",
                serde_json::Value::String(expression)
            ));
        }
        query.push_str(" } }");
        let url = format!("{API}/graphql");
        tracing::info!(files = paths.len(), "POST graphql");
        let body = serde_json::json!({ "query": query }).to_string();
        let mut request = self
            .agent
            .post(&url)
            .header("Content-Type", "application/json");
        if let Some(token) = self.token() {
            request = request.header("Authorization", &format!("Bearer {token}"));
        }
        let mut response = request.send(&body).map_err(|source| Error::Network {
            url: url.clone(),
            source: Box::new(source),
        })?;
        if let Some(err) = self.rate_limited(&response) {
            return Err(err);
        }
        let status = response.status().as_u16();
        let text = response
            .body_mut()
            .with_config()
            .limit(256 * 1024 * 1024)
            .read_to_string()
            .map_err(|source| Error::Network {
                url: url.clone(),
                source: Box::new(source),
            })?;
        let json: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
        if status != 200 {
            return Err(Error::Http {
                url,
                status,
                message: json["message"].as_str().unwrap_or(&text).to_owned(),
            });
        }
        if let Some(errors) = json["errors"].as_array()
            && !errors.is_empty()
        {
            if errors.iter().any(|e| e["type"] == "RATE_LIMITED") {
                return Err(Error::RateLimited {
                    reset: None,
                    authenticated: true,
                });
            }
            let message = errors
                .iter()
                .filter_map(|e| e["message"].as_str())
                .collect::<Vec<_>>()
                .join("; ");
            // an unknown ref is no error, only no files: say it
            if json["data"]["repository"].is_null() || message.is_empty() {
                return Err(Error::Http {
                    url,
                    status,
                    message,
                });
            }
            tracing::debug!(%message, "graphql errors");
        }
        let repository = &json["data"]["repository"];
        (0..paths.len())
            .map(|i| {
                let blob = &repository[format!("f{i}")];
                match blob["text"].as_str() {
                    // GraphQL cuts a blob's text at 512000 bytes (verifier.c,
                    // libbpf.c...): the REST API serves it whole
                    Some(_) if blob["isTruncated"].as_bool() == Some(true) => {
                        tracing::debug!(path = paths[i], "truncated by GraphQL: fetched whole");
                        self.request(paths[i], None, None, None)
                    }
                    text => Ok(text.map(str::to_owned)),
                }
            })
            .collect()
    }

    pub fn git_ref(&self) -> &str {
        &self.git_ref
    }

    /// The paths code search finds for `query` in torvalds/linux, best first.
    /// It searches the default branch only, whatever the ref: check what it
    /// finds. Needs a token (`name` is what it is for); cached a day.
    pub fn search_code(&self, query: &str, name: &str) -> Result<Vec<String>> {
        let cached = self
            .cache
            .as_ref()
            .and_then(|dir| dir.parent())
            .map(|dir| dir.join(".search").join(encode_ref(query)));
        if let Some(file) = &cached
            && !self.refresh
            && age(file).is_some_and(|age| self.offline || age < SEARCH_FRESH)
            && let Some(text) = read_cache(file)
        {
            return Ok(text.lines().map(str::to_owned).collect());
        }
        self.not_cached(query)?;
        if self.token().is_none() {
            return Err(Error::SearchNeedsToken {
                name: name.to_owned(),
            });
        }
        output::status(
            self.quiet,
            format_args!("searching GitHub code for {query}"),
        );
        let url = format!(
            "{API}/search/code?per_page=50&q={}",
            encode_query(&format!("{query} repo:{REPO}"))
        );
        let json = self.get_json(&url)?.unwrap_or_default();
        let paths: Vec<String> = json["items"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item["path"].as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        if let Some(file) = &cached {
            write_cache(file, &paths.join("\n"));
        }
        Ok(paths)
    }

    /// The release tags of torvalds/linux (`v6.1`, not `v6.1-rc1`), oldest
    /// first. One request; cached a day.
    pub fn releases(&self) -> Result<Vec<String>> {
        let cached = self
            .cache
            .as_ref()
            .and_then(|dir| dir.parent())
            .map(|dir| dir.join(".tags"));
        if let Some(file) = &cached
            && !self.refresh
            && age(file).is_some_and(|age| self.offline || age < SEARCH_FRESH)
            && let Some(text) = read_cache(file)
        {
            return Ok(text.lines().map(str::to_owned).collect());
        }
        output::status(self.quiet, format_args!("listing the tags of {REPO}"));
        let json = self
            .get_json(&format!("{API}/repos/{REPO}/git/matching-refs/tags/v"))?
            .unwrap_or_default();
        let mut tags: Vec<(Vec<u32>, String)> = json
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|item| item["ref"].as_str()?.strip_prefix("refs/tags/"))
            .filter_map(|tag| Some((release_key(tag)?, tag.to_owned())))
            .collect();
        tags.sort();
        let tags: Vec<String> = tags.into_iter().map(|(_, tag)| tag).collect();
        if let Some(file) = &cached
            && !tags.is_empty()
        {
            write_cache(file, &tags.join("\n"));
        }
        Ok(tags)
    }

    /// The page of `path` at line `line` on github.com.
    pub fn blob_url(&self, path: &str, line: Option<usize>) -> String {
        let mut url = format!("https://github.com/{REPO}/blob/{}/{path}", self.git_ref);
        if let Some(line) = line {
            url.push_str(&format!("#L{line}"));
        }
        url
    }

    /// Whether the ref can never change: a version tag or a full commit id.
    fn immutable(&self) -> bool {
        is_immutable(&self.git_ref)
    }

    /// The text of `path`, `None` if the tree at the ref has no such file.
    pub fn fetch(&self, path: &str) -> Result<Option<String>> {
        let cached = self.cache.as_ref().map(|dir| dir.join(path));
        let etag_file = cached.as_ref().map(|file| sidecar(file, "etag"));
        let missing_file = cached.as_ref().map(|file| sidecar(file, "missing"));

        let usable = |file: &Path| self.usable(file);
        if let Some(file) = cached.as_deref().filter(|file| usable(file))
            && let Some(text) = read_source(file)
        {
            tracing::debug!(path, "cache hit");
            return Ok(Some(text));
        }
        if missing_file.as_deref().is_some_and(usable) {
            tracing::debug!(path, "cached as missing");
            return Ok(None);
        }
        let etag = (!self.refresh)
            .then(|| etag_file.as_deref().and_then(read_cache))
            .flatten()
            .filter(|_| cached.as_deref().is_some_and(Path::exists));

        match self.request(
            path,
            etag.as_deref(),
            cached.as_deref(),
            etag_file.as_deref(),
        ) {
            Ok(Some(text)) => Ok(Some(text)),
            Ok(None) => {
                if let Some(file) = &missing_file {
                    write_cache(file, "");
                }
                Ok(None)
            }
            // better old than nothing
            Err(err @ (Error::RateLimited { .. } | Error::Network { .. })) => {
                let stale = cached
                    .as_deref()
                    .and_then(|file| Some((read_cache(file)?, age(file)?)));
                match stale {
                    Some((text, age)) => {
                        output::warn(format_args!(
                            "{err}: using {path} as cached {} ago",
                            human_duration(age)
                        ));
                        Ok(Some(text))
                    }
                    None => Err(err),
                }
            }
            Err(err) => Err(err),
        }
    }

    /// Asks GitHub for `path`, with the `etag` of the `cached` copy if any.
    fn request(
        &self,
        path: &str,
        etag: Option<&str>,
        cached: Option<&Path>,
        etag_file: Option<&Path>,
    ) -> Result<Option<String>> {
        self.not_cached(path)?;
        let url = format!(
            "{API}/repos/{REPO}/contents/{path}?ref={}",
            encode_query(&self.git_ref)
        );
        if etag.is_none() {
            output::status(
                self.quiet,
                format_args!(
                    "{}",
                    output::styled(
                        output::style::LABEL,
                        format_args!("fetching {path} at {}", self.git_ref)
                    )
                ),
            );
        }
        tracing::info!(%url, revalidate = etag.is_some(), "GET");
        let mut request = self
            .agent
            .get(&url)
            .header("Accept", "application/vnd.github.raw")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(token) = self.token() {
            request = request.header("Authorization", &format!("Bearer {token}"));
        }
        if let Some(etag) = &etag {
            request = request.header("If-None-Match", etag.trim());
        }
        let mut response = request.call().map_err(|source| Error::Network {
            url: url.clone(),
            source: Box::new(source),
        })?;
        let status = response.status().as_u16();
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        };
        tracing::debug!(
            status,
            remaining = header("x-ratelimit-remaining").as_deref(),
            "response"
        );

        match status {
            304 => {
                tracing::debug!(path, "not modified");
                let file = cached.expect("revalidated from the cache");
                let text = read_cache(file).ok_or_else(|| Error::Parse {
                    path: file.display().to_string(),
                    what: "cache entry vanished".to_owned(),
                })?;
                // fresh for another hour
                write_cache(file, &text);
                Ok(Some(text))
            }
            200 => {
                let new_etag = header("etag");
                let text =
                    response
                        .body_mut()
                        .read_to_string()
                        .map_err(|source| Error::Network {
                            url: url.clone(),
                            source: Box::new(source),
                        })?;
                if let Some(file) = cached {
                    write_cache(file, &text);
                    match (&new_etag, etag_file) {
                        (Some(tag), Some(etag_file)) if !self.immutable() => {
                            write_cache(etag_file, tag)
                        }
                        _ => {}
                    }
                }
                Ok(Some(text))
            }
            403 | 429
                if header("x-ratelimit-remaining").as_deref() == Some("0")
                    || header("retry-after").is_some() =>
            {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or_default();
                let reset = header("x-ratelimit-reset")
                    .and_then(|reset| reset.parse().ok())
                    .or_else(|| {
                        header("retry-after")
                            .and_then(|secs| secs.parse::<u64>().ok())
                            .map(|secs| now + secs)
                    });
                Err(Error::RateLimited {
                    reset,
                    authenticated: self.token().is_some(),
                })
            }
            404 | 422 => {
                let message = api_message(&mut response);
                if message.contains("No commit found") {
                    return Err(Error::RefNotFound(self.git_ref.clone()));
                }
                Ok(None)
            }
            _ => Err(Error::Http {
                url,
                status,
                message: api_message(&mut response),
            }),
        }
    }

    /// The text of each of `paths`, fetched in parallel, in order.
    pub fn fetch_all(&self, paths: &[&str]) -> Vec<Result<Option<String>>> {
        std::thread::scope(|scope| {
            let handles: Vec<_> = paths
                .iter()
                .map(|path| scope.spawn(move || self.fetch(path)))
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("fetch panicked"))
                .collect()
        })
    }
}

/// An entry of a tree listing.
#[derive(Debug, Clone)]
enum Entry {
    File(TreeFile),
    Dir { path: String, sha: String },
}

/// The entries of a trees API response, under `prefix`.
fn listing(json: &serde_json::Value, prefix: &str) -> Vec<Entry> {
    let join = |path: &str| {
        if prefix.is_empty() {
            path.to_owned()
        } else {
            format!("{prefix}/{path}")
        }
    };
    json["tree"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let path = join(entry["path"].as_str()?);
            match entry["type"].as_str()? {
                "blob" => Some(Entry::File(TreeFile {
                    path,
                    size: entry["size"].as_u64().unwrap_or_default(),
                })),
                "tree" => Some(Entry::Dir {
                    path,
                    sha: entry["sha"].as_str()?.to_owned(),
                }),
                // submodules
                _ => None,
            }
        })
        .collect()
}

/// A listing as cached: `f <size> <path>` and `d <sha> <path>` lines.
fn format_listing(entries: &[Entry]) -> String {
    let mut out = String::new();
    for entry in entries {
        match entry {
            Entry::File(file) => out.push_str(&format!("f {} {}\n", file.size, file.path)),
            Entry::Dir { path, sha } => out.push_str(&format!("d {sha} {path}\n")),
        }
    }
    out
}

fn parse_listing(text: &str) -> Vec<Entry> {
    text.lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, ' ');
            let (kind, value, path) = (parts.next()?, parts.next()?, parts.next()?);
            match kind {
                "f" => Some(Entry::File(TreeFile {
                    path: path.to_owned(),
                    size: value.parse().ok()?,
                })),
                "d" => Some(Entry::Dir {
                    path: path.to_owned(),
                    sha: value.to_owned(),
                }),
                _ => None,
            }
        })
        .collect()
}

/// The first of `GITHUB_TOKEN`, `GH_TOKEN` and `gh auth token`.
fn find_token() -> Option<String> {
    for name in TOKEN_ENVS {
        if let Ok(token) = std::env::var(name)
            && !token.trim().is_empty()
        {
            tracing::debug!(from = name, "GitHub token");
            return Some(token.trim().to_owned());
        }
    }
    match gh_token() {
        Ok(token) => {
            tracing::debug!(from = "gh auth token", "GitHub token");
            Some(token)
        }
        Err(why) => {
            tracing::debug!(%why, "no GitHub token: anonymous requests");
            None
        }
    }
}

/// The token of the GitHub CLI for github.com: an error if `gh` is not
/// installed, not logged in, or too slow. It never prompts: no stdin.
fn gh_token() -> std::result::Result<String, String> {
    let mut child = Command::new("gh")
        .args(["auth", "token", "--hostname", "github.com"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| format!("cannot run gh: {err}"))?;
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() < GH_TIMEOUT => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("gh auth token took over {GH_TIMEOUT:?}"));
            }
            Err(err) => return Err(format!("gh auth token: {err}")),
        }
    };
    let mut token = String::new();
    if let Some(mut stdout) = child.stdout.take() {
        let _ = stdout.read_to_string(&mut token);
    }
    let token = token.trim();
    if !status.success() || token.is_empty() {
        return Err(format!("gh auth token: {status} (not logged in?)"));
    }
    Ok(token.to_owned())
}

/// The `message` of a GitHub error response.
fn api_message(response: &mut ureq::http::Response<ureq::Body>) -> String {
    let body = response.body_mut().read_to_string().unwrap_or_default();
    serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|value| value.get("message")?.as_str().map(str::to_owned))
        .unwrap_or(body)
}

/// The version of a release tag, to sort by: `v2.6.11` is `[2, 6, 11]`;
/// `None` for `-rc` tags and others.
pub fn release_key(tag: &str) -> Option<Vec<u32>> {
    tag.strip_prefix('v')?
        .split('.')
        .map(|part| part.parse().ok())
        .collect()
}

pub fn is_immutable(git_ref: &str) -> bool {
    let is_tag = git_ref
        .strip_prefix('v')
        .and_then(|rest| rest.split('-').next())
        .is_some_and(|version| {
            !version.is_empty()
                && version
                    .split('.')
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        });
    let is_commit = git_ref.len() == 40 && git_ref.bytes().all(|b| b.is_ascii_hexdigit());
    is_tag || is_commit
}

/// `git_ref` as one directory name.
/// The refs with files in the cache, the last used first.
pub fn cached_refs() -> Vec<String> {
    let Some(dir) = dirs::cache_dir().map(|dir| dir.join(env!("CARGO_PKG_NAME")).join("linux"))
    else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut refs: Vec<(Duration, String)> = entries
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let used = age(&entry.path())?;
            (!name.starts_with('.')).then(|| (used, decode_ref(&name)))
        })
        .collect();
    refs.sort();
    refs.into_iter().map(|(_, git_ref)| git_ref).collect()
}

/// The ref a cache directory is named after: `%XX` decoded.
fn decode_ref(name: &str) -> String {
    let mut bytes = Vec::new();
    let mut rest = name.as_bytes();
    while let Some((&byte, tail)) = rest.split_first() {
        let hex = tail
            .get(..2)
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match (byte, hex) {
            (b'%', Some(value)) => {
                bytes.push(value);
                rest = &tail[2..];
            }
            _ => {
                bytes.push(byte);
                rest = tail;
            }
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn encode_ref(git_ref: &str) -> String {
    let mut out = String::new();
    for byte in git_ref.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'_'
                if !out.is_empty() || byte != b'.' =>
            {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// `value` for a URL query.
fn encode_query(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn sidecar(file: &Path, extension: &str) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(".");
    name.push(extension);
    PathBuf::from(name)
}

/// How long ago `file` was written.
fn age(file: &Path) -> Option<Duration> {
    let modified = fs::metadata(file).and_then(|meta| meta.modified()).ok()?;
    Some(modified.elapsed().unwrap_or_default())
}

/// `3 min`, `2 h`, `5 days`.
fn human_duration(duration: Duration) -> String {
    let minutes = duration.as_secs() / 60;
    match minutes {
        0..60 => format!("{minutes} min"),
        60..2880 => format!("{} h", minutes / 60),
        _ => format!("{} days", minutes / 1440),
    }
}

fn read_cache(file: &Path) -> Option<String> {
    fs::read_to_string(file).ok()
}

/// How many bytes of a blob GraphQL returns at most: a cached file of
/// exactly this size was cut by it, before `isTruncated` was asked.
const GRAPHQL_TEXT_LIMIT: usize = 512_000;

/// A cached kernel source file, unless it is a truncated one.
fn read_source(file: &Path) -> Option<String> {
    read_cache(file).filter(|text| text.len() != GRAPHQL_TEXT_LIMIT)
}

/// Writes `text` to `file` atomically. A cache that cannot be written is
/// only slower: a warning, not an error.
fn write_cache(file: &Path, text: &str) {
    let write = || -> io::Result<()> {
        if let Some(dir) = file.parent() {
            fs::create_dir_all(dir)?;
        }
        let tmp = sidecar(file, &format!("tmp{}", std::process::id()));
        fs::write(&tmp, text)?;
        fs::rename(&tmp, file)
    };
    if let Err(err) = write() {
        output::warn(format_args!("cannot cache {}: {err}", file.display()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn immutable_refs() {
        for git_ref in ["v6.12", "v5.10.1", "v6.13-rc1", &"a".repeat(40)] {
            assert!(is_immutable(git_ref), "{git_ref}");
        }
        for git_ref in ["master", "main", "v", "vfs-fixes", "v6.", "abc123"] {
            assert!(!is_immutable(git_ref), "{git_ref}");
        }
    }

    #[test]
    fn listings_round_trip() {
        let json = serde_json::json!({"tree": [
            {"path": "a.h", "type": "blob", "size": 3, "sha": "1"},
            {"path": "sub dir", "type": "tree", "sha": "abc"},
            {"path": "mod", "type": "commit", "sha": "def"},
        ]});
        let entries = listing(&json, "include");
        assert_eq!(entries.len(), 2);
        let text = format_listing(&entries);
        assert_eq!(text, "f 3 include/a.h\nd abc include/sub dir\n");
        assert_eq!(format_listing(&parse_listing(&text)), text);
    }

    #[test]
    fn refs_are_one_directory() {
        assert_eq!(encode_ref("v6.12"), "v6.12");
        assert_eq!(encode_ref("a/b"), "a%2Fb");
        assert_eq!(encode_ref(".."), "%2E.");
        for git_ref in ["v6.12", "a/b", "..", "feat/x%y"] {
            assert_eq!(decode_ref(&encode_ref(git_ref)), git_ref);
        }
    }
}
