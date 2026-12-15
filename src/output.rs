//! Everything printed goes through here, by kind:
//!
//! - **data**, what the command was asked for: on stdout (through a pager
//!   on a terminal) or in the `--file`, for humans, as Markdown or as JSON
//!   (`-o`), and nothing else ever goes there, so it can be piped;
//! - **status**, what is going on ("fetching ..."), on stderr, silenced by `-q`;
//! - **errors**, on stderr, once, at exit, see [`report`];
//! - **logs**, on stderr, off unless `-v`, see [`crate::logging`].
//!
//! Styles go only to terminals, and never with `NO_COLOR`: anstream strips
//! them per stream.

use crate::{
    cli::Format,
    error::{Error, Result},
};
use serde::Serialize;
use std::{
    fmt::Write as _,
    io::{self, IsTerminal, Write},
    path::PathBuf,
    process::{Command, Stdio},
};

/// The styles of the human output.
pub mod style {
    use anstyle::{AnsiColor, Style};

    pub const HEADER: Style = Style::new().bold();
    pub const TITLE: Style = AnsiColor::Green.on_default().bold();
    pub const LABEL: Style = Style::new().dimmed();
    pub const CODE: Style = AnsiColor::Cyan.on_default();
    pub const SUCCESS: Style = AnsiColor::Green.on_default();
    pub const ERROR: Style = AnsiColor::Red.on_default().bold();
    pub const WARNING: Style = AnsiColor::Yellow.on_default().bold();
    pub const HINT: Style = AnsiColor::Cyan.on_default().bold();
    pub const NONE: Style = Style::new();
    /// A hook that can deny the call.
    pub const DENY: Style = AnsiColor::Red.on_default().bold();
    /// A hook that observes.
    pub const OBSERVE: Style = AnsiColor::Magenta.on_default().bold();

    // C code
    pub const C_COMMENT: Style = Style::new().dimmed();
    pub const C_KEYWORD: Style = AnsiColor::Magenta.on_default();
    pub const C_TYPE: Style = AnsiColor::Yellow.on_default();
    pub const C_STRING: Style = AnsiColor::Green.on_default();
    pub const C_NUMBER: Style = AnsiColor::Cyan.on_default();
    /// `SEC`, `BPF_PROG`, `FMODE_EXEC`, `__rcu`
    pub const C_MACRO: Style = AnsiColor::Blue.on_default();
    pub const C_PREPROCESSOR: Style = AnsiColor::Red.on_default();
    pub const C_FUNCTION: Style = Style::new().bold();
}

/// `text` in `style`.
pub fn styled(style: anstyle::Style, text: impl std::fmt::Display) -> String {
    format!("{style}{text}{style:#}")
}

/// Data a command prints: for humans, as Markdown, or its [`Serialize`] as
/// JSON.
pub trait Render {
    /// Appends the human rendering, styled, ending with a newline.
    fn human(&self, out: &mut String);
    /// Appends the Markdown rendering, ending with a newline.
    fn markdown(&self, out: &mut String);
    /// Appends an SVG picture: false if this data has none.
    fn svg(&self, _out: &mut String) -> bool {
        false
    }
    /// Appends a Mermaid flowchart: false if this data has none.
    fn mermaid(&self, _out: &mut String) -> bool {
        false
    }
}

/// Where the data goes, and how.
#[derive(Clone, Debug)]
pub struct Output {
    format: Format,
    quiet: bool,
    file: Option<PathBuf>,
    pager: bool,
}

impl Output {
    pub fn new(format: Format, quiet: bool, file: Option<PathBuf>, no_pager: bool) -> Self {
        Self {
            format,
            quiet,
            file,
            pager: !no_pager,
        }
    }

    pub fn quiet(&self) -> bool {
        self.quiet
    }

    /// The data asked for: on stdout or in the `--file`.
    pub fn data<T>(&self, value: &T) -> Result<()>
    where
        T: Render + Serialize,
    {
        let mut text = String::new();
        match self.format {
            Format::Json => {
                text = serde_json::to_string_pretty(value).expect("data is serializable");
                text.push('\n');
            }
            Format::Markdown => value.markdown(&mut text),
            Format::Human => value.human(&mut text),
            Format::Svg | Format::Mermaid => {
                let drawn = if self.format == Format::Svg {
                    value.svg(&mut text)
                } else {
                    value.mermaid(&mut text)
                };
                if !drawn {
                    return Err(Error::Usage(
                        "-o svg and -o mermaid draw graphs: use them with `graph`".to_owned(),
                    ));
                }
            }
        }

        if let Some(path) = &self.file {
            let plain = anstream::adapter::strip_str(&text).to_string();
            std::fs::write(path, plain).map_err(|source| Error::Output {
                path: Some(path.clone()),
                source,
            })?;
            status(
                self.quiet,
                format_args!("{} wrote {}", styled(style::SUCCESS, "✓"), path.display()),
            );
            return Ok(());
        }

        if self.pager
            && matches!(self.format, Format::Human | Format::Markdown)
            && io::stdout().is_terminal()
        {
            let colored =
                anstream::AutoStream::choice(&io::stdout()) != anstream::ColorChoice::Never;
            let text = if colored {
                text.clone()
            } else {
                anstream::adapter::strip_str(&text).to_string()
            };
            if page(&text) {
                return Ok(());
            }
        }

        let mut stdout = anstream::stdout().lock();
        ignore_broken_pipe(
            stdout
                .write_all(text.as_bytes())
                .and_then(|()| stdout.flush()),
        )
    }
}

impl Output {
    /// Plain text asked for, a script: on stdout or in the `--file`, as is.
    pub fn text(&self, text: &str) -> Result<()> {
        if let Some(path) = &self.file {
            std::fs::write(path, text).map_err(|source| Error::Output {
                path: Some(path.clone()),
                source,
            })?;
            status(
                self.quiet,
                format_args!("{} wrote {}", styled(style::SUCCESS, "✓"), path.display()),
            );
            return Ok(());
        }
        let mut stdout = io::stdout().lock();
        ignore_broken_pipe(
            stdout
                .write_all(text.as_bytes())
                .and_then(|()| stdout.flush()),
        )
    }
}

/// Done, on stderr: `✓ message`. Silenced by `-q`.
pub fn success(quiet: bool, message: impl std::fmt::Display) {
    status(
        quiet,
        format_args!("{} {message}", styled(style::SUCCESS, "✓")),
    );
}

/// e.g. piped to `head`: whoever read stopped reading.
fn ignore_broken_pipe(result: io::Result<()>) -> Result<()> {
    match result {
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        result => result.map_err(|source| Error::Output { path: None, source }),
    }
}

/// The pager, as git picks one: `BPF_EXPLORER_PAGER`, `PAGER`, `less`.
fn pager_command() -> Option<String> {
    let pager = ["BPF_EXPLORER_PAGER", "PAGER"]
        .iter()
        .find_map(|name| std::env::var(name).ok())
        .unwrap_or_else(|| "less".to_owned());
    let pager = pager.trim();
    (!pager.is_empty() && pager != "cat").then(|| pager.to_owned())
}

/// Shows `text` in the pager: false if there is none to run.
fn page(text: &str) -> bool {
    let Some(pager) = pager_command() else {
        return false;
    };
    let mut command = if cfg!(windows) {
        let mut command = Command::new("cmd");
        command.args(["/C", &pager]);
        command
    } else {
        let mut command = Command::new("sh");
        command.args(["-c", &pager]);
        command
    };
    // quit if one screen, keep colours, don't clear the screen
    if std::env::var_os("LESS").is_none() {
        command.env("LESS", "FRX");
    }
    let mut child = match command.stdin(Stdio::piped()).spawn() {
        Ok(child) => child,
        Err(err) => {
            tracing::debug!(%pager, %err, "no pager");
            return false;
        }
    };
    if let Some(mut stdin) = child.stdin.take() {
        // the user may quit before the end: a broken pipe
        let _ = stdin.write_all(text.as_bytes());
    }
    let _ = child.wait();
    true
}

/// What is going on, on stderr: never data. Silenced by `-q`.
pub fn status(quiet: bool, message: impl std::fmt::Display) {
    if !quiet {
        let _ = writeln!(anstream::stderr(), "{message}");
    }
}

/// Warns on stderr, even with `-q`: something the user should know.
pub fn warn(message: impl std::fmt::Display) {
    let _ = writeln!(
        anstream::stderr(),
        "{} {message}",
        styled(style::WARNING, "warning:")
    );
}

/// Reports `err` on stderr, once: the high level message, the underlying
/// causes not already part of it, and a hint.
pub fn report(err: &Error) {
    let mut printed = err.to_string();
    let mut message = format!("{} {printed}\n", styled(style::ERROR, "error:"));

    let mut source = std::error::Error::source(err);
    while let Some(cause) = source {
        let cause_str = cause.to_string();
        // many errors embed their cause in their message
        if !printed.contains(&cause_str) {
            let _ = writeln!(
                message,
                "  {} {cause_str}",
                styled(style::LABEL, "caused by:")
            );
            printed.push_str(&cause_str);
        }
        source = cause.source();
    }

    if let Some(hint) = err.hint() {
        let _ = writeln!(message, "{} {hint}", styled(style::HINT, "hint:"));
    }
    let _ = anstream::stderr().write_all(message.as_bytes());
}

/// A cell of a [`Table`].
pub struct Cell {
    text: String,
    style: anstyle::Style,
}

impl Cell {
    pub fn new(text: impl Into<String>) -> Self {
        Self::styled(style::NONE, text)
    }

    pub fn styled(style: anstyle::Style, text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            style,
        }
    }

    /// Its width on screen: width formatting would count the escape codes.
    fn width(&self) -> usize {
        self.text.chars().count()
    }
}

/// Rows under a header, in aligned columns.
pub struct Table {
    header: Vec<&'static str>,
    rows: Vec<Vec<Cell>>,
}

impl Table {
    pub fn new(header: Vec<&'static str>) -> Self {
        Self {
            header,
            rows: Vec::new(),
        }
    }

    pub fn row(&mut self, cells: Vec<Cell>) {
        debug_assert_eq!(cells.len(), self.header.len());
        self.rows.push(cells);
    }

    pub fn render(&self, out: &mut String) {
        let widths: Vec<_> = (0..self.header.len())
            .map(|column| {
                self.rows
                    .iter()
                    .map(|row| row[column].width())
                    .chain([self.header[column].chars().count()])
                    .max()
                    .unwrap_or_default()
            })
            .collect();
        let line = |cells: &[Cell], out: &mut String| {
            let last = cells.len() - 1;
            for (column, cell) in cells.iter().enumerate() {
                if !cell.text.is_empty() {
                    let _ = write!(out, "{}", styled(cell.style, &cell.text));
                }
                if column < last {
                    let pad = widths[column] - cell.width() + 2;
                    out.extend(std::iter::repeat_n(' ', pad));
                }
            }
            let trimmed = out.trim_end_matches(' ').len();
            out.truncate(trimmed);
            out.push('\n');
        };
        let header: Vec<Cell> = self
            .header
            .iter()
            .map(|title| Cell::styled(style::HEADER, *title))
            .collect();
        line(&header, out);
        for row in &self.rows {
            line(row, out);
        }
    }
}

/// Labeled values, aligned: a value per line, the label on the first.
#[derive(Default)]
pub struct Fields {
    fields: Vec<(&'static str, Vec<String>)>,
}

impl Fields {
    /// Adds `label` with `values` (styled or not), none to leave it out.
    pub fn field<I, S>(&mut self, label: &'static str, values: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let values: Vec<String> = values.into_iter().map(Into::into).collect();
        if !values.is_empty() {
            self.fields.push((label, values));
        }
    }

    /// Renders the fields indented by `indent` spaces.
    pub fn render(&self, out: &mut String, indent: usize) {
        let width = self
            .fields
            .iter()
            .map(|(label, _)| label.chars().count())
            .max()
            .unwrap_or_default();
        for (label, values) in &self.fields {
            for (i, value) in values.iter().enumerate() {
                out.extend(std::iter::repeat_n(' ', indent));
                let label_text = if i == 0 { *label } else { "" };
                let pad = width - label_text.chars().count() + 2;
                let _ = write!(out, "{}", styled(style::LABEL, label_text));
                out.extend(std::iter::repeat_n(' ', pad));
                out.push_str(value);
                out.push('\n');
            }
        }
    }
}
