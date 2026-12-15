//! C syntax highlighting for the terminal: kernel definitions, prototypes,
//! BPF program skeletons. A small lexer, enough for kernel C: comments,
//! strings, numbers, keywords, types, macros and annotations
//! (`__rcu`, `__randomize_layout`), preprocessor directives, functions.

use crate::output::{style, styled};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Plain,
    Comment,
    String,
    Number,
    Keyword,
    Type,
    Macro,
    Preprocessor,
    Function,
}

impl Kind {
    fn style(self) -> Option<anstyle::Style> {
        Some(match self {
            Self::Plain => return None,
            Self::Comment => style::C_COMMENT,
            Self::String => style::C_STRING,
            Self::Number => style::C_NUMBER,
            Self::Keyword => style::C_KEYWORD,
            Self::Type => style::C_TYPE,
            Self::Macro => style::C_MACRO,
            Self::Preprocessor => style::C_PREPROCESSOR,
            Self::Function => style::C_FUNCTION,
        })
    }
}

const KEYWORDS: &[&str] = &[
    "struct", "union", "enum", "typedef", "const", "volatile", "static", "inline", "extern",
    "register", "restrict", "return", "if", "else", "for", "while", "do", "switch", "case",
    "default", "break", "continue", "goto", "sizeof", "typeof", "asm", "true", "false", "NULL",
];

const TYPES: &[&str] = &[
    "void", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "bool",
    "_Bool", "u8", "u16", "u32", "u64", "s8", "s16", "s32", "s64",
];

/// `__u32`, `__be16`, `__le64`, `__s8`, `__wsum`
fn is_uapi_type(word: &str) -> bool {
    let Some(rest) = word.strip_prefix("__") else {
        return false;
    };
    let digits = rest.trim_start_matches(|c: char| c.is_ascii_lowercase());
    let prefix = &rest[..rest.len() - digits.len()];
    (matches!(prefix, "u" | "s" | "be" | "le") && matches!(digits, "8" | "16" | "32" | "64"))
        || matches!(rest, "wsum" | "sum16")
}

fn is_macro(word: &str) -> bool {
    word.len() > 1
        && word.chars().any(|c| c.is_ascii_uppercase())
        && !word.chars().any(|c| c.is_ascii_lowercase())
}

fn is_ident(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// The tokens of `source`, covering all of it.
fn tokens(source: &str) -> Vec<(Kind, &str)> {
    let bytes = source.as_bytes();
    // kind and range in `source`, plain text merged
    let mut ranges: Vec<(Kind, std::ops::Range<usize>)> = Vec::new();
    let mut i = 0;
    let mut line_start = true;
    // after `struct`, `union`, `enum`: a tag, a type
    let mut after_tag = false;
    // after `#include`: `<linux/fs.h>` is a string
    let mut after_include = false;
    while i < bytes.len() {
        let rest = &source[i..];
        let byte = bytes[i];
        let (kind, len) = if rest.starts_with("/*") {
            (
                Kind::Comment,
                rest.find("*/").map_or(rest.len(), |end| end + 2),
            )
        } else if rest.starts_with("//") {
            (Kind::Comment, rest.find('\n').unwrap_or(rest.len()))
        } else if byte == b'#' && line_start {
            let word = rest[1..]
                .trim_start_matches([' ', '\t'])
                .bytes()
                .take_while(|&b| is_ident(b))
                .count();
            let spaces = rest[1..].len() - rest[1..].trim_start_matches([' ', '\t']).len();
            after_include = rest[1 + spaces..].starts_with("include");
            (Kind::Preprocessor, 1 + spaces + word)
        } else if byte == b'"' || byte == b'\'' || (byte == b'<' && after_include) {
            let close = if byte == b'<' { b'>' } else { byte };
            let mut end = 1;
            while end < bytes.len() - i {
                match bytes[i + end] {
                    b'\\' => end += 2,
                    b'\n' => break,
                    b if b == close => {
                        end += 1;
                        break;
                    }
                    _ => end += 1,
                }
            }
            (Kind::String, end.min(rest.len()))
        } else if byte.is_ascii_digit()
            || (byte == b'.' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit))
        {
            let len = rest
                .bytes()
                .take_while(|&b| is_ident(b) || b == b'.')
                .count();
            (Kind::Number, len)
        } else if is_ident(byte) {
            let len = rest.bytes().take_while(|&b| is_ident(b)).count();
            let word = &rest[..len];
            let called = rest[len..].trim_start().starts_with('(');
            let kind = if KEYWORDS.contains(&word) {
                Kind::Keyword
            } else if after_tag
                || TYPES.contains(&word)
                || is_uapi_type(word)
                || (word.ends_with("_t") && !is_macro(word))
            {
                Kind::Type
            } else if is_macro(word) || word.starts_with("__") {
                Kind::Macro
            } else if called {
                Kind::Function
            } else {
                Kind::Plain
            };
            (kind, len)
        } else {
            let len = rest.chars().next().map_or(1, char::len_utf8);
            (Kind::Plain, len)
        };
        let text = &source[i..i + len];
        if !text.trim().is_empty() {
            after_tag = kind == Kind::Keyword && matches!(text, "struct" | "union" | "enum");
            if kind != Kind::Preprocessor {
                after_include = false;
            }
        }
        // only blanks since the last newline
        let tail = match text.rfind('\n') {
            Some(at) => {
                line_start = true;
                &text[at + 1..]
            }
            None => text,
        };
        if !tail.trim().is_empty() {
            line_start = false;
        }
        match ranges.last_mut() {
            Some((Kind::Plain, range)) if kind == Kind::Plain => range.end = i + len,
            _ => ranges.push((kind, i..i + len)),
        }
        i += len;
    }
    ranges
        .into_iter()
        .map(|(kind, range)| (kind, &source[range]))
        .collect()
}

/// `source`, highlighted, each line indented by `indent` unless empty.
pub(super) fn highlight_c(source: &str, indent: usize, out: &mut String) {
    let mut lines = vec![String::new()];
    for (kind, text) in tokens(source) {
        for (n, part) in text.split('\n').enumerate() {
            if n > 0 {
                lines.push(String::new());
            }
            if part.is_empty() {
                continue;
            }
            let line = lines.last_mut().expect("one line at least");
            match kind.style() {
                Some(style) => line.push_str(&styled(style, part)),
                None => line.push_str(part),
            }
        }
    }
    // like `str::lines`: no last empty line for a trailing newline
    if source.ends_with('\n') || source.is_empty() {
        lines.pop();
    }
    for line in lines {
        if !line.is_empty() {
            out.extend(std::iter::repeat_n(' ', indent));
        }
        out.push_str(&line);
        out.push('\n');
    }
}

/// One line of C, highlighted.
pub(super) fn highlight_line(line: &str) -> String {
    let mut out = String::new();
    highlight_c(line, 0, &mut out);
    out.trim_end().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(source: &str) -> Vec<(Kind, &str)> {
        tokens(source)
            .into_iter()
            .filter(|(kind, text)| *kind != Kind::Plain || !text.trim().is_empty())
            .collect()
    }

    #[test]
    fn definition() {
        assert_eq!(
            kinds(
                "struct file {\n\tspinlock_t f_lock; /* x */\n\tconst struct cred __rcu *f_cred;\n} __randomize_layout;"
            ),
            [
                (Kind::Keyword, "struct"),
                (Kind::Type, "file"),
                (Kind::Plain, " {\n\t"),
                (Kind::Type, "spinlock_t"),
                (Kind::Plain, " f_lock; "),
                (Kind::Comment, "/* x */"),
                (Kind::Keyword, "const"),
                (Kind::Keyword, "struct"),
                (Kind::Type, "cred"),
                (Kind::Macro, "__rcu"),
                (Kind::Plain, " *f_cred;\n} "),
                (Kind::Macro, "__randomize_layout"),
                (Kind::Plain, ";"),
            ]
        );
    }

    #[test]
    fn program() {
        let tokens = kinds(
            "#include <linux/fs.h>\nSEC(\"lsm/file_open\")\nint BPF_PROG(file_open, __u32 x, int ret)\n{\n\treturn bpf_get_current_pid_tgid() & 0xff;\n}",
        );
        let get = |text: &str| {
            tokens
                .iter()
                .find(|(_, t)| *t == text)
                .map(|(kind, _)| *kind)
        };
        assert_eq!(get("#include"), Some(Kind::Preprocessor));
        assert_eq!(get("<linux/fs.h>"), Some(Kind::String));
        assert_eq!(get("SEC"), Some(Kind::Macro));
        assert_eq!(get("\"lsm/file_open\""), Some(Kind::String));
        assert_eq!(get("int"), Some(Kind::Type));
        assert_eq!(get("BPF_PROG"), Some(Kind::Macro));
        assert_eq!(get("__u32"), Some(Kind::Type));
        assert_eq!(get("return"), Some(Kind::Keyword));
        assert_eq!(get("bpf_get_current_pid_tgid"), Some(Kind::Function));
        assert_eq!(get("0xff"), Some(Kind::Number));
    }

    #[test]
    fn text_kept() {
        let source = "int a; /* x\n y */ int b; // z\n\n\tchar *s = \"a\\\"b\"; // é\n";
        let mut out = String::new();
        highlight_c(source, 2, &mut out);
        let plain = anstream::adapter::strip_str(&out).to_string();
        let expected: String = source
            .lines()
            .map(|line| {
                if line.is_empty() {
                    "\n".to_owned()
                } else {
                    format!("  {line}\n")
                }
            })
            .collect();
        assert_eq!(plain, expected);
        assert!(out.contains(&styled(style::C_COMMENT, "// z")));
    }
}
