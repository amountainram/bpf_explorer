//! Just enough C: where a type is defined in a source file, and its
//! definition as written, comments included.

/// A type definition found in a source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Definition {
    /// The text, from its leading comment (if any) to its `;`.
    pub text: String,
    /// The line of the definition itself, 1-based.
    pub line: usize,
}

/// The definition of `ty`: `struct file`, `union bpf_attr`, `enum bpf_cmd`
/// or a typedef name (`kernel_cap_t`).
pub fn find_definition(source: &str, ty: &str) -> Option<Definition> {
    let lines: Vec<&str> = source.lines().collect();
    let offsets = line_offsets(source);
    let is_tag = ["struct ", "union ", "enum "]
        .iter()
        .any(|kind| ty.starts_with(kind));

    for (index, line) in lines.iter().enumerate() {
        let code = strip_line_comment(line).trim_end();
        let start = offsets[index];
        let found = if is_tag {
            // `struct file {`, at the start of a line: not a use or a field;
            // `typedef struct xfs_mount {` too
            code.strip_prefix("typedef ")
                .unwrap_or(code)
                .strip_prefix(ty)
                .is_some_and(|rest| {
                    rest.trim() == "{" || rest.trim().is_empty() && next_opens(&lines, index)
                })
                .then(|| find_def_end(source, start).map(|end| (start, end)))
                .flatten()
        } else {
            typedef_at(source, code, start, ty)
        };
        if let Some((start, end)) = found {
            let begin = comment_start(&lines, &offsets, index).unwrap_or(start);
            return Some(Definition {
                text: source[begin..end].trim_end().to_owned(),
                line: index + 1,
            });
        }
    }
    None
}

/// Whether the line after `index` opens a brace: `struct foo\n{`.
fn next_opens(lines: &[&str], index: usize) -> bool {
    lines.get(index + 1).is_some_and(|next| next.trim() == "{")
}

/// A typedef of `name` starting at this line: `typedef struct { ... } name;`
/// or `typedef u64 name;`.
fn typedef_at(source: &str, code: &str, start: usize, name: &str) -> Option<(usize, usize)> {
    if !code.starts_with("typedef ") {
        return None;
    }
    if code.ends_with(';') {
        let declared = code
            .trim_end_matches(';')
            .rsplit(|c: char| !is_ident(c))
            .next()?;
        return (declared == name).then(|| (start, start + code.len()));
    }
    let end = find_def_end(source, start)?;
    let declared = source[start..end]
        .trim_end()
        .trim_end_matches(';')
        .rsplit(|c: char| !is_ident(c))
        .next()?;
    (declared == name).then_some((start, end))
}

/// The end of the definition starting at `start`: past the `;` after the
/// brace that closes the first `{`, comments and literals skipped.
fn find_def_end(source: &str, start: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut depth = 0usize;
    let mut opened = false;
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i = source[i + 2..]
                    .find("*/")
                    .map_or(bytes.len(), |end| i + 2 + end + 2);
                continue;
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                i = source[i..].find('\n').map_or(bytes.len(), |end| i + end);
                continue;
            }
            quote @ (b'"' | b'\'') => {
                i += 1;
                while i < bytes.len() && bytes[i] != quote {
                    if bytes[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            b'{' => {
                depth += 1;
                opened = true;
            }
            b'}' => {
                depth = depth.checked_sub(1)?;
                if opened && depth == 0 {
                    let rest = &source[i..];
                    let semi = rest.find(';')?;
                    // `} __randomize_layout;`, not a later statement
                    if rest[..semi].contains('{') {
                        return None;
                    }
                    return Some(i + semi + 1);
                }
            }
            b';' if !opened => return None,
            _ => {}
        }
        i += 1;
    }
    None
}

/// The start of the comment right above line `index`, if it ends there.
fn comment_start(lines: &[&str], offsets: &[usize], index: usize) -> Option<usize> {
    let above = index.checked_sub(1)?;
    if !lines[above].trim_end().ends_with("*/") {
        return None;
    }
    (0..=above)
        .rev()
        .take(200)
        .find(|&i| lines[i].trim_start().starts_with("/*"))
        .map(|i| offsets[i])
}

fn line_offsets(source: &str) -> Vec<usize> {
    std::iter::once(0)
        .chain(source.match_indices('\n').map(|(i, _)| i + 1))
        .collect()
}

/// `line` without a trailing `/* ... */` or `// ...` comment.
fn strip_line_comment(line: &str) -> &str {
    let cut = [line.find("/*"), line.find("//")]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(line.len());
    &line[..cut]
}

pub fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The code bytes of `text`: `false` for those in comments and string or
/// character literals, whose parentheses and commas do not count.
pub fn code_mask(text: &str) -> Vec<bool> {
    let bytes = text.as_bytes();
    let mut mask = vec![true; bytes.len()];
    let mut i = 0;
    while i < bytes.len() {
        let skip_to = match bytes[i] {
            b'/' if bytes.get(i + 1) == Some(&b'*') => text[i + 2..]
                .find("*/")
                .map_or(bytes.len(), |end| i + 2 + end + 2),
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                text[i..].find('\n').map_or(bytes.len(), |end| i + end)
            }
            quote @ (b'"' | b'\'') => {
                let mut j = i + 1;
                while j < bytes.len() && bytes[j] != quote && bytes[j] != b'\n' {
                    if bytes[j] == b'\\' {
                        j += 1;
                    }
                    j += 1;
                }
                (j + 1).min(bytes.len())
            }
            _ => {
                i += 1;
                continue;
            }
        };
        mask[i..skip_to].fill(false);
        i = skip_to;
    }
    mask
}

/// Splits on the commas not inside parentheses, comments or literals.
pub fn split_top_level(text: &str) -> Vec<&str> {
    let mask = code_mask(text);
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (i, c) in text.char_indices() {
        if !mask[i] {
            continue;
        }
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(&text[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
    parts
}

/// What is inside the parentheses opening at `open`, comments and literals
/// skipped.
pub fn paren_body(text: &str, open: usize) -> Option<&str> {
    let mask = code_mask(&text[open..]);
    let mut depth = 0;
    for (i, c) in text[open..].char_indices() {
        if !mask[i] {
            continue;
        }
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&text[open + 1..open + i]);
                }
            }
            _ => {}
        }
    }
    None
}

/// A parameter of a hook or a tracepoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arg {
    /// `const struct file *`
    pub ty: String,
    pub name: String,
}

impl Arg {
    /// `const struct cred *mgr` into its type and name.
    pub fn parse(arg: &str) -> Self {
        let arg = squash(arg);
        let name_start = arg
            .char_indices()
            .rev()
            .take_while(|&(_, c)| is_ident(c))
            .last()
            .map_or(arg.len(), |(i, _)| i);
        let (ty, name) = arg.split_at(name_start);
        let ty = ty.trim_end();
        if ty.is_empty() || ty == "const" {
            // a type alone, no name
            return Self {
                ty: arg.clone(),
                name: String::new(),
            };
        }
        let ty = if ty.ends_with('*') {
            // `struct file *`, stars together
            let base = ty.trim_end_matches(['*', ' ']);
            let stars = ty.chars().filter(|&c| c == '*').count();
            format!("{base} {}", "*".repeat(stars))
        } else {
            ty.to_owned()
        };
        Self {
            ty,
            name: name.to_owned(),
        }
    }

    /// The parameters of a prototype, `void` for none.
    pub fn parse_list(list: &str) -> Vec<Self> {
        split_top_level(list)
            .into_iter()
            .map(squash)
            .filter(|arg| !arg.is_empty() && arg != "void")
            .map(|arg| Self::parse(&arg))
            .collect()
    }

    /// `struct file *file`
    pub fn declaration(&self) -> String {
        if self.ty.ends_with('*') || self.name.is_empty() {
            format!("{}{}", self.ty, self.name)
        } else {
            format!("{} {}", self.ty, self.name)
        }
    }
}

/// `struct file *file, int mask`, `void` for none.
pub fn arg_list(args: &[Arg]) -> String {
    if args.is_empty() {
        return "void".to_owned();
    }
    args.iter()
        .map(Arg::declaration)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The types of `args` worth describing, each once, in order: structs,
/// unions, enums, and the `_t` typedefs that are not the fixed-width ones.
pub fn named_types(args: &[Arg]) -> Vec<String> {
    let mut types: Vec<String> = Vec::new();
    for arg in args {
        let words: Vec<&str> = arg
            .ty
            .split(|c: char| !is_ident(c))
            .filter(|word| !word.is_empty())
            .collect();
        let ty = words
            .windows(2)
            .find(|pair| matches!(pair[0], "struct" | "union" | "enum"))
            .map(|pair| format!("{} {}", pair[0], pair[1]))
            .or_else(|| {
                words
                    .iter()
                    .find(|word| word.ends_with("_t") && !is_fixed_width(word))
                    .map(|word| (*word).to_owned())
            });
        if let Some(ty) = ty
            && !types.contains(&ty)
        {
            types.push(ty);
        }
    }
    types
}

/// `u32_t`, `__s64_t`, `uint8_t`: nothing to learn from their definition.
fn is_fixed_width(word: &str) -> bool {
    let core = word.trim_start_matches('_').trim_end_matches("_t");
    let core = core
        .strip_prefix("uint")
        .or_else(|| core.strip_prefix("int"))
        .unwrap_or(core);
    let core = core.trim_start_matches(['u', 's']);
    !core.is_empty() && core.bytes().all(|b| b.is_ascii_digit())
}

/// The `#if` conditions a line of a header is under.
#[derive(Debug, Default)]
pub struct Conditions(Vec<String>);

impl Conditions {
    /// Follows a preprocessor directive: whether `line` was one.
    pub fn follow(&mut self, line: &str) -> bool {
        let Some(directive) = line.trim_start().strip_prefix('#') else {
            return false;
        };
        let directive = directive.trim_start();
        let (keyword, rest) = directive
            .split_once(char::is_whitespace)
            .unwrap_or((directive, ""));
        let rest = rest.split("/*").next().unwrap_or(rest).trim();
        match keyword {
            "ifdef" => self.0.push(rest.to_owned()),
            "ifndef" => self.0.push(format!("!{rest}")),
            "if" => self.0.push(simplify_condition(rest)),
            "elif" => {
                self.0.pop();
                self.0.push(simplify_condition(rest));
            }
            "else" => {
                if let Some(last) = self.0.pop() {
                    self.0.push(negate(&last));
                }
            }
            "endif" => {
                self.0.pop();
            }
            _ => {}
        }
        true
    }

    /// The conditions now, outermost first.
    pub fn current(&self) -> Vec<String> {
        self.0.clone()
    }
}

/// `defined(CONFIG_A) && defined(CONFIG_B)` into `CONFIG_A && CONFIG_B`.
fn simplify_condition(condition: &str) -> String {
    squash(&condition.replace("defined(", "").replace(['(', ')'], ""))
}

fn negate(condition: &str) -> String {
    match condition.strip_prefix('!') {
        Some(inner) if inner.chars().all(is_ident) => inner.to_owned(),
        _ if condition.chars().all(is_ident) => format!("!{condition}"),
        _ => format!("!({condition})"),
    }
}

/// The text of the comment ending right above line `index` (0-based), its
/// markers dropped, if any.
pub fn comment_above(lines: &[&str], index: usize) -> Option<String> {
    let above = index.checked_sub(1)?;
    if !lines[above].trim_end().ends_with("*/") {
        return None;
    }
    let start = (0..=above)
        .rev()
        .take(100)
        .find(|&i| lines[i].trim_start().starts_with("/*"))?;
    let text: Vec<&str> = lines[start..=above]
        .iter()
        .map(|line| {
            let line = line.trim();
            let line = line
                .strip_prefix("/**")
                .or_else(|| line.strip_prefix("/*"))
                .unwrap_or(line);
            let line = line.strip_suffix("*/").unwrap_or(line);
            let line = line.strip_prefix('*').unwrap_or(line);
            line.trim()
        })
        .collect();
    let text = text.join("\n").trim().to_owned();
    (!text.is_empty()).then_some(text)
}

/// Whitespace runs as one space.
pub fn squash(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: &str = "\
struct file_ra_state;

/**
 * struct file - Represents a file
 * @f_lock: lock
 */
struct file {
\tspinlock_t f_lock; /* { not a brace } */
\tunion {
\t\tint a;
\t\tchar *s; // }
\t};
\tconst char *name = \"}\";
} __randomize_layout
  __attribute__((aligned(4)));

static int use(struct file *file) { return 0; }

typedef struct { u64 val; } kernel_cap_t;
typedef unsigned short umode_t;
typedef struct xfs_mount {
	int m_x;
} xfs_mount_t;
";

    #[test]
    fn struct_with_its_comment() {
        let def = find_definition(SOURCE, "struct file").unwrap();
        assert_eq!(def.line, 7);
        assert!(def.text.starts_with("/**\n * struct file - Represents"));
        assert!(def.text.ends_with("__attribute__((aligned(4)));"));
    }

    #[test]
    fn declarations_and_uses_are_not_definitions() {
        assert_eq!(find_definition(SOURCE, "struct file_ra_state"), None);
        assert_eq!(find_definition(SOURCE, "struct inode"), None);
    }

    #[test]
    fn typedefs() {
        let def = find_definition(SOURCE, "kernel_cap_t").unwrap();
        assert_eq!(def.text, "typedef struct { u64 val; } kernel_cap_t;");
        let def = find_definition(SOURCE, "umode_t").unwrap();
        assert_eq!(def.text, "typedef unsigned short umode_t;");
        let def = find_definition(SOURCE, "struct xfs_mount").unwrap();
        assert!(
            def.text.starts_with("typedef struct xfs_mount {")
                && def.text.ends_with("xfs_mount_t;")
        );
        assert_eq!(
            find_definition(SOURCE, "xfs_mount_t").unwrap().line,
            def.line
        );
    }

    #[test]
    fn top_level_commas() {
        assert_eq!(
            split_top_level("int, f(a, b), char *x"),
            ["int", " f(a, b)", " char *x"]
        );
        // literals and comments hold no separators
        assert_eq!(
            split_top_level("TP_printk(\"a=%d, (b\", a), /* x, ) */ y"),
            ["TP_printk(\"a=%d, (b\", a)", " /* x, ) */ y"]
        );
        assert_eq!(paren_body("f(\")\", x) z", 1), Some("\")\", x"));
    }

    #[test]
    fn args_and_types() {
        let args = Arg::parse_list(
            "const struct cred *mgr, kernel_cap_t *cap, u32 x, __u64_t y, void **buf",
        );
        assert_eq!(
            args[0],
            Arg {
                ty: "const struct cred *".to_owned(),
                name: "mgr".to_owned()
            }
        );
        assert_eq!(args[4].declaration(), "void **buf");
        assert_eq!(named_types(&args), ["struct cred", "kernel_cap_t"]);
        assert!(Arg::parse_list("void").is_empty());
    }

    #[test]
    fn conditions() {
        let mut c = Conditions::default();
        assert!(c.follow("#ifdef CONFIG_A"));
        assert!(c.follow("# if defined(CONFIG_B) && defined(CONFIG_C)"));
        assert!(c.follow("#else"));
        assert_eq!(c.current(), ["CONFIG_A", "!(CONFIG_B && CONFIG_C)"]);
        assert!(c.follow("#endif /* x */"));
        assert!(!c.follow("int x;"));
        assert_eq!(c.current(), ["CONFIG_A"]);
    }

    #[test]
    fn comments_above() {
        let lines = [
            "/*",
            " * Tracepoint for task switches:",
            " */",
            "TRACE_EVENT(x,",
        ];
        assert_eq!(
            comment_above(&lines, 3).as_deref(),
            Some("Tracepoint for task switches:")
        );
        assert_eq!(comment_above(&lines, 1), None);
    }
}
