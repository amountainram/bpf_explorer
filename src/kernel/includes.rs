//! `#include` lines, resolved to the files of the tree they may name, as the
//! kernel's build searches them (`-I` order of its Makefile): the arch's own
//! headers first, then `include/` and `include/uapi/`, then the generic ones.
//! Quoted includes are relative to the including file first.
//!
//! The arch is `--arch`: the headers of the others are for their builds.

/// The search path of `<...>`, in order.
fn search_path(arch: &str) -> [String; 6] {
    [
        format!("arch/{arch}/include"),
        format!("arch/{arch}/include/uapi"),
        "include".to_owned(),
        "include/uapi".to_owned(),
        // `<asm/x.h>` with no arch version is `<asm-generic/x.h>`
        "include/asm-generic".to_owned(),
        "include/uapi/asm-generic".to_owned(),
    ]
}

/// The `-I` directories a directory's Makefile adds for its files
/// (`ccflags-y += -I $(src)/libxfs`), as paths of the tree.
pub fn makefile_dirs(makefile: &str, dir: &str) -> Vec<String> {
    let mut dirs = Vec::new();
    for line in makefile.lines() {
        let line = line.split('#').next().unwrap_or("");
        if !line.contains("ccflags") && !line.contains("CFLAGS") {
            continue;
        }
        let mut words = line.split_whitespace().peekable();
        while let Some(word) = words.next() {
            let Some(rest) = word.strip_prefix("-I") else {
                continue;
            };
            let value = if rest.is_empty() {
                words.next().unwrap_or("")
            } else {
                rest
            };
            let value = value
                .replace("$(srctree)/", "")
                .replace("$(srctree)", "")
                .replace("$(src)", dir)
                .replace("$(obj)", dir);
            if value.contains("$(") {
                continue;
            }
            if let Some(path) = normalize(&value)
                && !dirs.contains(&path)
            {
                dirs.push(path);
            }
        }
    }
    dirs
}

/// For each `#include` of `source` (the file at `path`), the files it may
/// name, in search order, for `arch`, with the `extra` directories of its
/// Makefile last.
pub fn includes(source: &str, path: &str, arch: &str, extra: &[String]) -> Vec<Vec<String>> {
    let dir = path.rsplit_once('/').map_or("", |(dir, _)| dir);
    let mut found = Vec::new();
    for line in source.lines() {
        let Some(rest) = line.trim_start().strip_prefix('#') else {
            continue;
        };
        let Some(rest) = rest.trim_start().strip_prefix("include") else {
            continue;
        };
        let rest = rest.trim_start();
        let (quoted, name) = if let Some(name) = rest.strip_prefix('<') {
            (false, name.split('>').next())
        } else if let Some(name) = rest.strip_prefix('"') {
            (true, name.split('"').next())
        } else {
            // `#include TRACE_INCLUDE(...)`: a macro, not a file
            continue;
        };
        let Some(name) = name.filter(|name| !name.is_empty()) else {
            continue;
        };
        let mut candidates = Vec::new();
        if quoted && let Some(local) = normalize(&format!("{dir}/{name}")) {
            candidates.push(local);
        }
        for base in search_path(arch).into_iter().chain(extra.iter().cloned()) {
            let is_generic = base.ends_with("asm-generic");
            let name = match name.strip_prefix("asm/") {
                Some(rest) if is_generic => rest,
                _ if is_generic => continue,
                _ => name,
            };
            if let Some(candidate) = normalize(&format!("{base}/{name}"))
                && !candidates.contains(&candidate)
            {
                candidates.push(candidate);
            }
        }
        found.push(candidates);
    }
    found
}

/// `a/b/../c.h` into `a/c.h`; `None` if it leaves the tree.
fn normalize(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_order() {
        let found = includes(
            "#include <linux/fs.h>\n# include \"../trace.h\"\n#include <asm/page.h>\n\
             #include TRACE_INCLUDE(TRACE_INCLUDE_FILE)\n",
            "drivers/x/y/z.h",
            "x86",
            &["fs/xfs/libxfs".to_owned()],
        );
        assert_eq!(found.len(), 3);
        assert_eq!(
            found[0],
            [
                "arch/x86/include/linux/fs.h",
                "arch/x86/include/uapi/linux/fs.h",
                "include/linux/fs.h",
                "include/uapi/linux/fs.h",
                "fs/xfs/libxfs/linux/fs.h",
            ]
        );
        assert_eq!(found[1][0], "drivers/x/trace.h");
        assert_eq!(found[2][0], "arch/x86/include/asm/page.h");
        assert_eq!(found[1].last().unwrap(), "fs/xfs/trace.h");
        assert_eq!(found[2][5], "include/uapi/asm-generic/page.h");
    }

    #[test]
    fn makefiles() {
        let makefile = "ccflags-y += -I $(src)\t\t# needed for trace events\n\
                        ccflags-y += -I $(src)/libxfs\n\
                        ccflags-y += -I$(srctree)/drivers/x $(call cc-option,-Wno-foo)\n\
                        obj-y += xfs.o\n";
        assert_eq!(
            makefile_dirs(makefile, "fs/xfs"),
            ["fs/xfs", "fs/xfs/libxfs", "drivers/x"]
        );
    }

    #[test]
    fn paths() {
        assert_eq!(normalize("a/./b/../c.h").as_deref(), Some("a/c.h"));
        assert_eq!(normalize("../c.h"), None);
    }
}
