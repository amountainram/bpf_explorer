//! The scripts bash and zsh load: on TAB they call `bpf_explorer completions
//! complete --index N -- <words>`, see [`super`] for what it prints.

use crate::error::{Error, Result};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

/// A shell bpf_explorer completes in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Shell {
    Bash,
    Zsh,
}

impl Shell {
    /// The shell of `$SHELL`.
    pub fn detect() -> Result<Self> {
        let shell = std::env::var("SHELL").unwrap_or_default();
        match Path::new(&shell).file_name().and_then(|name| name.to_str()) {
            Some("bash") => Ok(Self::Bash),
            Some("zsh") => Ok(Self::Zsh),
            _ => Err(Error::UnsupportedShell(shell)),
        }
    }
}

const ZSH: &str = r#"#compdef bpf_explorer
# bpf_explorer's completion for zsh: `bpf_explorer completions install`, or
# `source <(bpf_explorer completions script zsh)` in ~/.zshrc after compinit.

_bpf_explorer() {
    local -a candidates suffixless messages
    local line value help
    while IFS= read -r line; do
        case $line in
            '#'*) messages+=("${line#\#}") ;;
            '') ;;
            *)
                value=${line%%$'\t'*}
                help=
                [[ $line == *$'\t'* ]] && help=${line#*$'\t'}
                # a directory, or a flag taking its value after `=`: no space
                if [[ $value == */ || $value == *= ]]; then
                    suffixless+=("${value//:/\\:}${help:+:$help}")
                else
                    candidates+=("${value//:/\\:}${help:+:$help}")
                fi
                ;;
        esac
    done < <(bpf_explorer completions complete \
        --index $((CURRENT - 1)) -- "${words[@]}" 2>/dev/null)

    local message
    for message in $messages; do
        _message -r "$message"
    done
    local ret=1
    (( ${#candidates} )) && _describe -V -t values 'value' candidates && ret=0
    (( ${#suffixless} )) && _describe -V -t values 'value' suffixless -S '' && ret=0
    return ret
}

if [[ $funcstack[1] == _bpf_explorer ]]; then
    # autoloaded from $fpath
    _bpf_explorer "$@"
else
    compdef _bpf_explorer bpf_explorer
fi
"#;

const BASH: &str = r#"# bpf_explorer's completion for bash: `bpf_explorer completions install`, or
# `source <(bpf_explorer completions script bash)` in ~/.bashrc.

_bpf_explorer() {
    local cur words cword
    if declare -F _get_comp_words_by_ref >/dev/null; then
        # bash-completion: `--flag=value` stays a whole word
        _get_comp_words_by_ref -n =: cur words cword
    else
        words=("${COMP_WORDS[@]}")
        cword=$COMP_CWORD
        cur=${COMP_WORDS[COMP_CWORD]}
    fi

    COMPREPLY=()
    local line
    while IFS= read -r line; do
        case $line in
            '#'* | '') ;;
            *) COMPREPLY+=("${line%%$'\t'*}") ;;
        esac
    done < <(bpf_explorer completions complete \
        --index "$cword" -- "${words[@]}" 2>/dev/null)

    if declare -F __ltrim_colon_completions >/dev/null; then
        __ltrim_colon_completions "$cur"
    fi
    # a directory, or a flag taking its value after `=`: no space
    if [[ ${#COMPREPLY[@]} -eq 1 && ( ${COMPREPLY[0]} == */ || ${COMPREPLY[0]} == *= ) ]]; then
        compopt -o nospace 2>/dev/null
    fi
}

complete -o nosort -F _bpf_explorer bpf_explorer
"#;

/// The script of `shell`.
pub fn script(shell: Shell) -> &'static str {
    match shell {
        Shell::Bash => BASH,
        Shell::Zsh => ZSH,
    }
}

/// Writes the script of `shell` where it loads it from: returns where, and
/// what to do for it to load.
pub fn install(shell: Shell) -> Result<(PathBuf, String)> {
    let home = dirs::home_dir().ok_or(Error::NoHome)?;
    let (path, next) = match shell {
        Shell::Zsh => {
            // always ~/.zfunc, the usual dir of the user's own functions: the
            // other dirs of $fpath belong to zsh, plugin managers or other
            // tools (oh-my-zsh puts its plugins' first). $fpath only says
            // whether zsh will find it there
            let dir = home.join(".zfunc");
            let fpath = Command::new("zsh")
                .args(["-ic", "print -rl -- $fpath"])
                .output()
                .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
                .unwrap_or_default();
            let next = if in_fpath(&fpath, &dir) {
                "open a new shell (if it doesn't complete: `rm ~/.zcompdump*; exec zsh`)"
            } else {
                "add `fpath=(~/.zfunc $fpath)` to ~/.zshrc, before `compinit` (or before \
                 sourcing oh-my-zsh, which runs it), then open a new shell"
            };
            (dir.join("_bpf_explorer"), next.to_owned())
        }
        Shell::Bash => (
            dirs::data_dir()
                .unwrap_or_else(|| home.join(".local/share"))
                .join("bash-completion/completions/bpf_explorer"),
            "open a new shell: bash-completion loads it (without bash-completion, add \
             `source <(bpf_explorer completions script bash)` to ~/.bashrc)"
                .to_owned(),
        ),
    };
    let dir = path.parent().expect("in a dir");
    fs::create_dir_all(dir)
        .and_then(|()| fs::write(&path, script(shell)))
        .map_err(|source| Error::Install {
            path: path.clone(),
            source,
        })?;
    Ok((path, next))
}

/// Whether `dir` is one of `fpath`'s, a dir a line.
fn in_fpath(fpath: &str, dir: &Path) -> bool {
    fpath
        .lines()
        .any(|line| Path::new(line.trim_end_matches('/')) == dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_zfunc_in_fpath() {
        let zfunc = Path::new("/home/me/.zfunc");
        // oh-my-zsh's plugins come first: still ~/.zfunc, never theirs
        let fpath = "/home/me/.oh-my-zsh/custom/plugins/kubectx\n/usr/share/zsh/functions\n/home/me/.zfunc/\n";
        assert!(in_fpath(fpath, zfunc));
        assert!(!in_fpath(
            "/home/me/.oh-my-zsh/custom/plugins/kubectx\n",
            zfunc
        ));
        assert!(!in_fpath("/home/me/.zfunc2\n", zfunc));
    }
}
