//! The program types of a ref, from `include/linux/bpf_types.h`, and the
//! `SEC()` names libbpf gives them, from `tools/lib/bpf/libbpf.c`: what each
//! type is handed (its context), how a program is named for it, and the
//! cgroup hooks the kernel runs through `BPF_CGROUP_RUN_*` macros.
//!
//! What the sources do not spell out (what the return value means, where a
//! type runs, whether its context can race with user space) is in
//! [`about`], written by hand from the kernel documentation.

use super::c::{self, Conditions, is_ident};
use std::collections::{BTreeMap, HashMap};

pub const BPF_TYPES_H: &str = "include/linux/bpf_types.h";
pub const LIBBPF_C: &str = "tools/lib/bpf/libbpf.c";
pub const BPF_CGROUP_H: &str = "include/linux/bpf-cgroup.h";
pub const UAPI_BPF_H: &str = "include/uapi/linux/bpf.h";
pub const VERIFIER_C: &str = "kernel/bpf/verifier.c";

/// A `BPF_PROG_TYPE(...)` of `bpf_types.h`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgType {
    /// `BPF_PROG_TYPE_XDP`
    pub prog_type: String,
    /// `xdp`, the prefix of its `*_verifier_ops`.
    pub ops: String,
    /// What a program gets: `struct xdp_md`.
    pub ctx: String,
    /// What the kernel passes, behind it: `struct xdp_buff`.
    pub kernel_ctx: String,
    /// The `#ifdef`s it is under.
    pub config: Vec<String>,
    pub line: usize,
}

impl ProgType {
    /// `xdp`, `cgroup_sock_addr`: the type, as the CLI names it.
    pub fn name(&self) -> String {
        self.prog_type
            .trim_start_matches("BPF_PROG_TYPE_")
            .to_ascii_lowercase()
    }
}

/// The program types of `bpf_types.h`, in order.
pub fn parse_types(bpf_types_h: &str) -> Vec<ProgType> {
    let mut conditions = Conditions::default();
    let line_starts: Vec<usize> = std::iter::once(0)
        .chain(bpf_types_h.match_indices('\n').map(|(i, _)| i + 1))
        .collect();
    let mut config_at: Vec<Vec<String>> = Vec::new();
    for line in bpf_types_h.lines() {
        conditions.follow(line);
        config_at.push(conditions.current());
    }
    let mut found = Vec::new();
    for (at, _) in bpf_types_h.match_indices("BPF_PROG_TYPE(") {
        // not `#define BPF_PROG_TYPE(` nor `BPF_PROG_TYPE_X(`
        if at > 0 && is_ident(bpf_types_h[..at].chars().next_back().unwrap_or(' ')) {
            continue;
        }
        let open = at + "BPF_PROG_TYPE".len();
        let Some(body) = c::paren_body(bpf_types_h, open) else {
            continue;
        };
        let args: Vec<String> = c::split_top_level(body)
            .into_iter()
            .map(c::squash)
            .collect();
        let [prog_type, ops, ctx, kernel_ctx] = args.as_slice() else {
            continue;
        };
        if !prog_type.starts_with("BPF_PROG_TYPE_") {
            continue;
        }
        let line = line_starts.partition_point(|&start| start <= at);
        found.push(ProgType {
            prog_type: prog_type.clone(),
            ops: ops.clone(),
            ctx: ctx.clone(),
            kernel_ctx: kernel_ctx.clone(),
            config: config_at
                .get(line - 1)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|condition| condition.contains("CONFIG_"))
                .collect(),
            line,
        });
    }
    found
}

/// An entry of libbpf's `section_defs[]`: a `SEC()` name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecDef {
    /// `cgroup/connect4`, `kprobe`, `lsm.s`: without libbpf's `+` or `/`.
    pub prefix: String,
    /// Whether a target follows: `kprobe/do_unlinkat`, `lsm/file_open`.
    pub target: bool,
    /// `BPF_PROG_TYPE_CGROUP_SOCK_ADDR`
    pub prog_type: String,
    /// `BPF_CGROUP_INET4_CONNECT`, `None` for 0.
    pub attach_type: Option<String>,
    /// libbpf's flags: `SEC_ATTACHABLE`, `SEC_ATTACH_BTF`, `SEC_SLEEPABLE`...
    pub flags: Vec<String>,
    pub sleepable: bool,
    /// The comment of the entry: `deprecated / legacy, use tcx`.
    pub comment: Option<String>,
    pub line: usize,
}

impl SecDef {
    /// `kprobe/<target>`, `cgroup/connect4`: as a program names it.
    pub fn section(&self) -> String {
        if self.target {
            format!("{}/<target>", self.prefix)
        } else {
            self.prefix.clone()
        }
    }

    /// Whether the `SEC()` name `section` is this entry's.
    pub fn matches(&self, section: &str) -> bool {
        section == self.prefix
            || self.target
                && section
                    .strip_prefix(&self.prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// The entries of `section_defs[]` in `libbpf.c`, in order: libbpf matches
/// the first.
pub fn parse_sections(libbpf_c: &str) -> Vec<SecDef> {
    let Some(start) = libbpf_c.find("section_defs[] = {") else {
        return Vec::new();
    };
    let open = start + "section_defs[] = ".len();
    let mask = c::code_mask(&libbpf_c[open..]);
    let mut depth = 0;
    let mut end = libbpf_c.len();
    for (i, ch) in libbpf_c[open..].char_indices() {
        if !mask[i] {
            continue;
        }
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    end = open + i;
                    break;
                }
            }
            _ => {}
        }
    }
    let body_start = open + 1;
    let body = &libbpf_c[body_start..end];
    let line_starts: Vec<usize> = std::iter::once(0)
        .chain(libbpf_c.match_indices('\n').map(|(i, _)| i + 1))
        .collect();

    let mut found = Vec::new();
    let mut offset = 0;
    for entry in c::split_top_level(body) {
        let at = body_start + offset;
        offset += entry.len() + 1;
        let lead = entry.len() - entry.trim_start().len();
        let entry_at = at + lead;
        let Some(open) = entry.find('(') else {
            continue;
        };
        let macro_name = entry[..open].trim();
        // a comment before the entry: skip it to the macro
        let macro_name = macro_name
            .rsplit(|c: char| !is_ident(c))
            .next()
            .unwrap_or(macro_name);
        let Some(args) = c::paren_body(entry, open) else {
            continue;
        };
        let args: Vec<String> = c::split_top_level(args)
            .into_iter()
            .map(|arg| c::squash(&strip_comments(arg)))
            .collect();
        let line = line_starts.partition_point(|&start| start <= entry_at + open);
        let comment = libbpf_c[line_starts[line - 1]..]
            .lines()
            .next()
            .and_then(|text| {
                let text = &text[text.find("/*")? + 2..];
                Some(text[..text.find("*/")?].trim().to_owned())
            })
            .filter(|text| !text.is_empty());
        if let Some(def) = sec_def(macro_name, &args) {
            found.push(SecDef {
                line,
                comment,
                ..def
            });
        }
    }
    found
}

/// One entry: the macro and its arguments, in any libbpf's form.
fn sec_def(macro_name: &str, args: &[String]) -> Option<SecDef> {
    let section = args.first()?.trim_matches('"').to_owned();
    let prog_type = |arg: &str| {
        if arg.starts_with("BPF_PROG_TYPE_") {
            arg.to_owned()
        } else {
            format!("BPF_PROG_TYPE_{arg}")
        }
    };
    let attach_type = |arg: &str| (arg != "0" && arg.starts_with("BPF_")).then(|| arg.to_owned());
    let mut def = SecDef {
        prefix: String::new(),
        target: false,
        prog_type: prog_type(args.get(1)?),
        attach_type: None,
        flags: Vec::new(),
        sleepable: false,
        comment: None,
        line: 0,
    };
    match macro_name {
        "SEC_DEF" if args.get(2).is_some_and(|arg| !arg.starts_with('.')) => {
            // since v5.17: SEC_DEF("prefix+", TYPE, attach type, flags, ...)
            def.attach_type = args.get(2).and_then(|arg| attach_type(arg));
            def.flags = args
                .get(3)
                .map(|flags| {
                    flags
                        .split('|')
                        .map(|flag| flag.trim().to_owned())
                        .filter(|flag| !flag.is_empty() && flag != "0" && flag != "SEC_NONE")
                        .collect()
                })
                .unwrap_or_default();
        }
        "SEC_DEF" => {
            // before: SEC_DEF("prefix/", TYPE, .expected_attach_type = X, ...)
            for arg in &args[2..] {
                let Some((field, value)) = arg.trim_start_matches('.').split_once('=') else {
                    continue;
                };
                match (field.trim(), value.trim()) {
                    ("expected_attach_type", value) => def.attach_type = attach_type(value),
                    ("is_attach_btf", "true") => def.flags.push("SEC_ATTACH_BTF".to_owned()),
                    ("is_attachable", "true") => def.flags.push("SEC_ATTACHABLE".to_owned()),
                    ("is_sleepable", "true") => def.flags.push("SEC_SLEEPABLE".to_owned()),
                    ("is_exp_attach_type_optional", "true") => {
                        def.flags.push("SEC_ATTACHABLE_OPT".to_owned())
                    }
                    _ => {}
                }
            }
        }
        "BPF_PROG_SEC" | "BPF_APROG_COMPAT" => {}
        "BPF_APROG_SEC" => {
            def.attach_type = args.get(2).and_then(|arg| attach_type(arg));
            def.flags.push("SEC_ATTACHABLE_OPT".to_owned());
        }
        "BPF_EAPROG_SEC" => {
            def.attach_type = args.get(2).and_then(|arg| attach_type(arg));
            def.flags.push("SEC_ATTACHABLE".to_owned());
        }
        "BPF_PROG_BTF" => {
            def.attach_type = args.get(2).and_then(|arg| attach_type(arg));
            def.flags.push("SEC_ATTACH_BTF".to_owned());
        }
        _ => return None,
    }
    // `kprobe+` (since v5.17) or `kprobe/` (before): a target follows
    let (prefix, target) = match section.strip_suffix('+') {
        Some(prefix) => (prefix, true),
        None => match section.strip_suffix('/') {
            Some(prefix) => (prefix, true),
            None => (section.as_str(), false),
        },
    };
    def.prefix = prefix.to_owned();
    def.target = target;
    def.sleepable = def.flags.iter().any(|flag| flag == "SEC_SLEEPABLE")
        || prefix.ends_with(".s")
        || prefix.contains(".s.")
        || prefix.contains(".s/");
    Some(def)
}

/// `text` without its comments; string literals kept, unlike
/// [`c::code_mask`].
fn strip_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut in_string = false;
    while let Some(ch) = rest.chars().next() {
        if !in_string && rest.starts_with("/*") {
            rest = rest[2..].find("*/").map_or("", |end| &rest[2 + end + 2..]);
            out.push(' ');
            continue;
        }
        if !in_string && rest.starts_with("//") {
            rest = rest.find('\n').map_or("", |end| &rest[end..]);
            continue;
        }
        if ch == '"' {
            in_string = !in_string;
        } else if ch == '\\' && in_string {
            out.push(ch);
            rest = &rest[1..];
            if let Some(next) = rest.chars().next() {
                out.push(next);
                rest = &rest[next.len_utf8()..];
            }
            continue;
        }
        out.push(ch);
        rest = &rest[ch.len_utf8()..];
    }
    out
}

/// The `BPF_CGROUP_RUN_*` macros of `bpf-cgroup.h` that name the attach
/// type they run: `BPF_CGROUP_RUN_PROG_INET4_CONNECT` to
/// `BPF_CGROUP_INET4_CONNECT`. Those taking it as an argument
/// (`BPF_CGROUP_RUN_SA_PROG`) are not here: their callers name it.
pub fn cgroup_macros(bpf_cgroup_h: &str, attach_types: &[String]) -> HashMap<String, String> {
    let mut found = HashMap::new();
    let lines: Vec<&str> = bpf_cgroup_h.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i].trim_start();
        let Some(rest) = line.strip_prefix("#define BPF_CGROUP_RUN_") else {
            i += 1;
            continue;
        };
        let name: String = format!(
            "BPF_CGROUP_RUN_{}",
            rest.chars()
                .take_while(|&c| is_ident(c))
                .collect::<String>()
        );
        let mut body = String::new();
        while i < lines.len() {
            body.push_str(lines[i]);
            body.push('\n');
            if !lines[i].trim_end().ends_with('\\') {
                break;
            }
            i += 1;
        }
        i += 1;
        // the parameters: an `atype` parameter is the caller's to name
        let params = body
            .find('(')
            .and_then(|open| c::paren_body(&body, open))
            .unwrap_or_default();
        if params.split(',').any(|param| param.trim() == "atype") {
            continue;
        }
        let mut types: Vec<String> = attach_type_words(&body)
            .into_iter()
            .filter(|ty| attach_types.contains(ty))
            .collect();
        types.sort();
        types.dedup();
        if let [ty] = types.as_slice() {
            found.insert(name, ty.clone());
        }
    }
    found
}

/// The `BPF_CGROUP_RUN_*(...)` in a function's body: where each is, its
/// name and its arguments, squashed.
pub fn cgroup_runs(body: &str) -> Vec<(usize, String, Vec<String>)> {
    let mask = c::code_mask(body);
    let mut found = Vec::new();
    for (at, _) in body.match_indices("BPF_CGROUP_RUN_") {
        if !mask[at] || body[..at].chars().next_back().is_some_and(is_ident) {
            continue;
        }
        let name: String = body[at..].chars().take_while(|&c| is_ident(c)).collect();
        let rest = &body[at + name.len()..];
        let open = at + name.len() + (rest.len() - rest.trim_start().len());
        if body.as_bytes().get(open) != Some(&b'(') {
            continue;
        }
        let args = c::paren_body(body, open)
            .map(|args| {
                c::split_top_level(args)
                    .into_iter()
                    .map(c::squash)
                    .collect()
            })
            .unwrap_or_default();
        found.push((at, name, args));
    }
    found
}

/// The cgroup attach point a `BPF_CGROUP_RUN_*` call runs: its attach type,
/// from the macro (`BPF_CGROUP_RUN_PROG_INET4_CONNECT`) or, for the generic
/// ones (`BPF_CGROUP_RUN_SA_PROG`), from an argument naming one.
pub fn cgroup_attach_type(
    macros: &HashMap<String, String>,
    known: &[String],
    name: &str,
    args: &[String],
) -> Option<String> {
    if let Some(ty) = macros.get(name) {
        return Some(ty.clone());
    }
    args.iter()
        .flat_map(|arg| attach_type_words(arg))
        .find(|ty| known.contains(ty))
}

/// Whether a program at a cgroup attach type can make the call fail: those
/// running after the fact, or on what the kernel reports, cannot.
pub fn cgroup_can_deny(attach_type: &str) -> bool {
    ![
        "RECVMSG",
        "GETPEERNAME",
        "GETSOCKNAME",
        "SOCK_RELEASE",
        "SOCK_OPS",
    ]
    .iter()
    .any(|word| attach_type.contains(word))
}

/// The attach types named in `text`: `CGROUP_INET4_CONNECT` (since v5.15)
/// or `BPF_CGROUP_INET4_CONNECT`, as `BPF_CGROUP_INET4_CONNECT`.
pub fn attach_type_words(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (at, _) in text.match_indices("CGROUP_") {
        let before = text[..at].chars().next_back();
        let prefixed = text[..at].ends_with("BPF_");
        if before.is_some_and(is_ident) && !prefixed {
            continue;
        }
        let word: String = text[at..].chars().take_while(|&c| is_ident(c)).collect();
        if word.len() > "CGROUP_".len() && word.bytes().all(|b| !b.is_ascii_lowercase()) {
            found.push(format!("BPF_{word}"));
        }
    }
    found
}

/// The names of the values of `enum <name>` in `source`, in order.
pub fn enum_values(source: &str, name: &str) -> Vec<String> {
    let Some(definition) = c::find_definition(source, &format!("enum {name}")) else {
        return Vec::new();
    };
    let text = strip_comments(&definition.text);
    let Some(body) = text
        .find('{')
        .and_then(|open| Some(&text[open + 1..open + text[open..].find('}')?]))
    else {
        return Vec::new();
    };
    body.split(',')
        .map(c::squash)
        .filter(|value| !value.is_empty() && !value.starts_with('#'))
        .map(|value| value.replace(" = ", "="))
        .collect()
}

/// The `BTF_SET_START(name) ... BTF_SET_END(name)` sets of a file: their
/// functions (`BTF_ID(func, name)`), the conditions they are under dropped.
pub fn btf_sets(source: &str) -> BTreeMap<String, Vec<String>> {
    let mut sets: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in source.lines() {
        let line = line.trim();
        if let Some(name) = line
            .strip_prefix("BTF_SET_START(")
            .and_then(|rest| rest.strip_suffix(')'))
        {
            current = Some(name.to_owned());
            sets.entry(name.to_owned()).or_default();
        } else if line.starts_with("BTF_SET_END(") {
            current = None;
        } else if let Some(set) = &current
            && let Some(name) = line
                .strip_prefix("BTF_ID(func,")
                .and_then(|rest| rest.strip_suffix(')'))
        {
            sets.get_mut(set)
                .expect("opened")
                .push(name.trim().to_owned());
        }
    }
    sets
}

/// What a program type is for, what its return value means, and whether
/// what it reads can race with user space: from the kernel documentation,
/// not from the sources.
pub struct About {
    pub summary: &'static str,
    /// Where the kernel runs it.
    pub runs: &'static str,
    pub returns: &'static str,
    /// The uapi enum of its return codes, if any.
    pub return_enum: Option<&'static str>,
    /// Whether what it reads is user memory or a kernel copy.
    pub toctou: &'static str,
    /// The `doc` command documenting its attach points.
    pub deeper: Option<&'static str>,
    /// It decides: a return value denies or drops.
    pub can_deny: bool,
}

const PACKETS: &str = "packet data and kernel socket state, not user memory: what the \
                       program reads is what the kernel acts on, though a packet is not a \
                       decision about a process";

/// What the kernel documentation says of `prog_type` (`BPF_PROG_TYPE_XDP`).
pub fn about(prog_type: &str) -> Option<About> {
    let about = |summary,
                 runs,
                 returns,
                 return_enum: Option<&'static str>,
                 toctou,
                 deeper: Option<&'static str>,
                 can_deny| About {
        summary,
        runs,
        returns,
        return_enum,
        toctou,
        deeper,
        can_deny,
    };
    Some(match prog_type.trim_start_matches("BPF_PROG_TYPE_") {
        "SOCKET_FILTER" => about(
            "Filter, and trim, the packets a socket receives (SO_ATTACH_BPF)",
            "on each packet queued to the socket it is attached to (sk_filter_trim_cap)",
            "how many bytes of the packet to keep: 0 drops it",
            None,
            PACKETS,
            None,
            true,
        ),
        "SCHED_CLS" => about(
            "Traffic control on a device's ingress or egress: tcx links, netkit, or a clsact qdisc",
            "on each packet through the device, in the network stack (tcx_run, \
             sch_handle_ingress/egress)",
            "tcx: TCX_PASS, TCX_DROP, TCX_REDIRECT, or TCX_NEXT for the next program; \
             cls_bpf in direct-action mode: the TC_ACT_* codes",
            Some("tcx_action_base"),
            PACKETS,
            None,
            true,
        ),
        "SCHED_ACT" => about(
            "A traffic control action (act_bpf): legacy, tcx replaces it",
            "as an action of a tc filter",
            "a TC_ACT_* code: TC_ACT_OK, TC_ACT_SHOT (drop), TC_ACT_REDIRECT...",
            None,
            PACKETS,
            None,
            true,
        ),
        "XDP" => about(
            "eXpress Data Path: packets at the driver, before the kernel allocates an skb",
            "in the driver's receive path (native), in netif_receive_skb (generic), and on \
             devmap and cpumap redirects",
            "an XDP action: XDP_PASS, XDP_DROP, XDP_TX, XDP_REDIRECT, XDP_ABORTED",
            Some("xdp_action"),
            PACKETS,
            None,
            true,
        ),
        "CGROUP_SKB" => about(
            "Filter the packets of a cgroup's sockets, ingress or egress",
            "BPF_CGROUP_RUN_PROG_INET_INGRESS in sk_filter, BPF_CGROUP_RUN_PROG_INET_EGRESS \
             in ip_finish_output and ip6_finish_output",
            "1 passes the packet, 0 drops it (egress: bit 1 asks for congestion notification)",
            None,
            PACKETS,
            None,
            true,
        ),
        "CGROUP_SOCK" => about(
            "The sockets of a cgroup: creation, release, and after bind",
            "BPF_CGROUP_RUN_PROG_INET_SOCK in inet_create and inet6_create, \
             BPF_CGROUP_RUN_PROG_INET4_POST_BIND after a bind, \
             BPF_CGROUP_RUN_PROG_INET_SOCK_RELEASE in inet_release",
            "1 allows, 0 denies with -EPERM (sock_release: must return 1)",
            None,
            "kernel socket state, not user memory",
            None,
            true,
        ),
        "CGROUP_SOCK_ADDR" => about(
            "The addresses of a cgroup's socket calls: bind, connect, sendmsg, recvmsg, \
             getpeername, getsockname (IPv4, IPv6, unix)",
            "BPF_CGROUP_RUN_PROG_INET4_CONNECT and the like, in the socket calls, on the \
             address the kernel copied in",
            "1 allows, 0 denies with -EPERM (recvmsg, getpeername, getsockname: must return \
             1); the program may rewrite the address (user_ip4, user_port), the kernel then \
             uses the new one",
            None,
            "kernel memory: the address was copied in (move_addr_to_kernel) before the hook, \
             what the program reads, and writes, is what the kernel uses",
            None,
            true,
        ),
        "LWT_IN" | "LWT_OUT" | "LWT_XMIT" | "LWT_SEG6LOCAL" => about(
            "Lightweight tunnels: packets of a route with `encap bpf` (ip route)",
            "on the packets of the route: input, output, transmit, or the seg6local action",
            "BPF_OK, BPF_DROP, BPF_REDIRECT (xmit), BPF_LWT_REROUTE",
            Some("bpf_ret_code"),
            PACKETS,
            None,
            true,
        ),
        "SOCK_OPS" => about(
            "TCP events of a cgroup's sockets: connection established, retransmission \
             timeout, RTT, header options; set socket options there",
            "tcp_call_bpf (BPF_CGROUP_RUN_PROG_SOCK_OPS) at TCP state changes and callbacks",
            "1 on success; replies go in ctx->reply",
            None,
            "kernel socket state, not user memory",
            None,
            false,
        ),
        "SK_SKB" => about(
            "Stream parser and verdict for the sockets of a sockmap or sockhash",
            "on the data received by a socket of the map",
            "SK_PASS or SK_DROP (redirect with bpf_sk_redirect_map)",
            Some("sk_action"),
            PACKETS,
            None,
            true,
        ),
        "SK_MSG" => about(
            "Verdict on the data sent by the sockets of a sockmap or sockhash",
            "on sendmsg and sendfile of a socket of the map",
            "SK_PASS or SK_DROP (redirect with bpf_msg_redirect_map)",
            Some("sk_action"),
            "the message data, already copied into the kernel",
            None,
            true,
        ),
        "FLOW_DISSECTOR" => about(
            "Replace the kernel's flow dissector, for a network namespace",
            "in __skb_flow_dissect, on each packet dissected",
            "BPF_OK, BPF_DROP, or BPF_FLOW_DISSECTOR_CONTINUE for the kernel's dissector",
            Some("bpf_ret_code"),
            PACKETS,
            None,
            false,
        ),
        "KPROBE" => about(
            "Probes: kprobes and kretprobes on kernel functions, uprobes and USDT on user \
             code, ksyscall on syscalls",
            "where the probe is placed: a kernel function's entry or return, a user \
             instruction",
            "ignored, except with bpf_override_return on an error-injectable function",
            None,
            "the probed function's arguments: its __user pointers, a syscall's (ksyscall), \
             and all of a uprobe's are user memory; see `doc fn`",
            Some("fn"),
            false,
        ),
        "TRACEPOINT" => about(
            "Tracepoint events of tracefs (tp/<system>/<event>): the event record",
            "where the tracepoint is, when the event fires",
            "0 keeps the event out of perf's ring buffer, any other value lets it in",
            None,
            "the event record, filled by the kernel; for syscall events, the raw argument \
             values: pointers into user memory",
            Some("tp_btf"),
            false,
        ),
        "PERF_EVENT" => about(
            "Perf events: samples of hardware counters, software events, timers",
            "on each sample of the event it is attached to",
            "0 drops the sample, any other value keeps it",
            None,
            "the sample's registers: user registers when user code was interrupted",
            None,
            false,
        ),
        "RAW_TRACEPOINT" => about(
            "Tracepoints with their raw arguments, u64 each",
            "where the tracepoint is",
            "ignored by the kernel (return 0)",
            None,
            "the tracepoint's arguments, see `doc tp_btf`",
            Some("tp_btf"),
            false,
        ),
        "RAW_TRACEPOINT_WRITABLE" => about(
            "Raw tracepoints that may write the buffer they are given (nbd, ...)",
            "where the tracepoint is",
            "ignored by the kernel (return 0)",
            None,
            "the tracepoint's arguments, see `doc tp_btf`",
            Some("tp_btf"),
            false,
        ),
        "TRACING" => about(
            "BTF-typed tracing: fentry, fexit, fmod_ret on kernel functions, tp_btf on \
             tracepoints, iterators",
            "at the entry or exit of a kernel function, or at a tracepoint, through a BPF \
             trampoline",
            "ignored, except fmod_ret: non-zero skips the function and is its return value",
            None,
            "the function's or tracepoint's arguments: their __user pointers are user memory; \
             see `doc fn` and `doc tp_btf`",
            Some("fn"),
            false,
        ),
        "CGROUP_DEVICE" => about(
            "Device access of a cgroup's tasks (the cgroup v2 device controller)",
            "BPF_CGROUP_RUN_PROG_DEVICE_CGROUP, on open and mknod of a device node",
            "1 allows, 0 denies",
            None,
            "the device numbers and access type, kernel data",
            None,
            true,
        ),
        "CGROUP_SYSCTL" => about(
            "sysctl reads and writes of a cgroup's tasks",
            "BPF_CGROUP_RUN_PROG_SYSCTL in proc_sys_call_handler, before the handler",
            "1 allows, 0 denies with -EPERM; the program may replace the value written",
            None,
            "the new value is the kernel's copy of the user buffer: what the program checks \
             is what the handler gets",
            None,
            true,
        ),
        "CGROUP_SOCKOPT" => about(
            "getsockopt and setsockopt of a cgroup's sockets",
            "BPF_CGROUP_RUN_PROG_SETSOCKOPT before the kernel's handler, \
             BPF_CGROUP_RUN_PROG_GETSOCKOPT after it",
            "1 lets the call go on, 0 denies with -EPERM; the program may rewrite the \
             option value, or handle it itself",
            None,
            "setsockopt: optval is the kernel's copy of the user buffer (bounded by a page): \
             what the program checks, and rewrites, is what the kernel uses",
            None,
            true,
        ),
        "LIRC_MODE2" => about(
            "Decode infrared remote control signals (lirc mode2)",
            "on each pulse and space of the receiver",
            "ignored: decoded keys are reported with bpf_rc_keydown",
            None,
            "the raw IR samples, kernel data",
            None,
            false,
        ),
        "SK_REUSEPORT" => about(
            "Pick the socket of a SO_REUSEPORT group for an incoming packet, or migrate \
             requests of a closing one",
            "in the socket lookup, for a reuseport group",
            "SK_PASS (with bpf_sk_select_reuseport) or SK_DROP",
            Some("sk_action"),
            PACKETS,
            None,
            true,
        ),
        "SK_LOOKUP" => about(
            "Steer an incoming connection or packet to a socket, before the socket lookup",
            "in __inet_lookup_listener and the UDP lookup, for a network namespace",
            "SK_PASS (with bpf_sk_assign, or to the regular lookup) or SK_DROP",
            Some("sk_action"),
            PACKETS,
            None,
            true,
        ),
        "STRUCT_OPS" => about(
            "Implement the operations of a kernel ops struct: TCP congestion control, \
             sched_ext schedulers, qdiscs, HID",
            "where the kernel calls the ops of the struct it is registered as",
            "the op's own: see its prototype",
            None,
            "the op's arguments, kernel objects; see `doc struct_ops`",
            Some("struct_ops"),
            false,
        ),
        "EXT" => about(
            "freplace: replace a global function of another BPF program",
            "where the replaced function would run",
            "the replaced function's own",
            None,
            "the replaced function's arguments",
            None,
            false,
        ),
        "LSM" => about(
            "Linux Security Module hooks: allow or deny security operations, audit them",
            "at the LSM hooks the kernel calls (security_*)",
            "0 allows, a negative errno denies (int hooks)",
            None,
            "kernel objects mostly: see `doc lsm`",
            Some("lsm"),
            true,
        ),
        "SYSCALL" => about(
            "Programs user space runs with bpf(BPF_PROG_RUN): loaders, light skeletons",
            "when user space asks, in its own context",
            "returned to the caller",
            None,
            "its context is a buffer user space passes in: user memory",
            None,
            false,
        ),
        "NETFILTER" => about(
            "A netfilter hook (NF_INET_PRE_ROUTING...): accept or drop packets",
            "at the netfilter hook it is linked to, with its priority",
            "NF_ACCEPT (1) or NF_DROP (0)",
            None,
            PACKETS,
            None,
            true,
        ),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BPF_TYPES: &str = "\
#ifdef CONFIG_NET
BPF_PROG_TYPE(BPF_PROG_TYPE_SOCKET_FILTER, sk_filter,
\t      struct __sk_buff, struct sk_buff)
BPF_PROG_TYPE(BPF_PROG_TYPE_XDP, xdp,
\t      struct xdp_md, struct xdp_buff)
#endif
BPF_PROG_TYPE(BPF_PROG_TYPE_SYSCALL, bpf_syscall,
\t      void *, void *)
BPF_MAP_TYPE(BPF_MAP_TYPE_ARRAY, array_map_ops)
";

    #[test]
    fn types() {
        let types = parse_types(BPF_TYPES);
        assert_eq!(types.len(), 3);
        assert_eq!(types[1].prog_type, "BPF_PROG_TYPE_XDP");
        assert_eq!(types[1].name(), "xdp");
        assert_eq!(types[1].ctx, "struct xdp_md");
        assert_eq!(types[1].kernel_ctx, "struct xdp_buff");
        assert_eq!(types[1].config, ["CONFIG_NET"]);
        assert_eq!(types[1].line, 4);
        assert!(types[2].config.is_empty() && types[2].ctx == "void *");
    }

    const SECTIONS_NOW: &str = "\
static const struct bpf_sec_def section_defs[] = {
\tSEC_DEF(\"socket\",\t\tSOCKET_FILTER, 0, SEC_NONE),
\tSEC_DEF(\"kprobe+\",\t\tKPROBE,\t0, SEC_NONE, attach_kprobe),
\tSEC_DEF(\"tc/ingress\",\t\tSCHED_CLS, BPF_TCX_INGRESS, SEC_NONE), /* alias for tcx */
\tSEC_DEF(\"lsm.s+\",\t\tLSM, BPF_LSM_MAC, SEC_ATTACH_BTF | SEC_SLEEPABLE, attach_lsm),
\tSEC_DEF(\"cgroup/connect4\",\tCGROUP_SOCK_ADDR, BPF_CGROUP_INET4_CONNECT, SEC_ATTACHABLE),
};
";

    const SECTIONS_V5_10: &str = "\
static const struct bpf_sec_def section_defs[] = {
\tBPF_PROG_SEC(\"socket\",\t\t\tBPF_PROG_TYPE_SOCKET_FILTER),
\tSEC_DEF(\"kprobe/\", KPROBE,
\t\t.attach_fn = attach_kprobe),
\tSEC_DEF(\"fentry.s/\", TRACING,
\t\t.expected_attach_type = BPF_TRACE_FENTRY,
\t\t.is_attach_btf = true,
\t\t.is_sleepable = true,
\t\t.attach_fn = attach_trace),
\tBPF_APROG_SEC(\"xdp\",\t\t\tBPF_PROG_TYPE_XDP,
\t\t\t\t\t\tBPF_XDP),
\tBPF_EAPROG_SEC(\"cgroup/connect4\",\tBPF_PROG_TYPE_CGROUP_SOCK_ADDR,
\t\t\t\t\t\tBPF_CGROUP_INET4_CONNECT),
\tBPF_APROG_COMPAT(\"cgroup/skb\",\t\tBPF_PROG_TYPE_CGROUP_SKB),
};
";

    #[test]
    fn sections() {
        let now = parse_sections(SECTIONS_NOW);
        assert_eq!(now.len(), 5);
        assert_eq!((now[0].prefix.as_str(), now[0].target), ("socket", false));
        assert_eq!(now[1].section(), "kprobe/<target>");
        assert!(now[1].matches("kprobe/do_unlinkat") && now[1].matches("kprobe"));
        assert!(!now[1].matches("kprobe.multi/x"));
        assert_eq!(now[2].comment.as_deref(), Some("alias for tcx"));
        assert_eq!(now[2].attach_type.as_deref(), Some("BPF_TCX_INGRESS"));
        assert!(now[3].sleepable && now[3].prog_type == "BPF_PROG_TYPE_LSM");
        assert_eq!(now[4].flags, ["SEC_ATTACHABLE"]);
        assert_eq!(now[4].line, 6);

        let old = parse_sections(SECTIONS_V5_10);
        assert_eq!(old.len(), 6);
        assert!(old[5].attach_type.is_none() && old[5].prefix == "cgroup/skb");
        assert_eq!(old[1].section(), "kprobe/<target>");
        assert!(old[2].sleepable && old[2].prefix == "fentry.s");
        assert_eq!(old[2].attach_type.as_deref(), Some("BPF_TRACE_FENTRY"));
        assert_eq!(old[3].attach_type.as_deref(), Some("BPF_XDP"));
        assert_eq!(old[4].prog_type, "BPF_PROG_TYPE_CGROUP_SOCK_ADDR");
        assert_eq!(old[4].flags, ["SEC_ATTACHABLE"]);
    }

    #[test]
    fn cgroup_hooks() {
        let header = "\
#define BPF_CGROUP_RUN_SA_PROG(sk, uaddr, uaddrlen, atype)\t\t       \\
({\t\t\t\t\t\t\t\t\t       \\
\tint __ret = 0;\t\t\t\t\t\t\t       \\
\tif (cgroup_bpf_enabled(atype))\t\t\t\t\t       \\
\t\t__ret = __cgroup_bpf_run_filter_sock_addr(sk, uaddr, uaddrlen, \\
\t\t\t\t\t\t\t  atype, NULL, NULL);\t       \\
\t__ret;\t\t\t\t\t\t\t\t       \\
})
#define BPF_CGROUP_RUN_PROG_INET4_CONNECT(sk, uaddr, uaddrlen)\t\t\t\\
\tBPF_CGROUP_RUN_SA_PROG(sk, uaddr, uaddrlen, CGROUP_INET4_CONNECT)
#define BPF_CGROUP_RUN_PROG_INET_EGRESS(sk, skb)\t\t\t       \\
({\t\t\t\t\t\t\t\t\t       \\
\tif (cgroup_bpf_enabled(CGROUP_INET_EGRESS) && sk) {\t\t       \\
\t\t__ret = __cgroup_bpf_run_filter_skb(__sk, skb,\t\t       \\
\t\t\t\t\t\t      CGROUP_INET_EGRESS); \\
\t}\t\t\t\t\t\t\t\t       \\
})
#define BPF_CGROUP_RUN_PROG_OLD(sk)\tBPF_CGROUP_RUN_SK_PROG(sk, BPF_CGROUP_INET6_POST_BIND)
";
        let known: Vec<String> = [
            "BPF_CGROUP_INET4_CONNECT",
            "BPF_CGROUP_INET_EGRESS",
            "BPF_CGROUP_INET6_POST_BIND",
        ]
        .map(str::to_owned)
        .to_vec();
        let macros = cgroup_macros(header, &known);
        assert_eq!(macros.len(), 3, "{macros:?}");
        assert_eq!(
            macros["BPF_CGROUP_RUN_PROG_INET4_CONNECT"],
            "BPF_CGROUP_INET4_CONNECT"
        );
        assert_eq!(
            macros["BPF_CGROUP_RUN_PROG_INET_EGRESS"],
            "BPF_CGROUP_INET_EGRESS"
        );
        assert_eq!(
            macros["BPF_CGROUP_RUN_PROG_OLD"],
            "BPF_CGROUP_INET6_POST_BIND"
        );
        assert_eq!(
            attach_type_words("f(sk, uaddr, &len, CGROUP_INET4_GETPEERNAME)"),
            ["BPF_CGROUP_INET4_GETPEERNAME"]
        );
        let body = "\terr = BPF_CGROUP_RUN_PROG_INET4_CONNECT(sk, uaddr, &len);\n\
                    \t/* BPF_CGROUP_RUN_X(a) */\n\
                    \treturn BPF_CGROUP_RUN_SA_PROG(sk, uaddr, &len, CGROUP_INET4_GETPEERNAME);";
        let runs = cgroup_runs(body);
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].1, "BPF_CGROUP_RUN_PROG_INET4_CONNECT");
        let known: Vec<String> = ["BPF_CGROUP_INET4_CONNECT", "BPF_CGROUP_INET4_GETPEERNAME"]
            .map(str::to_owned)
            .to_vec();
        assert_eq!(
            cgroup_attach_type(&macros, &known, &runs[0].1, &runs[0].2).as_deref(),
            Some("BPF_CGROUP_INET4_CONNECT")
        );
        let ty = cgroup_attach_type(&macros, &known, &runs[1].1, &runs[1].2).unwrap();
        assert_eq!(ty, "BPF_CGROUP_INET4_GETPEERNAME");
        assert!(!cgroup_can_deny(&ty) && cgroup_can_deny("BPF_CGROUP_INET4_CONNECT"));
    }

    #[test]
    fn enums_and_sets() {
        let uapi = "\
enum xdp_action {
\tXDP_ABORTED = 0,
\tXDP_DROP,
\tXDP_PASS, /* the stack */
};
";
        assert_eq!(
            enum_values(uapi, "xdp_action"),
            ["XDP_ABORTED=0", "XDP_DROP", "XDP_PASS"]
        );
        let verifier = "\
BTF_SET_START(btf_id_deny)
BTF_ID_UNUSED
#ifdef CONFIG_SMP
BTF_ID(func, migrate_disable)
#endif
BTF_SET_END(btf_id_deny)
";
        assert_eq!(btf_sets(verifier)["btf_id_deny"], ["migrate_disable"]);
        assert!(about("BPF_PROG_TYPE_XDP").is_some_and(|about| about.can_deny));
        assert!(about("BPF_PROG_TYPE_NOPE").is_none());
    }
}
