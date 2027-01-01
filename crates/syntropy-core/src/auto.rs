//! Whole-workspace zero-boilerplate auto-instrumentation for `syntropy`.
//!
//! Injects `#[::syntropy::track(...)]` on the **same line** immediately before each eligible
//! function / method signature (after `#[cfg]` / `#[doc]` / built-in lint attributes and before
//! any proc-macro attributes), preserving 100% of original formatting, comments, and exact line
//! numbers.

use quote::ToTokens;
use syn::spanned::Spanned;
use syn::{
    Attribute, Expr, ImplItem, Item, ItemFn, ItemImpl, ItemMod, ItemTrait, Lit, Meta, Signature,
    TraitItem, Visibility,
};

/// Options controlling automatic instrumentation and `#[cfg]` filtering.
#[derive(Debug, Clone, Default)]
pub struct AutoInstrumentOptions {
    /// Optional target OS (`"linux"`, `"macos"`, `"windows"`, ...).
    /// When set, items whose `#[cfg(...)]` definitively evaluates to `false` for that OS are
    /// skipped during auto-instrumentation and static manifest scanning.
    pub target_os: Option<String>,
    /// When `true`, emit `#[::syntropy::track(fn_only, ...)]` instead of branch-level tracking.
    pub fn_only: bool,
}

/// Result of auto-instrumenting a single Rust source file.
#[derive(Debug, Clone)]
pub struct AutoInstrumentResult {
    pub source: String,
    pub instrumented_fns: usize,
    pub skipped_fns: usize,
}

/// Builds the canonical function name (`Scope::ident` when scoped, or bare `ident`).
pub fn canonical_fn_name(scope: Option<&str>, ident: &str) -> String {
    match scope {
        Some(s) if !s.is_empty() => format!("{s}::{ident}"),
        _ => ident.to_string(),
    }
}

/// Joins an optional parent scope with a child segment using `::`.
pub fn join_scope(parent: Option<&str>, segment: &str) -> String {
    match parent {
        Some(p) if !p.is_empty() => format!("{p}::{segment}"),
        _ => segment.to_string(),
    }
}

fn compact_tokens<T: ToTokens>(node: &T) -> String {
    node.to_token_stream()
        .to_string()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// Deterministic, human-readable scope name for an `impl` block.
///
/// - Inherent impl: `MyStruct` or `MyStruct<T>`
/// - Trait impl: `<MyStruct as Display>`
pub fn impl_scope_name(item_impl: &ItemImpl) -> String {
    let self_ty = compact_tokens(&item_impl.self_ty);
    match &item_impl.trait_ {
        Some((_, trait_path, _)) => format!("<{self_ty} as {}>", compact_tokens(trait_path)),
        None => self_ty,
    }
}

/// Evaluates whether a list of attributes is active under production builds (`test = false`) and
/// an optional `target_os`.
///
/// Always returns `false` for `#[cfg(test)]` (and any `cfg` predicate that definitively evaluates
/// to `false` when `test = false` and `target_os` matches the requested OS). Returns `true` when
/// predicates are `true` or depend on unknown features/flags.
pub fn cfg_allows_target_os(attrs: &[Attribute], target_os: Option<&str>) -> bool {
    for attr in attrs {
        if !attr.path().is_ident("cfg") {
            continue;
        }
        let Meta::List(list) = &attr.meta else {
            continue;
        };
        let Ok(meta) = syn::parse2::<Meta>(list.tokens.clone()) else {
            continue;
        };
        if eval_cfg_meta(&meta, target_os) == Some(false) {
            return false;
        }
    }
    true
}

fn eval_cfg_meta(meta: &Meta, target_os: Option<&str>) -> Option<bool> {
    match meta {
        Meta::Path(path) => {
            if path.is_ident("test") {
                return Some(false);
            }
            if path.is_ident("unix") {
                return target_os.map(|os| {
                    matches!(
                        os,
                        "linux" | "macos" | "freebsd" | "netbsd" | "openbsd" | "ios" | "android"
                    )
                });
            }
            if path.is_ident("windows") {
                return target_os.map(|os| os == "windows");
            }
            None
        }
        Meta::NameValue(nv) => {
            if nv.path.is_ident("target_os") {
                if let Expr::Lit(expr_lit) = &nv.value {
                    if let Lit::Str(lit) = &expr_lit.lit {
                        return target_os.map(|os| os == lit.value());
                    }
                }
            }
            None
        }
        Meta::List(list) => {
            let parser = syn::punctuated::Punctuated::<Meta, syn::Token![,]>::parse_terminated;
            let items = syn::parse::Parser::parse2(parser, list.tokens.clone()).ok()?;

            if list.path.is_ident("not") {
                let first = items.first()?;
                return eval_cfg_meta(first, target_os).map(|b| !b);
            }
            if list.path.is_ident("all") {
                let mut all_true = true;
                for item in &items {
                    match eval_cfg_meta(item, target_os) {
                        Some(false) => return Some(false),
                        Some(true) => {}
                        None => all_true = false,
                    }
                }
                return if all_true { Some(true) } else { None };
            }
            if list.path.is_ident("any") {
                let mut all_false = true;
                for item in &items {
                    match eval_cfg_meta(item, target_os) {
                        Some(true) => return Some(true),
                        Some(false) => {}
                        None => all_false = false,
                    }
                }
                return if all_false { Some(false) } else { None };
            }
            None
        }
    }
}

/// Returns `Some(kind)` if `path` refers to a `syntropy` attribute (`track`, `guardrail`,
/// `hypothesis`, `skip`).
pub fn syntropy_attr_kind(path: &syn::Path) -> Option<&'static str> {
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    match segs.as_slice() {
        [a] if a == "track" => Some("track"),
        [a, b] if a == "syntropy" && b == "track" => Some("track"),
        [a] if a == "guardrail" => Some("guardrail"),
        [a, b] if a == "syntropy" && b == "guardrail" => Some("guardrail"),
        [a] if a == "hypothesis" => Some("hypothesis"),
        [a, b] if a == "syntropy" && b == "hypothesis" => Some("hypothesis"),
        [a] if a == "skip" => Some("skip"),
        [a, b] if a == "syntropy" && b == "skip" => Some("skip"),
        _ => None,
    }
}

pub fn has_syntropy_skip(attrs: &[Attribute]) -> bool {
    attrs
        .iter()
        .any(|a| syntropy_attr_kind(a.path()) == Some("skip"))
}

pub fn has_syntropy_track(attrs: &[Attribute]) -> bool {
    attrs
        .iter()
        .any(|a| syntropy_attr_kind(a.path()) == Some("track"))
}

fn has_disqualifying_fn_attr(attrs: &[Attribute]) -> bool {
    for attr in attrs {
        if syntropy_attr_kind(attr.path()).is_some() {
            return true;
        }
        let segs: Vec<String> = attr
            .path()
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        let last = segs.last().map(String::as_str).unwrap_or("");
        let first = segs.first().map(String::as_str).unwrap_or("");
        let is_disallowed = matches!(
            last,
            "test"
                | "bench"
                | "proc_macro"
                | "proc_macro_attribute"
                | "proc_macro_derive"
                | "no_mangle"
                | "export_name"
                | "link_section"
                | "global_allocator"
                | "panic_handler"
                | "alloc_error_handler"
                | "naked"
                | "start"
                | "lang"
                | "wasm_bindgen_test"
        ) || (last == "main"
            && matches!(
                first,
                "tokio" | "async_std" | "actix_web" | "actix_rt" | "rocket" | "sqlx"
            ));
        if is_disallowed {
            return true;
        }
    }
    false
}

/// Checks whether a function / method is eligible for automatic `#[::syntropy::track]` injection.
pub fn should_auto_instrument_fn(
    attrs: &[Attribute],
    sig: &Signature,
    target_os: Option<&str>,
) -> bool {
    if sig.constness.is_some() || sig.abi.is_some() {
        return false;
    }
    if !cfg_allows_target_os(attrs, target_os) {
        return false;
    }
    if has_disqualifying_fn_attr(attrs) {
        return false;
    }
    true
}

fn is_safe_before_track_attr(attr: &Attribute) -> bool {
    let Some(ident) = attr.path().get_ident() else {
        return false;
    };
    matches!(
        ident.to_string().as_str(),
        "cfg"
            | "cfg_attr"
            | "doc"
            | "allow"
            | "warn"
            | "deny"
            | "forbid"
            | "expect"
            | "inline"
            | "cold"
            | "must_use"
            | "deprecated"
            | "track_caller"
    )
}

fn insert_offset_for_fn(
    attrs: &[Attribute],
    vis: &Visibility,
    defaultness: Option<syn::token::Default>,
    sig: &Signature,
) -> usize {
    for attr in attrs {
        if !is_safe_before_track_attr(attr) {
            return attr.pound_token.span().byte_range().start;
        }
    }
    if !matches!(vis, Visibility::Inherited) {
        return vis.span().byte_range().start;
    }
    if let Some(def) = defaultness {
        return def.span().byte_range().start;
    }
    sig.span().byte_range().start
}

fn format_track_attr(scope: Option<&str>, fn_only: bool) -> String {
    let mut parts: Vec<String> = Vec::new();
    if fn_only {
        parts.push("fn_only".to_string());
    }
    if let Some(s) = scope {
        if !s.is_empty() {
            let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
            parts.push(format!("scope = \"{escaped}\""));
        }
    }
    if parts.is_empty() {
        "#[::syntropy::track] ".to_string()
    } else {
        format!("#[::syntropy::track({})] ", parts.join(", "))
    }
}

struct Edit {
    offset: usize,
    text: String,
}

struct Collector<'a> {
    opts: &'a AutoInstrumentOptions,
    edits: Vec<Edit>,
    instrumented_fns: usize,
    skipped_fns: usize,
}

impl<'a> Collector<'a> {
    fn walk_items(&mut self, items: &[Item], scope: Option<&str>) {
        for item in items {
            match item {
                Item::Fn(f) => self.visit_fn(f, scope),
                Item::Impl(imp) => self.visit_impl(imp, scope),
                Item::Trait(tr) => self.visit_trait(tr, scope),
                Item::Mod(m) => self.visit_mod(m, scope),
                _ => {}
            }
        }
    }

    fn visit_fn(&mut self, f: &ItemFn, scope: Option<&str>) {
        if should_auto_instrument_fn(&f.attrs, &f.sig, self.opts.target_os.as_deref()) {
            let offset = insert_offset_for_fn(&f.attrs, &f.vis, None, &f.sig);
            self.edits.push(Edit {
                offset,
                text: format_track_attr(scope, self.opts.fn_only),
            });
            self.instrumented_fns += 1;
        } else {
            self.skipped_fns += 1;
        }
    }

    fn visit_impl(&mut self, imp: &ItemImpl, scope: Option<&str>) {
        if !cfg_allows_target_os(&imp.attrs, self.opts.target_os.as_deref())
            || has_syntropy_skip(&imp.attrs)
            || has_syntropy_track(&imp.attrs)
        {
            return;
        }
        let impl_scope = join_scope(scope, &impl_scope_name(imp));
        for item in &imp.items {
            if let ImplItem::Fn(m) = item {
                if should_auto_instrument_fn(&m.attrs, &m.sig, self.opts.target_os.as_deref()) {
                    let offset = insert_offset_for_fn(&m.attrs, &m.vis, m.defaultness, &m.sig);
                    self.edits.push(Edit {
                        offset,
                        text: format_track_attr(Some(&impl_scope), self.opts.fn_only),
                    });
                    self.instrumented_fns += 1;
                } else {
                    self.skipped_fns += 1;
                }
            }
        }
    }

    fn visit_trait(&mut self, tr: &ItemTrait, scope: Option<&str>) {
        if !cfg_allows_target_os(&tr.attrs, self.opts.target_os.as_deref())
            || has_syntropy_skip(&tr.attrs)
        {
            return;
        }
        let trait_scope = join_scope(scope, &tr.ident.to_string());
        for item in &tr.items {
            if let TraitItem::Fn(m) = item {
                if m.default.is_none() {
                    continue;
                }
                if should_auto_instrument_fn(&m.attrs, &m.sig, self.opts.target_os.as_deref()) {
                    let offset =
                        insert_offset_for_fn(&m.attrs, &Visibility::Inherited, None, &m.sig);
                    self.edits.push(Edit {
                        offset,
                        text: format_track_attr(Some(&trait_scope), self.opts.fn_only),
                    });
                    self.instrumented_fns += 1;
                } else {
                    self.skipped_fns += 1;
                }
            }
        }
    }

    fn visit_mod(&mut self, m: &ItemMod, scope: Option<&str>) {
        if !cfg_allows_target_os(&m.attrs, self.opts.target_os.as_deref())
            || has_syntropy_skip(&m.attrs)
            || has_syntropy_track(&m.attrs)
        {
            return;
        }
        if let Some((_, items)) = &m.content {
            let mod_scope = join_scope(scope, &m.ident.to_string());
            self.walk_items(items, Some(&mod_scope));
        }
    }
}

/// Auto-instruments a single Rust source file in memory by inserting `#[::syntropy::track(...)]`
/// on the exact same line as each eligible function/method signature.
pub fn auto_instrument_source(
    rel_path: &str,
    source: &str,
    opts: &AutoInstrumentOptions,
) -> Result<AutoInstrumentResult, String> {
    let file_ast =
        syn::parse_file(source).map_err(|e| format!("failed to parse `{rel_path}`: {e}"))?;

    let mut collector = Collector {
        opts,
        edits: Vec::new(),
        instrumented_fns: 0,
        skipped_fns: 0,
    };
    collector.walk_items(&file_ast.items, None);

    if collector.edits.is_empty() {
        return Ok(AutoInstrumentResult {
            source: source.to_string(),
            instrumented_fns: 0,
            skipped_fns: collector.skipped_fns,
        });
    }

    // Apply edits from highest byte offset to lowest so earlier offsets remain valid.
    collector.edits.sort_by_key(|a| std::cmp::Reverse(a.offset));
    let mut out = source.to_string();
    let mut last_offset: Option<usize> = None;
    for edit in collector.edits {
        if last_offset == Some(edit.offset) {
            continue;
        }
        if edit.offset > out.len() || !out.is_char_boundary(edit.offset) {
            return Err(format!(
                "invalid byte offset {} while instrumenting `{rel_path}`",
                edit.offset
            ));
        }
        out.insert_str(edit.offset, &edit.text);
        last_offset = Some(edit.offset);
    }

    // Verify syntactically valid Rust output.
    syn::parse_file(&out)
        .map_err(|e| format!("internal error: instrumented `{rel_path}` failed to parse: {e}"))?;

    Ok(AutoInstrumentResult {
        source: out,
        instrumented_fns: collector.instrumented_fns,
        skipped_fns: collector.skipped_fns,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::scan_file_source_with_target_os;

    #[test]
    fn auto_instrument_preserves_exact_line_numbers_and_respects_skips_and_cfg() {
        let src = r#"/// Top doc
#[cfg(target_os = "linux")]
pub fn linux_only(x: bool) -> u32 {
    if x {
        1
    } else {
        2
    }
}

#[cfg(not(target_os = "linux"))]
pub fn linux_only(_x: bool) -> u32 {
    0
}

pub const fn compile_time(x: u32) -> u32 {
    x + 1
}

#[syntropy::skip]
pub fn hot_crypto(x: u32) -> u32 {
    x ^ 0x55
}

#[syntropy::guardrail(reason = "auth check")]
pub fn check_auth() -> bool {
    true
}

pub struct Service;

impl Service {
    pub fn handle(&self, ok: bool) -> u32 {
        if ok { 10 } else { 20 }
    }

    #[syntropy::skip]
    pub fn ignored_method(&self) {}
}

#[cfg(test)]
mod tests {
    #[test]
    fn unit_test_ignored() {
        assert_eq!(1, 1);
    }
}
"#;
        let res = auto_instrument_source(
            "src/demo.rs",
            src,
            &AutoInstrumentOptions {
                target_os: Some("linux".to_string()),
                fn_only: false,
            },
        )
        .unwrap();

        // Exact line count preserved — zero newlines inserted!
        assert_eq!(src.lines().count(), res.source.lines().count());
        assert_eq!(res.instrumented_fns, 2); // linux_only (linux) + Service::handle
        assert!(res
            .source
            .contains("#[::syntropy::track] pub fn linux_only(x: bool)"));
        assert!(res
            .source
            .contains("#[::syntropy::track(scope = \"Service\")] pub fn handle"));
        assert!(!res.source.contains("track] pub const fn compile_time"));
        assert!(!res.source.contains("track] pub fn hot_crypto"));
        assert!(!res.source.contains("track] pub fn check_auth"));
        assert!(!res.source.contains("track] fn unit_test_ignored"));

        let probes =
            scan_file_source_with_target_os("src/demo.rs", &res.source, Some("linux")).unwrap();
        let fn_names: Vec<&str> = probes.iter().map(|p| p.fn_name.as_str()).collect();
        assert!(fn_names.contains(&"linux_only"));
        assert!(fn_names.contains(&"Service::handle"));
        assert!(fn_names.contains(&"check_auth"));
        assert!(!fn_names.contains(&"hot_crypto"));
        assert!(!fn_names.contains(&"ignored_method"));
        assert!(!fn_names.contains(&"unit_test_ignored"));
    }
}
