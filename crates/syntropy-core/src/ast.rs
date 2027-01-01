//! Shared AST analysis, cross-version semantic probe identity, and fine-grained branch traversal
//! for `syntropy-macros` and `syntropy-cli`.

use std::collections::HashMap;

use quote::ToTokens;
use syn::parse::{Parse, ParseStream};
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{
    Arm, Attribute, Block, Expr, ExprIf, ExprMacro, ExprMatch, ImplItemFn, ItemFn, ItemImpl,
    ItemMod, ItemTrait, LitStr, Meta, Pat, Signature, Stmt, Token, TraitItemFn,
};

use crate::auto::{
    canonical_fn_name, cfg_allows_target_os, has_syntropy_skip, impl_scope_name,
    should_auto_instrument_fn, syntropy_attr_kind,
};
use crate::hash::{
    compute_scoped_probe_id, fnv1a64, format_probe_id, mix_hashes, normalize_path,
    parse_date_utc_unix, parse_ttl_secs,
};
use crate::model::{ProbeKind, ProbeSpec};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrackArgs {
    pub fn_only: bool,
    pub explicit_id: Option<String>,
    pub scope: Option<String>,
}

impl Parse for TrackArgs {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut fn_only = false;
        let mut explicit_id = None;
        let mut scope = None;
        while !input.is_empty() {
            let ident: syn::Ident = input.parse()?;
            match ident.to_string().as_str() {
                "fn_only" => fn_only = true,
                "id" => {
                    let _eq: Token![=] = input.parse()?;
                    let lit: LitStr = input.parse()?;
                    if lit.value().trim().is_empty() {
                        return Err(syn::Error::new(lit.span(), "`id` cannot be empty"));
                    }
                    explicit_id = Some(lit.value());
                }
                "scope" => {
                    let _eq: Token![=] = input.parse()?;
                    let lit: LitStr = input.parse()?;
                    if !lit.value().trim().is_empty() {
                        scope = Some(lit.value());
                    }
                }
                other => {
                    return Err(syn::Error::new(
                        ident.span(),
                        format!(
                            "unknown track option `{other}` (supported: `fn_only`, `id = \"...\"`, `scope = \"...\"`)"
                        ),
                    ));
                }
            }
            if input.peek(Token![,]) {
                let _comma: Token![,] = input.parse()?;
            }
        }
        Ok(Self {
            fn_only,
            explicit_id,
            scope,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardrailArgs {
    pub reason: String,
    pub explicit_id: Option<String>,
}

impl Parse for GuardrailArgs {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        if input.is_empty() {
            return Err(syn::Error::new(
                input.span(),
                "guardrail requires `reason = \"...\"`",
            ));
        }
        if input.peek(LitStr) {
            let lit: LitStr = input.parse()?;
            return Ok(Self {
                reason: lit.value(),
                explicit_id: None,
            });
        }
        let mut reason = None;
        let mut explicit_id = None;
        while !input.is_empty() {
            let key: syn::Ident = input.parse()?;
            let _eq: Token![=] = input.parse()?;
            let val: LitStr = input.parse()?;
            match key.to_string().as_str() {
                "reason" => reason = Some(val.value()),
                "id" => {
                    if val.value().trim().is_empty() {
                        return Err(syn::Error::new(val.span(), "`id` cannot be empty"));
                    }
                    explicit_id = Some(val.value());
                }
                other => {
                    return Err(syn::Error::new(
                        key.span(),
                        format!("unknown guardrail option `{other}`"),
                    ));
                }
            }
            if input.peek(Token![,]) {
                let _comma: Token![,] = input.parse()?;
            }
        }
        let reason = reason.ok_or_else(|| {
            syn::Error::new(input.span(), "guardrail requires `reason = \"...\"`")
        })?;
        Ok(Self {
            reason,
            explicit_id,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HypothesisArgs {
    pub since: String,
    pub ttl: String,
    pub reason: Option<String>,
    pub owner: Option<String>,
    pub explicit_id: Option<String>,
}

impl Parse for HypothesisArgs {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut since = None;
        let mut ttl = None;
        let mut reason = None;
        let mut owner = None;
        let mut explicit_id = None;
        while !input.is_empty() {
            let key: syn::Ident = input.parse()?;
            let _eq: Token![=] = input.parse()?;
            let val: LitStr = input.parse()?;
            match key.to_string().as_str() {
                "since" => since = Some(val.value()),
                "ttl" => ttl = Some(val.value()),
                "reason" => reason = Some(val.value()),
                "owner" => owner = Some(val.value()),
                "id" => {
                    if val.value().trim().is_empty() {
                        return Err(syn::Error::new(val.span(), "`id` cannot be empty"));
                    }
                    explicit_id = Some(val.value());
                }
                other => {
                    return Err(syn::Error::new(
                        key.span(),
                        format!("unknown hypothesis parameter `{other}`"),
                    ));
                }
            }
            if input.peek(Token![,]) {
                let _comma: Token![,] = input.parse()?;
            }
        }
        let since = since.ok_or_else(|| {
            syn::Error::new(input.span(), "hypothesis requires `since = \"YYYY-MM-DD\"`")
        })?;
        let ttl = ttl
            .ok_or_else(|| syn::Error::new(input.span(), "hypothesis requires `ttl = \"30d\"`"))?;
        parse_date_utc_unix(&since).map_err(|e| syn::Error::new(input.span(), e))?;
        parse_ttl_secs(&ttl).map_err(|e| syn::Error::new(input.span(), e))?;
        Ok(Self {
            since,
            ttl,
            reason,
            owner,
            explicit_id,
        })
    }
}

#[derive(Debug, Clone)]
pub struct GuardrailBlockInput {
    pub reason: String,
    pub explicit_id: Option<String>,
    pub body: Expr,
}

impl Parse for GuardrailBlockInput {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut reason = None;
        let mut explicit_id = None;
        if input.peek(LitStr) {
            let lit: LitStr = input.parse()?;
            reason = Some(lit.value());
            let _comma: Token![,] = input.parse()?;
        } else {
            while input.peek(syn::Ident) && input.peek2(Token![=]) {
                let key: syn::Ident = input.parse()?;
                let _eq: Token![=] = input.parse()?;
                let val: LitStr = input.parse()?;
                match key.to_string().as_str() {
                    "reason" => reason = Some(val.value()),
                    "id" => {
                        if val.value().trim().is_empty() {
                            return Err(syn::Error::new(val.span(), "`id` cannot be empty"));
                        }
                        explicit_id = Some(val.value());
                    }
                    other => {
                        return Err(syn::Error::new(
                            key.span(),
                            format!("unknown guardrail_block option `{other}`"),
                        ));
                    }
                }
                let _comma: Token![,] = input.parse()?;
            }
        }
        let body: Expr = input.parse()?;
        let reason = reason
            .ok_or_else(|| syn::Error::new(input.span(), "guardrail_block! requires reason"))?;
        Ok(Self {
            reason,
            explicit_id,
            body,
        })
    }
}

#[derive(Debug, Clone)]
pub struct HypothesisBlockInput {
    pub args: HypothesisArgs,
    pub body: Expr,
}

impl Parse for HypothesisBlockInput {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut since = None;
        let mut ttl = None;
        let mut reason = None;
        let mut owner = None;
        let mut explicit_id = None;
        while input.peek(syn::Ident) && input.peek2(Token![=]) {
            let key: syn::Ident = input.parse()?;
            let _eq: Token![=] = input.parse()?;
            let val: LitStr = input.parse()?;
            match key.to_string().as_str() {
                "since" => since = Some(val.value()),
                "ttl" => ttl = Some(val.value()),
                "reason" => reason = Some(val.value()),
                "owner" => owner = Some(val.value()),
                "id" => {
                    if val.value().trim().is_empty() {
                        return Err(syn::Error::new(val.span(), "`id` cannot be empty"));
                    }
                    explicit_id = Some(val.value());
                }
                other => {
                    return Err(syn::Error::new(
                        key.span(),
                        format!("unknown hypothesis_block parameter `{other}`"),
                    ));
                }
            }
            let _comma: Token![,] = input.parse()?;
        }
        let body: Expr = input.parse()?;
        let since = since
            .ok_or_else(|| syn::Error::new(input.span(), "hypothesis_block! requires `since`"))?;
        let ttl =
            ttl.ok_or_else(|| syn::Error::new(input.span(), "hypothesis_block! requires `ttl`"))?;
        parse_date_utc_unix(&since).map_err(|e| syn::Error::new(input.span(), e))?;
        parse_ttl_secs(&ttl).map_err(|e| syn::Error::new(input.span(), e))?;
        Ok(Self {
            args: HypothesisArgs {
                since,
                ttl,
                reason,
                owner,
                explicit_id,
            },
            body,
        })
    }
}

pub fn canonical_token_hash<T: ToTokens>(node: &T) -> u64 {
    let raw = node.to_token_stream().to_string();
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    fnv1a64(compact.as_bytes())
}

fn summarize_tokens<T: ToTokens>(node: &T, max_chars: usize) -> String {
    let raw = node.to_token_stream().to_string();
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        collapsed
    } else {
        let mut s: String = collapsed
            .chars()
            .take(max_chars.saturating_sub(1))
            .collect();
        s.push('…');
        s
    }
}

pub fn fn_sig_hash(sig: &Signature) -> u64 {
    canonical_token_hash(sig)
}

pub fn guardrail_block_branch_path(reason: &str) -> String {
    format!("guardrail:{reason}")
}

pub fn hypothesis_block_branch_path(args: &HypothesisArgs) -> String {
    match &args.reason {
        Some(r) => format!("hypothesis:{}:{}:{r}", args.since, args.ttl),
        None => format!("hypothesis:{}:{}", args.since, args.ttl),
    }
}

fn is_syntropy_macro_path(path: &syn::Path) -> Option<&'static str> {
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    match segs.as_slice() {
        [a] if a == "guardrail_block" => Some("guardrail"),
        [a, b] if a == "syntropy" && b == "guardrail_block" => Some("guardrail"),
        [a] if a == "hypothesis_block" => Some("hypothesis"),
        [a, b] if a == "syntropy" && b == "hypothesis_block" => Some("hypothesis"),
        _ => None,
    }
}

fn expr_is_syntropy_block_macro(expr: &Expr) -> bool {
    match expr {
        Expr::Macro(ExprMacro { mac, .. }) => is_syntropy_macro_path(&mac.path).is_some(),
        Expr::Block(b) => block_is_syntropy_block_macro_only(&b.block),
        _ => false,
    }
}

pub fn block_is_syntropy_block_macro_only(block: &Block) -> bool {
    if block.stmts.len() != 1 {
        return false;
    }
    match &block.stmts[0] {
        Stmt::Expr(expr, _) => expr_is_syntropy_block_macro(expr),
        Stmt::Macro(stmt_mac) => is_syntropy_macro_path(&stmt_mac.mac.path).is_some(),
        _ => false,
    }
}

pub fn flatten_top_or_pats(pat: &Pat) -> Vec<Pat> {
    let mut out = Vec::new();
    flatten_or_inner(pat, &mut out);
    out
}

fn flatten_or_inner(pat: &Pat, out: &mut Vec<Pat>) {
    match pat {
        Pat::Paren(p) => flatten_or_inner(&p.pat, out),
        Pat::Or(or) => {
            for case in &or.cases {
                flatten_or_inner(case, out);
            }
        }
        other => out.push(other.clone()),
    }
}

#[derive(Debug, Clone)]
pub struct BranchProbePlan {
    pub branch_path: String,
    pub semantic_hash: u64,
    pub label: String,
    pub line: Option<usize>,
}

pub fn collect_branch_plans(block: &Block) -> Vec<BranchProbePlan> {
    collect_branch_plans_with_target_os(block, None)
}

pub fn collect_branch_plans_with_target_os(
    block: &Block,
    target_os: Option<&str>,
) -> Vec<BranchProbePlan> {
    let mut state = BranchState::default();
    let mut out = Vec::new();
    collect_in_block(block, target_os, &mut state, &mut out);
    out
}

pub fn instrument_branches<F>(block: &mut Block, make_stmt: &mut F)
where
    F: FnMut(&str, u64) -> Stmt,
{
    let mut state = BranchState::default();
    instrument_in_block(block, &mut state, make_stmt);
}

#[derive(Default)]
struct BranchState {
    dup_counts: HashMap<(&'static str, u64), usize>,
}

impl BranchState {
    fn alloc_if(&mut self, role: &'static str, cond: &Expr) -> (String, u64, String) {
        let cond_hash = canonical_token_hash(cond);
        let dup = self.next_dup(role, cond_hash);
        let branch_path = if dup == 0 {
            format!("if:{cond_hash:016x}:{role}")
        } else {
            format!("if:{cond_hash:016x}:{role}#{dup}")
        };
        let label = format!("if {} [{role}]", summarize_tokens(cond, 48));
        (branch_path, cond_hash, label)
    }

    fn alloc_match_pat(
        &mut self,
        scrutinee: &Expr,
        pat: &Pat,
        guard: Option<&Expr>,
    ) -> (String, u64, String) {
        let s_hash = canonical_token_hash(scrutinee);
        let p_hash = canonical_token_hash(pat);
        let g_hash = guard.map(canonical_token_hash).unwrap_or(0);
        let key_hash = mix_hashes(s_hash, p_hash, g_hash);
        let dup = self.next_dup("match", key_hash);
        let branch_path = if dup == 0 {
            format!("match:{key_hash:016x}")
        } else {
            format!("match:{key_hash:016x}#{dup}")
        };
        let guard_suffix = guard
            .map(|g| format!(" if {}", summarize_tokens(g, 24)))
            .unwrap_or_default();
        let label = format!(
            "match {} => {}{}",
            summarize_tokens(scrutinee, 24),
            summarize_tokens(pat, 36),
            guard_suffix
        );
        (branch_path, key_hash, label)
    }

    fn alloc_let_else(&mut self, pat: &Pat, init: &Expr) -> (String, u64, String) {
        let p_hash = canonical_token_hash(pat);
        let i_hash = canonical_token_hash(init);
        let key_hash = mix_hashes(p_hash, i_hash, 0);
        let dup = self.next_dup("let_else", key_hash);
        let branch_path = if dup == 0 {
            format!("let_else:{key_hash:016x}")
        } else {
            format!("let_else:{key_hash:016x}#{dup}")
        };
        let label = format!(
            "let {} = {} else",
            summarize_tokens(pat, 24),
            summarize_tokens(init, 32)
        );
        (branch_path, key_hash, label)
    }

    fn next_dup(&mut self, tag: &'static str, hash: u64) -> usize {
        let entry = self.dup_counts.entry((tag, hash)).or_insert(0);
        let current = *entry;
        *entry += 1;
        current
    }
}

fn collect_in_block(
    block: &Block,
    target_os: Option<&str>,
    state: &mut BranchState,
    out: &mut Vec<BranchProbePlan>,
) {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if !cfg_allows_target_os(&local.attrs, target_os) {
                    continue;
                }
                if let Some(init) = &local.init {
                    collect_in_expr(&init.expr, target_os, state, out);
                    if let Some((_, diverge)) = &init.diverge {
                        if !expr_is_syntropy_block_macro(diverge) {
                            let (branch_path, semantic_hash, label) =
                                state.alloc_let_else(&local.pat, &init.expr);
                            out.push(BranchProbePlan {
                                branch_path,
                                semantic_hash,
                                label,
                                line: Some(diverge.span().start().line),
                            });
                        }
                        collect_in_expr(diverge, target_os, state, out);
                    }
                }
            }
            Stmt::Expr(expr, _) => collect_in_expr(expr, target_os, state, out),
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
}

fn collect_in_expr(
    expr: &Expr,
    target_os: Option<&str>,
    state: &mut BranchState,
    out: &mut Vec<BranchProbePlan>,
) {
    match expr {
        Expr::If(expr_if) => {
            if cfg_allows_target_os(&expr_if.attrs, target_os) {
                collect_in_if(expr_if, target_os, state, out);
            }
        }
        Expr::Match(expr_match) => {
            if cfg_allows_target_os(&expr_match.attrs, target_os) {
                collect_in_match(expr_match, target_os, state, out);
            }
        }
        Expr::Block(b) => {
            if cfg_allows_target_os(&b.attrs, target_os) {
                collect_in_block(&b.block, target_os, state, out);
            }
        }
        Expr::Loop(l) => {
            if cfg_allows_target_os(&l.attrs, target_os) {
                collect_in_block(&l.body, target_os, state, out);
            }
        }
        Expr::While(w) => {
            if cfg_allows_target_os(&w.attrs, target_os) {
                collect_in_expr(&w.cond, target_os, state, out);
                collect_in_block(&w.body, target_os, state, out);
            }
        }
        Expr::ForLoop(f) => {
            if cfg_allows_target_os(&f.attrs, target_os) {
                collect_in_expr(&f.expr, target_os, state, out);
                collect_in_block(&f.body, target_os, state, out);
            }
        }
        Expr::Async(a) => {
            if cfg_allows_target_os(&a.attrs, target_os) {
                collect_in_block(&a.block, target_os, state, out);
            }
        }
        Expr::Unsafe(u) => {
            if cfg_allows_target_os(&u.attrs, target_os) {
                collect_in_block(&u.block, target_os, state, out);
            }
        }
        Expr::Return(r) => {
            if cfg_allows_target_os(&r.attrs, target_os) {
                if let Some(e) = &r.expr {
                    collect_in_expr(e, target_os, state, out);
                }
            }
        }
        Expr::Assign(a) => {
            if cfg_allows_target_os(&a.attrs, target_os) {
                collect_in_expr(&a.right, target_os, state, out);
            }
        }
        Expr::Let(l) => {
            if cfg_allows_target_os(&l.attrs, target_os) {
                collect_in_expr(&l.expr, target_os, state, out);
            }
        }
        _ => {}
    }
}

fn collect_in_if(
    expr_if: &ExprIf,
    target_os: Option<&str>,
    state: &mut BranchState,
    out: &mut Vec<BranchProbePlan>,
) {
    if !block_is_syntropy_block_macro_only(&expr_if.then_branch) {
        let (branch_path, semantic_hash, label) = state.alloc_if("then", &expr_if.cond);
        out.push(BranchProbePlan {
            branch_path,
            semantic_hash,
            label,
            line: Some(expr_if.then_branch.span().start().line),
        });
    }
    collect_in_block(&expr_if.then_branch, target_os, state, out);

    match &expr_if.else_branch {
        Some((_, else_expr)) => match else_expr.as_ref() {
            Expr::If(nested_if) => collect_in_if(nested_if, target_os, state, out),
            Expr::Block(else_block) => {
                if !block_is_syntropy_block_macro_only(&else_block.block) {
                    let (branch_path, semantic_hash, label) = state.alloc_if("else", &expr_if.cond);
                    out.push(BranchProbePlan {
                        branch_path,
                        semantic_hash,
                        label,
                        line: Some(else_block.span().start().line),
                    });
                }
                collect_in_block(&else_block.block, target_os, state, out);
            }
            other => {
                if !expr_is_syntropy_block_macro(other) {
                    let (branch_path, semantic_hash, label) = state.alloc_if("else", &expr_if.cond);
                    out.push(BranchProbePlan {
                        branch_path,
                        semantic_hash,
                        label,
                        line: Some(other.span().start().line),
                    });
                }
                collect_in_expr(other, target_os, state, out);
            }
        },
        None => {
            let (branch_path, semantic_hash, label) =
                state.alloc_if("implicit_else", &expr_if.cond);
            out.push(BranchProbePlan {
                branch_path,
                semantic_hash,
                label,
                line: Some(expr_if.if_token.span().start().line),
            });
        }
    }
}

fn collect_in_match(
    expr_match: &ExprMatch,
    target_os: Option<&str>,
    state: &mut BranchState,
    out: &mut Vec<BranchProbePlan>,
) {
    collect_in_expr(&expr_match.expr, target_os, state, out);
    for arm in &expr_match.arms {
        if !cfg_allows_target_os(&arm.attrs, target_os) {
            continue;
        }
        if !expr_is_syntropy_block_macro(&arm.body) {
            let guard_expr = arm.guard.as_ref().map(|(_, g)| g.as_ref());
            for case_pat in flatten_top_or_pats(&arm.pat) {
                let (branch_path, semantic_hash, label) =
                    state.alloc_match_pat(&expr_match.expr, &case_pat, guard_expr);
                out.push(BranchProbePlan {
                    branch_path,
                    semantic_hash,
                    label,
                    line: Some(arm.pat.span().start().line),
                });
            }
        }
        collect_in_expr(&arm.body, target_os, state, out);
    }
}

fn instrument_in_block<F>(block: &mut Block, state: &mut BranchState, make_stmt: &mut F)
where
    F: FnMut(&str, u64) -> Stmt,
{
    for stmt in &mut block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &mut local.init {
                    instrument_in_expr(&mut init.expr, state, make_stmt);
                    if let Some((_, diverge)) = &mut init.diverge {
                        let skip_diverge = expr_is_syntropy_block_macro(diverge);
                        let plan = if !skip_diverge {
                            Some(state.alloc_let_else(&local.pat, &init.expr))
                        } else {
                            None
                        };
                        instrument_in_expr(diverge, state, make_stmt);
                        if let Some((branch_path, semantic_hash, _)) = plan {
                            let probe_stmt = make_stmt(&branch_path, semantic_hash);
                            prepend_stmt_to_expr(diverge, probe_stmt);
                        }
                    }
                }
            }
            Stmt::Expr(expr, _) => instrument_in_expr(expr, state, make_stmt),
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
}

fn instrument_in_expr<F>(expr: &mut Expr, state: &mut BranchState, make_stmt: &mut F)
where
    F: FnMut(&str, u64) -> Stmt,
{
    match expr {
        Expr::If(expr_if) => instrument_in_if(expr_if, state, make_stmt),
        Expr::Match(expr_match) => instrument_in_match(expr_match, state, make_stmt),
        Expr::Block(b) => instrument_in_block(&mut b.block, state, make_stmt),
        Expr::Loop(l) => instrument_in_block(&mut l.body, state, make_stmt),
        Expr::While(w) => {
            instrument_in_expr(&mut w.cond, state, make_stmt);
            instrument_in_block(&mut w.body, state, make_stmt);
        }
        Expr::ForLoop(f) => {
            instrument_in_expr(&mut f.expr, state, make_stmt);
            instrument_in_block(&mut f.body, state, make_stmt);
        }
        Expr::Async(a) => instrument_in_block(&mut a.block, state, make_stmt),
        Expr::Unsafe(u) => instrument_in_block(&mut u.block, state, make_stmt),
        Expr::Return(r) => {
            if let Some(e) = &mut r.expr {
                instrument_in_expr(e, state, make_stmt);
            }
        }
        Expr::Assign(a) => instrument_in_expr(&mut a.right, state, make_stmt),
        Expr::Let(l) => instrument_in_expr(&mut l.expr, state, make_stmt),
        _ => {}
    }
}

fn prepend_stmt_to_expr(expr: &mut Expr, probe_stmt: Stmt) {
    match expr {
        Expr::Block(b) => {
            b.block.stmts.insert(0, probe_stmt);
        }
        other => {
            let orig = other.clone();
            *other = syn::parse_quote!({
                #probe_stmt
                #orig
            });
        }
    }
}

fn instrument_in_if<F>(expr_if: &mut ExprIf, state: &mut BranchState, make_stmt: &mut F)
where
    F: FnMut(&str, u64) -> Stmt,
{
    let then_plan = if !block_is_syntropy_block_macro_only(&expr_if.then_branch) {
        Some(state.alloc_if("then", &expr_if.cond))
    } else {
        None
    };
    instrument_in_block(&mut expr_if.then_branch, state, make_stmt);
    if let Some((branch_path, semantic_hash, _)) = then_plan {
        let probe_stmt = make_stmt(&branch_path, semantic_hash);
        expr_if.then_branch.stmts.insert(0, probe_stmt);
    }

    match &mut expr_if.else_branch {
        Some((_, else_expr)) => match else_expr.as_mut() {
            Expr::If(nested_if) => instrument_in_if(nested_if, state, make_stmt),
            Expr::Block(else_block) => {
                let else_plan = if !block_is_syntropy_block_macro_only(&else_block.block) {
                    Some(state.alloc_if("else", &expr_if.cond))
                } else {
                    None
                };
                instrument_in_block(&mut else_block.block, state, make_stmt);
                if let Some((branch_path, semantic_hash, _)) = else_plan {
                    let probe_stmt = make_stmt(&branch_path, semantic_hash);
                    else_block.block.stmts.insert(0, probe_stmt);
                }
            }
            other => {
                let else_plan = if !expr_is_syntropy_block_macro(other) {
                    Some(state.alloc_if("else", &expr_if.cond))
                } else {
                    None
                };
                instrument_in_expr(other, state, make_stmt);
                if let Some((branch_path, semantic_hash, _)) = else_plan {
                    let probe_stmt = make_stmt(&branch_path, semantic_hash);
                    prepend_stmt_to_expr(other, probe_stmt);
                }
            }
        },
        None => {
            let (branch_path, semantic_hash, _) = state.alloc_if("implicit_else", &expr_if.cond);
            let probe_stmt = make_stmt(&branch_path, semantic_hash);
            let else_block: Expr = syn::parse_quote!({
                #probe_stmt
            });
            expr_if.else_branch =
                Some((Token![else](expr_if.if_token.span()), Box::new(else_block)));
        }
    }
}

fn instrument_in_match<F>(expr_match: &mut ExprMatch, state: &mut BranchState, make_stmt: &mut F)
where
    F: FnMut(&str, u64) -> Stmt,
{
    instrument_in_expr(&mut expr_match.expr, state, make_stmt);
    let scrutinee = (*expr_match.expr).clone();

    let orig_arms = std::mem::take(&mut expr_match.arms);
    let mut new_arms: Vec<Arm> = Vec::with_capacity(orig_arms.len());

    for mut arm in orig_arms {
        let skip_arm = expr_is_syntropy_block_macro(&arm.body);
        if skip_arm {
            instrument_in_expr(&mut arm.body, state, make_stmt);
            new_arms.push(arm);
            continue;
        }

        let guard_expr = arm.guard.as_ref().map(|(_, g)| g.as_ref());
        let cases = flatten_top_or_pats(&arm.pat);
        let plans: Vec<(Pat, String, u64)> = cases
            .into_iter()
            .map(|case_pat| {
                let (branch_path, semantic_hash, _) =
                    state.alloc_match_pat(&scrutinee, &case_pat, guard_expr);
                (case_pat, branch_path, semantic_hash)
            })
            .collect();

        instrument_in_expr(&mut arm.body, state, make_stmt);

        if plans.len() == 1 {
            let (_, branch_path, semantic_hash) = &plans[0];
            let probe_stmt = make_stmt(branch_path, *semantic_hash);
            prepend_stmt_to_expr(&mut arm.body, probe_stmt);
            new_arms.push(arm);
        } else {
            for (case_pat, branch_path, semantic_hash) in plans {
                let mut cloned_body = (*arm.body).clone();
                let probe_stmt = make_stmt(&branch_path, semantic_hash);
                prepend_stmt_to_expr(&mut cloned_body, probe_stmt);
                new_arms.push(Arm {
                    attrs: arm.attrs.clone(),
                    pat: case_pat,
                    guard: arm.guard.clone(),
                    fat_arrow_token: arm.fat_arrow_token,
                    body: Box::new(cloned_body),
                    comma: arm.comma,
                });
            }
        }
    }

    expr_match.arms = new_arms;
}

pub fn scan_file_source(rel_path: &str, source: &str) -> Result<Vec<ProbeSpec>, String> {
    scan_file_source_with_target_os(rel_path, source, None)
}

pub fn scan_file_source_with_target_os(
    rel_path: &str,
    source: &str,
    target_os: Option<&str>,
) -> Result<Vec<ProbeSpec>, String> {
    let file_ast =
        syn::parse_file(source).map_err(|e| format!("failed to parse `{rel_path}`: {e}"))?;
    let mut visitor = FileScanner {
        rel_path: normalize_path(rel_path),
        target_os: target_os.map(ToString::to_string),
        current_fn: None,
        scope_stack: Vec::new(),
        container_track: None,
        probes: Vec::new(),
        errors: Vec::new(),
    };
    visitor.visit_file(&file_ast);
    if let Some(err) = visitor.errors.into_iter().next() {
        return Err(err);
    }
    Ok(visitor.probes)
}

struct FileScanner {
    rel_path: String,
    target_os: Option<String>,
    current_fn: Option<String>,
    scope_stack: Vec<String>,
    container_track: Option<TrackArgs>,
    probes: Vec<ProbeSpec>,
    errors: Vec<String>,
}

impl FileScanner {
    fn current_scope(&self) -> Option<String> {
        if self.scope_stack.is_empty() {
            None
        } else {
            Some(self.scope_stack.join("::"))
        }
    }

    fn parse_track_attr(&mut self, attr: &Attribute, label: &str) -> Option<TrackArgs> {
        match &attr.meta {
            Meta::Path(_) => Some(TrackArgs::default()),
            Meta::List(list) => match syn::parse2::<TrackArgs>(list.tokens.clone()) {
                Ok(a) => Some(a),
                Err(e) => {
                    self.errors
                        .push(format!("{}:{}: {e}", self.rel_path, label));
                    None
                }
            },
            Meta::NameValue(_) => {
                self.errors.push(format!(
                    "{}:{}: invalid #[track] syntax",
                    self.rel_path, label
                ));
                None
            }
        }
    }

    fn emit_track_probes(&mut self, args: &TrackArgs, sig: &Signature, block: &Block) {
        let ident = sig.ident.to_string();
        let fn_name = canonical_fn_name(args.scope.as_deref(), &ident);
        let sig_hash = fn_sig_hash(sig);
        let line = Some(sig.ident.span().start().line);
        let explicit = args.explicit_id.as_deref();

        let entry_id = compute_scoped_probe_id(explicit, &self.rel_path, &fn_name, "fn_entry", 0);
        self.probes.push(ProbeSpec {
            probe_id: entry_id,
            probe_hex: format_probe_id(entry_id),
            kind: ProbeKind::FnEntry,
            file: self.rel_path.clone(),
            fn_name: fn_name.clone(),
            branch_path: "fn_entry".to_string(),
            explicit_id: args.explicit_id.clone(),
            label: Some(format!("fn {fn_name}")),
            ast_hash: sig_hash,
            line,
            reason: None,
            since: None,
            ttl: None,
            owner: None,
        });

        if !args.fn_only {
            for bp in collect_branch_plans_with_target_os(block, self.target_os.as_deref()) {
                let id = compute_scoped_probe_id(
                    explicit,
                    &self.rel_path,
                    &fn_name,
                    &bp.branch_path,
                    bp.semantic_hash,
                );
                self.probes.push(ProbeSpec {
                    probe_id: id,
                    probe_hex: format_probe_id(id),
                    kind: ProbeKind::Branch,
                    file: self.rel_path.clone(),
                    fn_name: fn_name.clone(),
                    branch_path: bp.branch_path,
                    explicit_id: args.explicit_id.clone(),
                    label: Some(bp.label),
                    ast_hash: bp.semantic_hash,
                    line: bp.line,
                    reason: None,
                    since: None,
                    ttl: None,
                    owner: None,
                });
            }
        }
    }

    fn inspect_fn(&mut self, attrs: &[Attribute], sig: &Signature, block: &Block) {
        let fn_name = sig.ident.to_string();
        let sig_hash = fn_sig_hash(sig);
        let line = Some(sig.ident.span().start().line);

        let mut had_explicit_syntropy_attr = false;
        for attr in attrs {
            let Some(kind_name) = syntropy_attr_kind(attr.path()) else {
                continue;
            };
            had_explicit_syntropy_attr = true;
            match kind_name {
                "track" => {
                    let Some(args) = self.parse_track_attr(attr, &fn_name) else {
                        return;
                    };
                    self.emit_track_probes(&args, sig, block);
                }
                "guardrail" => {
                    let args = match &attr.meta {
                        Meta::List(list) => match syn::parse2::<GuardrailArgs>(list.tokens.clone())
                        {
                            Ok(a) => a,
                            Err(e) => {
                                self.errors
                                    .push(format!("{}:{}: {e}", self.rel_path, fn_name));
                                return;
                            }
                        },
                        _ => {
                            self.errors.push(format!(
                                "{}:{}: #[guardrail] requires reason",
                                self.rel_path, fn_name
                            ));
                            return;
                        }
                    };
                    let id = compute_scoped_probe_id(
                        args.explicit_id.as_deref(),
                        &self.rel_path,
                        &fn_name,
                        "guardrail",
                        0,
                    );
                    self.probes.push(ProbeSpec {
                        probe_id: id,
                        probe_hex: format_probe_id(id),
                        kind: ProbeKind::Guardrail,
                        file: self.rel_path.clone(),
                        fn_name: fn_name.clone(),
                        branch_path: "guardrail".to_string(),
                        explicit_id: args.explicit_id,
                        label: Some(format!("guardrail fn {fn_name}")),
                        ast_hash: sig_hash,
                        line,
                        reason: Some(args.reason),
                        since: None,
                        ttl: None,
                        owner: None,
                    });
                }
                "hypothesis" => {
                    let args = match &attr.meta {
                        Meta::List(list) => {
                            match syn::parse2::<HypothesisArgs>(list.tokens.clone()) {
                                Ok(a) => a,
                                Err(e) => {
                                    self.errors
                                        .push(format!("{}:{}: {e}", self.rel_path, fn_name));
                                    return;
                                }
                            }
                        }
                        _ => {
                            self.errors.push(format!(
                                "{}:{}: #[hypothesis] requires since & ttl",
                                self.rel_path, fn_name
                            ));
                            return;
                        }
                    };
                    let id = compute_scoped_probe_id(
                        args.explicit_id.as_deref(),
                        &self.rel_path,
                        &fn_name,
                        "hypothesis",
                        0,
                    );
                    self.probes.push(ProbeSpec {
                        probe_id: id,
                        probe_hex: format_probe_id(id),
                        kind: ProbeKind::Hypothesis,
                        file: self.rel_path.clone(),
                        fn_name: fn_name.clone(),
                        branch_path: "hypothesis".to_string(),
                        explicit_id: args.explicit_id,
                        label: Some(format!("hypothesis fn {fn_name}")),
                        ast_hash: sig_hash,
                        line,
                        reason: args.reason,
                        since: Some(args.since),
                        ttl: Some(args.ttl),
                        owner: args.owner,
                    });
                }
                "skip" => {}
                _ => {}
            }
        }

        if !had_explicit_syntropy_attr {
            if let Some(container_args) = self.container_track.clone() {
                if should_auto_instrument_fn(attrs, sig, self.target_os.as_deref()) {
                    let scoped_args = TrackArgs {
                        fn_only: container_args.fn_only,
                        explicit_id: None,
                        scope: self.current_scope(),
                    };
                    self.emit_track_probes(&scoped_args, sig, block);
                }
            }
        }
    }

    fn inspect_macro(&mut self, mac: &syn::Macro) {
        let Some(kind_name) = is_syntropy_macro_path(&mac.path) else {
            return;
        };
        let line = Some(mac.path.span().start().line);
        let display_fn = self
            .current_fn
            .clone()
            .unwrap_or_else(|| "<block>".to_string());

        match kind_name {
            "guardrail" => match syn::parse2::<GuardrailBlockInput>(mac.tokens.clone()) {
                Ok(parsed) => {
                    let branch_path = guardrail_block_branch_path(&parsed.reason);
                    let id = compute_scoped_probe_id(
                        parsed.explicit_id.as_deref(),
                        &self.rel_path,
                        "",
                        &branch_path,
                        0,
                    );
                    self.probes.push(ProbeSpec {
                        probe_id: id,
                        probe_hex: format_probe_id(id),
                        kind: ProbeKind::Guardrail,
                        file: self.rel_path.clone(),
                        fn_name: display_fn,
                        branch_path: branch_path.clone(),
                        explicit_id: parsed.explicit_id,
                        label: Some(branch_path),
                        ast_hash: canonical_token_hash(&parsed.body),
                        line,
                        reason: Some(parsed.reason),
                        since: None,
                        ttl: None,
                        owner: None,
                    });
                }
                Err(e) => self
                    .errors
                    .push(format!("{}: guardrail_block!: {e}", self.rel_path)),
            },
            "hypothesis" => match syn::parse2::<HypothesisBlockInput>(mac.tokens.clone()) {
                Ok(parsed) => {
                    let branch_path = hypothesis_block_branch_path(&parsed.args);
                    let id = compute_scoped_probe_id(
                        parsed.args.explicit_id.as_deref(),
                        &self.rel_path,
                        "",
                        &branch_path,
                        0,
                    );
                    self.probes.push(ProbeSpec {
                        probe_id: id,
                        probe_hex: format_probe_id(id),
                        kind: ProbeKind::Hypothesis,
                        file: self.rel_path.clone(),
                        fn_name: display_fn,
                        branch_path: branch_path.clone(),
                        explicit_id: parsed.args.explicit_id,
                        label: Some(branch_path),
                        ast_hash: canonical_token_hash(&parsed.body),
                        line,
                        reason: parsed.args.reason,
                        since: Some(parsed.args.since),
                        ttl: Some(parsed.args.ttl),
                        owner: parsed.args.owner,
                    });
                }
                Err(e) => self
                    .errors
                    .push(format!("{}: hypothesis_block!: {e}", self.rel_path)),
            },
            _ => {}
        }
    }
}

impl<'ast> Visit<'ast> for FileScanner {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if !cfg_allows_target_os(&node.attrs, self.target_os.as_deref()) {
            return;
        }
        let skipped = has_syntropy_skip(&node.attrs);
        let prev_track = self.container_track.clone();
        if skipped {
            self.container_track = None;
        } else if let Some(attr) = node
            .attrs
            .iter()
            .find(|a| syntropy_attr_kind(a.path()) == Some("track"))
        {
            if let Some(args) = self.parse_track_attr(attr, &node.ident.to_string()) {
                self.container_track = Some(args);
            }
        }
        self.scope_stack.push(node.ident.to_string());
        syn::visit::visit_item_mod(self, node);
        self.scope_stack.pop();
        self.container_track = prev_track;
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if !cfg_allows_target_os(&node.attrs, self.target_os.as_deref()) {
            return;
        }
        let skipped = has_syntropy_skip(&node.attrs);
        let prev_track = self.container_track.clone();
        let impl_name = impl_scope_name(node);
        if skipped {
            self.container_track = None;
        } else if let Some(attr) = node
            .attrs
            .iter()
            .find(|a| syntropy_attr_kind(a.path()) == Some("track"))
        {
            if let Some(args) = self.parse_track_attr(attr, &impl_name) {
                self.container_track = Some(args);
            }
        }
        self.scope_stack.push(impl_name);
        syn::visit::visit_item_impl(self, node);
        self.scope_stack.pop();
        self.container_track = prev_track;
    }

    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        if !cfg_allows_target_os(&node.attrs, self.target_os.as_deref()) {
            return;
        }
        let prev_track = self.container_track.clone();
        if has_syntropy_skip(&node.attrs) {
            self.container_track = None;
        }
        self.scope_stack.push(node.ident.to_string());
        syn::visit::visit_item_trait(self, node);
        self.scope_stack.pop();
        self.container_track = prev_track;
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if !cfg_allows_target_os(&node.attrs, self.target_os.as_deref()) {
            return;
        }
        self.inspect_fn(&node.attrs, &node.sig, &node.block);
        let prev = self.current_fn.replace(node.sig.ident.to_string());
        let prev_track = self.container_track.take();
        syn::visit::visit_item_fn(self, node);
        self.container_track = prev_track;
        self.current_fn = prev;
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        if !cfg_allows_target_os(&node.attrs, self.target_os.as_deref()) {
            return;
        }
        self.inspect_fn(&node.attrs, &node.sig, &node.block);
        let prev = self.current_fn.replace(node.sig.ident.to_string());
        let prev_track = self.container_track.take();
        syn::visit::visit_impl_item_fn(self, node);
        self.container_track = prev_track;
        self.current_fn = prev;
    }

    fn visit_trait_item_fn(&mut self, node: &'ast TraitItemFn) {
        if !cfg_allows_target_os(&node.attrs, self.target_os.as_deref()) {
            return;
        }
        if let Some(block) = &node.default {
            self.inspect_fn(&node.attrs, &node.sig, block);
        }
        let prev = self.current_fn.replace(node.sig.ident.to_string());
        let prev_track = self.container_track.take();
        syn::visit::visit_trait_item_fn(self, node);
        self.container_track = prev_track;
        self.current_fn = prev;
    }

    fn visit_expr_macro(&mut self, node: &'ast ExprMacro) {
        self.inspect_macro(&node.mac);
        syn::visit::visit_expr_macro(self, node);
    }

    fn visit_stmt_macro(&mut self, node: &'ast syn::StmtMacro) {
        self.inspect_macro(&node.mac);
        syn::visit::visit_stmt_macro(self, node);
    }
}
