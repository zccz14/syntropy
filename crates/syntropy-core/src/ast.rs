//! Shared AST analysis, cross-version semantic probe identity, and fine-grained branch traversal
//! for `syntropy-macros` and `syntropy-cli`.

use std::collections::HashMap;

use quote::ToTokens;
use syn::parse::{Parse, ParseStream};
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{
    Arm, Attribute, Block, Expr, ExprIf, ExprMacro, ExprMatch, ImplItemFn, ItemFn, LitStr, Meta,
    Pat, Signature, Stmt, Token,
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
}

impl Parse for TrackArgs {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut fn_only = false;
        let mut explicit_id = None;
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
                other => {
                    return Err(syn::Error::new(
                        ident.span(),
                        format!(
                            "unknown track option `{other}` (supported: `fn_only`, `id = \"...\"`)"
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

fn is_syntropy_attr_path(path: &syn::Path) -> Option<&'static str> {
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    match segs.as_slice() {
        [a] if a == "track" => Some("track"),
        [a, b] if a == "syntropy" && b == "track" => Some("track"),
        [a] if a == "guardrail" => Some("guardrail"),
        [a, b] if a == "syntropy" && b == "guardrail" => Some("guardrail"),
        [a] if a == "hypothesis" => Some("hypothesis"),
        [a, b] if a == "syntropy" && b == "hypothesis" => Some("hypothesis"),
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
    let mut state = BranchState::default();
    let mut out = Vec::new();
    collect_in_block(block, &mut state, &mut out);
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

fn collect_in_block(block: &Block, state: &mut BranchState, out: &mut Vec<BranchProbePlan>) {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    collect_in_expr(&init.expr, state, out);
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
                        collect_in_expr(diverge, state, out);
                    }
                }
            }
            Stmt::Expr(expr, _) => collect_in_expr(expr, state, out),
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
}

fn collect_in_expr(expr: &Expr, state: &mut BranchState, out: &mut Vec<BranchProbePlan>) {
    match expr {
        Expr::If(expr_if) => collect_in_if(expr_if, state, out),
        Expr::Match(expr_match) => collect_in_match(expr_match, state, out),
        Expr::Block(b) => collect_in_block(&b.block, state, out),
        Expr::Loop(l) => collect_in_block(&l.body, state, out),
        Expr::While(w) => {
            collect_in_expr(&w.cond, state, out);
            collect_in_block(&w.body, state, out);
        }
        Expr::ForLoop(f) => {
            collect_in_expr(&f.expr, state, out);
            collect_in_block(&f.body, state, out);
        }
        Expr::Async(a) => collect_in_block(&a.block, state, out),
        Expr::Unsafe(u) => collect_in_block(&u.block, state, out),
        Expr::Return(r) => {
            if let Some(e) = &r.expr {
                collect_in_expr(e, state, out);
            }
        }
        Expr::Assign(a) => collect_in_expr(&a.right, state, out),
        Expr::Let(l) => collect_in_expr(&l.expr, state, out),
        _ => {}
    }
}

fn collect_in_if(expr_if: &ExprIf, state: &mut BranchState, out: &mut Vec<BranchProbePlan>) {
    if !block_is_syntropy_block_macro_only(&expr_if.then_branch) {
        let (branch_path, semantic_hash, label) = state.alloc_if("then", &expr_if.cond);
        out.push(BranchProbePlan {
            branch_path,
            semantic_hash,
            label,
            line: Some(expr_if.then_branch.span().start().line),
        });
    }
    collect_in_block(&expr_if.then_branch, state, out);

    match &expr_if.else_branch {
        Some((_, else_expr)) => match else_expr.as_ref() {
            Expr::If(nested_if) => collect_in_if(nested_if, state, out),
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
                collect_in_block(&else_block.block, state, out);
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
                collect_in_expr(other, state, out);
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
    state: &mut BranchState,
    out: &mut Vec<BranchProbePlan>,
) {
    collect_in_expr(&expr_match.expr, state, out);
    for arm in &expr_match.arms {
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
        collect_in_expr(&arm.body, state, out);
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
    let file_ast =
        syn::parse_file(source).map_err(|e| format!("failed to parse `{rel_path}`: {e}"))?;
    let mut visitor = FileScanner {
        rel_path: normalize_path(rel_path),
        current_fn: None,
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
    current_fn: Option<String>,
    probes: Vec<ProbeSpec>,
    errors: Vec<String>,
}

impl FileScanner {
    fn inspect_fn(&mut self, attrs: &[Attribute], sig: &Signature, block: &Block) {
        let fn_name = sig.ident.to_string();
        let sig_hash = fn_sig_hash(sig);
        let line = Some(sig.ident.span().start().line);

        for attr in attrs {
            let Some(kind_name) = is_syntropy_attr_path(attr.path()) else {
                continue;
            };
            match kind_name {
                "track" => {
                    let args = match &attr.meta {
                        Meta::Path(_) => TrackArgs::default(),
                        Meta::List(list) => match syn::parse2::<TrackArgs>(list.tokens.clone()) {
                            Ok(a) => a,
                            Err(e) => {
                                self.errors
                                    .push(format!("{}:{}: {e}", self.rel_path, fn_name));
                                return;
                            }
                        },
                        Meta::NameValue(_) => {
                            self.errors.push(format!(
                                "{}:{}: invalid #[track] syntax",
                                self.rel_path, fn_name
                            ));
                            return;
                        }
                    };
                    let explicit = args.explicit_id.as_deref();
                    let entry_id =
                        compute_scoped_probe_id(explicit, &self.rel_path, &fn_name, "fn_entry", 0);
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
                        for bp in collect_branch_plans(block) {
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
                _ => {}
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
    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        self.inspect_fn(&node.attrs, &node.sig, &node.block);
        let prev = self.current_fn.replace(node.sig.ident.to_string());
        syn::visit::visit_item_fn(self, node);
        self.current_fn = prev;
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        self.inspect_fn(&node.attrs, &node.sig, &node.block);
        let prev = self.current_fn.replace(node.sig.ident.to_string());
        syn::visit::visit_impl_item_fn(self, node);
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
