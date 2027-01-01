//! Shared AST analysis, fingerprinting, and branch traversal for `syntropy-macros` and `syntropy-cli`.
//!
//! Both proc-macro instrumentation and static scanning execute the exact same functions here so
//! that computed `probe_id` values match byte-for-byte.

use proc_macro2::TokenStream;
use quote::ToTokens;
use syn::parse::{Parse, ParseStream};
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{
    Attribute, Block, Expr, ExprIf, ExprMacro, ExprMatch, ImplItemFn, ItemFn, LitStr, Meta,
    Signature, Stmt, Token,
};

use crate::hash::{
    compute_probe_id, fnv1a64, format_probe_id, normalize_path, parse_date_utc_unix, parse_ttl_secs,
};
use crate::model::{ProbeKind, ProbeSpec};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackArgs {
    pub fn_only: bool,
}

impl Parse for TrackArgs {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        if input.is_empty() {
            return Ok(Self { fn_only: false });
        }
        let ident: syn::Ident = input.parse()?;
        if ident == "fn_only" {
            if !input.is_empty() {
                return Err(syn::Error::new(
                    input.span(),
                    "unexpected tokens after `fn_only`",
                ));
            }
            Ok(Self { fn_only: true })
        } else {
            Err(syn::Error::new(
                ident.span(),
                format!("unknown track option `{ident}` (supported: `fn_only`)"),
            ))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardrailArgs {
    pub reason: String,
}

impl Parse for GuardrailArgs {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        if input.is_empty() {
            return Err(syn::Error::new(
                input.span(),
                "guardrail requires `reason = \"...\"`",
            ));
        }
        // Allow either `guardrail("reason")` or `guardrail(reason = "reason")`
        if input.peek(LitStr) {
            let lit: LitStr = input.parse()?;
            return Ok(Self {
                reason: lit.value(),
            });
        }
        let ident: syn::Ident = input.parse()?;
        if ident != "reason" {
            return Err(syn::Error::new(ident.span(), "expected `reason = \"...\"`"));
        }
        let _eq: Token![=] = input.parse()?;
        let lit: LitStr = input.parse()?;
        Ok(Self {
            reason: lit.value(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HypothesisArgs {
    pub since: String,
    pub ttl: String,
    pub reason: Option<String>,
    pub owner: Option<String>,
}

impl Parse for HypothesisArgs {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut since = None;
        let mut ttl = None;
        let mut reason = None;
        let mut owner = None;

        while !input.is_empty() {
            let key: syn::Ident = input.parse()?;
            let _eq: Token![=] = input.parse()?;
            let val: LitStr = input.parse()?;
            match key.to_string().as_str() {
                "since" => since = Some(val.value()),
                "ttl" => ttl = Some(val.value()),
                "reason" => reason = Some(val.value()),
                "owner" => owner = Some(val.value()),
                other => {
                    return Err(syn::Error::new(
                        key.span(),
                        format!(
                            "unknown hypothesis parameter `{other}` (expected `since`, `ttl`, `reason`, `owner`)"
                        ),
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
        })
    }
}

/// Input syntax for expression-level `guardrail!("reason", { body })`.
#[derive(Debug, Clone)]
pub struct GuardrailBlockInput {
    pub reason: String,
    pub body: Expr,
}

impl Parse for GuardrailBlockInput {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let reason = if input.peek(LitStr) {
            let lit: LitStr = input.parse()?;
            lit.value()
        } else {
            let key: syn::Ident = input.parse()?;
            if key != "reason" {
                return Err(syn::Error::new(
                    key.span(),
                    "expected `\"reason\", expr` or `reason = \"...\", expr`",
                ));
            }
            let _eq: Token![=] = input.parse()?;
            let lit: LitStr = input.parse()?;
            lit.value()
        };
        let _comma: Token![,] = input.parse()?;
        let body: Expr = input.parse()?;
        Ok(Self { reason, body })
    }
}

/// Input syntax for expression-level `hypothesis!(since = "...", ttl = "...", [reason = "..."], { body })`.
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

        while input.peek(syn::Ident) && input.peek2(Token![=]) {
            let key: syn::Ident = input.parse()?;
            let _eq: Token![=] = input.parse()?;
            let val: LitStr = input.parse()?;
            match key.to_string().as_str() {
                "since" => since = Some(val.value()),
                "ttl" => ttl = Some(val.value()),
                "reason" => reason = Some(val.value()),
                "owner" => owner = Some(val.value()),
                other => {
                    return Err(syn::Error::new(
                        key.span(),
                        format!("unknown hypothesis parameter `{other}`"),
                    ));
                }
            }
            let _comma: Token![,] = input.parse()?;
        }

        let body: Expr = input.parse()?;
        let since = since.ok_or_else(|| {
            syn::Error::new(
                input.span(),
                "hypothesis! requires `since = \"YYYY-MM-DD\"`",
            )
        })?;
        let ttl = ttl
            .ok_or_else(|| syn::Error::new(input.span(), "hypothesis! requires `ttl = \"30d\"`"))?;
        parse_date_utc_unix(&since).map_err(|e| syn::Error::new(input.span(), e))?;
        parse_ttl_secs(&ttl).map_err(|e| syn::Error::new(input.span(), e))?;

        Ok(Self {
            args: HypothesisArgs {
                since,
                ttl,
                reason,
                owner,
            },
            body,
        })
    }
}

/// Normalize token stream text by stripping whitespace so formatting never perturbs AST hashes.
fn canonical_token_hash(tokens: TokenStream) -> u64 {
    let raw = tokens.to_string();
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    fnv1a64(compact.as_bytes())
}

/// Deterministic AST fingerprint of a function's signature and body (ignoring attributes).
pub fn fn_ast_hash(sig: &Signature, block: &Block) -> u64 {
    let mut ts = TokenStream::new();
    sig.to_tokens(&mut ts);
    block.to_tokens(&mut ts);
    canonical_token_hash(ts)
}

/// Deterministic AST fingerprint of an expression body (used by `guardrail!` / `hypothesis!`).
pub fn expr_ast_hash(expr: &Expr) -> u64 {
    canonical_token_hash(expr.to_token_stream())
}

/// Branch path label for expression-level `guardrail!`.
pub fn guardrail_block_branch_path(reason: &str) -> String {
    format!("guardrail:{reason}")
}

/// Branch path label for expression-level `hypothesis!`.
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

/// Returns true if a block consists solely of a `guardrail!` or `hypothesis!` macro invocation.
/// When true, `#[track]` skips inserting a redundant generic `Branch` probe so the semantic macro
/// owns that branch exclusively.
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

#[derive(Debug, Clone)]
pub struct BranchProbePlan {
    pub branch_path: String,
    pub line: Option<usize>,
}

/// Collect deterministic branch paths inside a tracked function body.
pub fn collect_branch_plans(block: &Block) -> Vec<BranchProbePlan> {
    let mut state = BranchState::default();
    let mut out = Vec::new();
    collect_in_block(block, &mut state, &mut out);
    out
}

/// Instrument a tracked function body in-place using the exact same traversal order as
/// `collect_branch_plans`.
pub fn instrument_branches<F>(block: &mut Block, make_stmt: &mut F)
where
    F: FnMut(&str) -> Stmt,
{
    let mut state = BranchState::default();
    instrument_in_block(block, &mut state, make_stmt);
}

#[derive(Default)]
struct BranchState {
    if_idx: usize,
    match_idx: usize,
}

fn collect_in_block(block: &Block, state: &mut BranchState, out: &mut Vec<BranchProbePlan>) {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    collect_in_expr(&init.expr, state, out);
                    if let Some((_, diverge)) = &init.diverge {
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
    let idx = state.if_idx;
    state.if_idx += 1;

    if !block_is_syntropy_block_macro_only(&expr_if.then_branch) {
        out.push(BranchProbePlan {
            branch_path: format!("if#{idx}.then"),
            line: Some(expr_if.then_branch.span().start().line),
        });
    }
    collect_in_block(&expr_if.then_branch, state, out);

    if let Some((_, else_expr)) = &expr_if.else_branch {
        match else_expr.as_ref() {
            Expr::If(nested_if) => collect_in_if(nested_if, state, out),
            Expr::Block(else_block) => {
                if !block_is_syntropy_block_macro_only(&else_block.block) {
                    out.push(BranchProbePlan {
                        branch_path: format!("if#{idx}.else"),
                        line: Some(else_block.span().start().line),
                    });
                }
                collect_in_block(&else_block.block, state, out);
            }
            other => {
                if !expr_is_syntropy_block_macro(other) {
                    out.push(BranchProbePlan {
                        branch_path: format!("if#{idx}.else"),
                        line: Some(other.span().start().line),
                    });
                }
                collect_in_expr(other, state, out);
            }
        }
    }
}

fn collect_in_match(
    expr_match: &ExprMatch,
    state: &mut BranchState,
    out: &mut Vec<BranchProbePlan>,
) {
    let idx = state.match_idx;
    state.match_idx += 1;

    collect_in_expr(&expr_match.expr, state, out);
    for (arm_idx, arm) in expr_match.arms.iter().enumerate() {
        if !expr_is_syntropy_block_macro(&arm.body) {
            out.push(BranchProbePlan {
                branch_path: format!("match#{idx}.arm#{arm_idx}"),
                line: Some(arm.span().start().line),
            });
        }
        collect_in_expr(&arm.body, state, out);
    }
}

fn instrument_in_block<F>(block: &mut Block, state: &mut BranchState, make_stmt: &mut F)
where
    F: FnMut(&str) -> Stmt,
{
    for stmt in &mut block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &mut local.init {
                    instrument_in_expr(&mut init.expr, state, make_stmt);
                    if let Some((_, diverge)) = &mut init.diverge {
                        instrument_in_expr(diverge, state, make_stmt);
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
    F: FnMut(&str) -> Stmt,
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

fn instrument_in_if<F>(expr_if: &mut ExprIf, state: &mut BranchState, make_stmt: &mut F)
where
    F: FnMut(&str) -> Stmt,
{
    let idx = state.if_idx;
    state.if_idx += 1;

    let skip_then = block_is_syntropy_block_macro_only(&expr_if.then_branch);
    // Recurse into inner expressions before prepending our probe statement so stmt indices stay clean.
    instrument_in_block(&mut expr_if.then_branch, state, make_stmt);
    if !skip_then {
        let probe_stmt = make_stmt(&format!("if#{idx}.then"));
        expr_if.then_branch.stmts.insert(0, probe_stmt);
    }

    if let Some((_, else_expr)) = &mut expr_if.else_branch {
        match else_expr.as_mut() {
            Expr::If(nested_if) => instrument_in_if(nested_if, state, make_stmt),
            Expr::Block(else_block) => {
                let skip_else = block_is_syntropy_block_macro_only(&else_block.block);
                instrument_in_block(&mut else_block.block, state, make_stmt);
                if !skip_else {
                    let probe_stmt = make_stmt(&format!("if#{idx}.else"));
                    else_block.block.stmts.insert(0, probe_stmt);
                }
            }
            other => {
                let skip_else = expr_is_syntropy_block_macro(other);
                instrument_in_expr(other, state, make_stmt);
                if !skip_else {
                    let probe_stmt = make_stmt(&format!("if#{idx}.else"));
                    let orig = other.clone();
                    *other = syn::parse_quote!({
                        #probe_stmt
                        #orig
                    });
                }
            }
        }
    }
}

fn instrument_in_match<F>(expr_match: &mut ExprMatch, state: &mut BranchState, make_stmt: &mut F)
where
    F: FnMut(&str) -> Stmt,
{
    let idx = state.match_idx;
    state.match_idx += 1;

    instrument_in_expr(&mut expr_match.expr, state, make_stmt);
    for (arm_idx, arm) in expr_match.arms.iter_mut().enumerate() {
        let skip_arm = expr_is_syntropy_block_macro(&arm.body);
        instrument_in_expr(&mut arm.body, state, make_stmt);
        if !skip_arm {
            let probe_stmt = make_stmt(&format!("match#{idx}.arm#{arm_idx}"));
            match arm.body.as_mut() {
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
    }
}

/// Scan a single Rust source file and extract every syntropy probe specification.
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
        let ast_hash = fn_ast_hash(sig, block);
        let line = Some(sig.ident.span().start().line);

        for attr in attrs {
            let Some(kind_name) = is_syntropy_attr_path(attr.path()) else {
                continue;
            };
            match kind_name {
                "track" => {
                    let args = match &attr.meta {
                        Meta::Path(_) => TrackArgs { fn_only: false },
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
                    let entry_id = compute_probe_id(&self.rel_path, &fn_name, "fn_entry", ast_hash);
                    self.probes.push(ProbeSpec {
                        probe_id: entry_id,
                        probe_hex: format_probe_id(entry_id),
                        kind: ProbeKind::FnEntry,
                        file: self.rel_path.clone(),
                        fn_name: fn_name.clone(),
                        branch_path: "fn_entry".to_string(),
                        ast_hash,
                        line,
                        reason: None,
                        since: None,
                        ttl: None,
                        owner: None,
                    });

                    if !args.fn_only {
                        for bp in collect_branch_plans(block) {
                            let id = compute_probe_id(
                                &self.rel_path,
                                &fn_name,
                                &bp.branch_path,
                                ast_hash,
                            );
                            self.probes.push(ProbeSpec {
                                probe_id: id,
                                probe_hex: format_probe_id(id),
                                kind: ProbeKind::Branch,
                                file: self.rel_path.clone(),
                                fn_name: fn_name.clone(),
                                branch_path: bp.branch_path,
                                ast_hash,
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
                    let id = compute_probe_id(&self.rel_path, &fn_name, "guardrail", ast_hash);
                    self.probes.push(ProbeSpec {
                        probe_id: id,
                        probe_hex: format_probe_id(id),
                        kind: ProbeKind::Guardrail,
                        file: self.rel_path.clone(),
                        fn_name: fn_name.clone(),
                        branch_path: "guardrail".to_string(),
                        ast_hash,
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
                    let id = compute_probe_id(&self.rel_path, &fn_name, "hypothesis", ast_hash);
                    self.probes.push(ProbeSpec {
                        probe_id: id,
                        probe_hex: format_probe_id(id),
                        kind: ProbeKind::Hypothesis,
                        file: self.rel_path.clone(),
                        fn_name: fn_name.clone(),
                        branch_path: "hypothesis".to_string(),
                        ast_hash,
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
                    let ast_hash = expr_ast_hash(&parsed.body);
                    // Function-like proc-macros cannot see enclosing fn name; key uses "".
                    let id = compute_probe_id(&self.rel_path, "", &branch_path, ast_hash);
                    self.probes.push(ProbeSpec {
                        probe_id: id,
                        probe_hex: format_probe_id(id),
                        kind: ProbeKind::Guardrail,
                        file: self.rel_path.clone(),
                        fn_name: display_fn,
                        branch_path,
                        ast_hash,
                        line,
                        reason: Some(parsed.reason),
                        since: None,
                        ttl: None,
                        owner: None,
                    });
                }
                Err(e) => self
                    .errors
                    .push(format!("{}: guardrail!: {e}", self.rel_path)),
            },
            "hypothesis" => match syn::parse2::<HypothesisBlockInput>(mac.tokens.clone()) {
                Ok(parsed) => {
                    let branch_path = hypothesis_block_branch_path(&parsed.args);
                    let ast_hash = expr_ast_hash(&parsed.body);
                    let id = compute_probe_id(&self.rel_path, "", &branch_path, ast_hash);
                    self.probes.push(ProbeSpec {
                        probe_id: id,
                        probe_hex: format_probe_id(id),
                        kind: ProbeKind::Hypothesis,
                        file: self.rel_path.clone(),
                        fn_name: display_fn,
                        branch_path,
                        ast_hash,
                        line,
                        reason: parsed.args.reason,
                        since: Some(parsed.args.since),
                        ttl: Some(parsed.args.ttl),
                        owner: parsed.args.owner,
                    });
                }
                Err(e) => self
                    .errors
                    .push(format!("{}: hypothesis!: {e}", self.rel_path)),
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
