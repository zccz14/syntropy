use proc_macro::TokenStream;
use quote::quote;
use syn::{parse_macro_input, ItemFn, Stmt};

use syntropy_core::ast::{
    expr_ast_hash, fn_ast_hash, guardrail_block_branch_path, hypothesis_block_branch_path,
    instrument_branches, GuardrailArgs, GuardrailBlockInput, HypothesisArgs, HypothesisBlockInput,
    TrackArgs,
};

fn make_touch_stmt(fn_name: &str, branch_path: &str, ast_hash: u64) -> Stmt {
    syn::parse_quote!({
        static __SYNTROPY_LATCH: ::syntropy::rt::ProbeLatch = ::syntropy::rt::ProbeLatch::new(0);
        ::syntropy::rt::touch(&__SYNTROPY_LATCH, || ::syntropy::rt::ProbeKey {
            file: ::core::file!(),
            fn_name: #fn_name,
            branch_path: #branch_path,
            ast_hash: #ast_hash,
        });
    })
}

fn wrap_expr_with_stmt(stmt: Stmt, body: syn::Expr) -> proc_macro2::TokenStream {
    match body {
        syn::Expr::Block(mut expr_block) => {
            expr_block.block.stmts.insert(0, stmt);
            quote!(#expr_block)
        }
        other => quote!({
            #stmt
            #other
        }),
    }
}

/// Track runtime liveness for a function entry and (unless `fn_only` is passed) its `if`/`else`/`match` branches.
///
/// Branches consisting solely of `guardrail_block!` or `hypothesis_block!` are skipped here so the
/// semantic macro owns them exclusively.
#[proc_macro_attribute]
pub fn track(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args = parse_macro_input!(attr as TrackArgs);
    let mut func = parse_macro_input!(item as ItemFn);

    if func.sig.constness.is_some() {
        return syn::Error::new_spanned(
            func.sig.constness,
            "#[syntropy::track] cannot be applied to `const fn`",
        )
        .to_compile_error()
        .into();
    }

    let fn_name = func.sig.ident.to_string();
    let ast_hash = fn_ast_hash(&func.sig, &func.block);

    if !args.fn_only {
        let mut maker = |branch_path: &str| make_touch_stmt(&fn_name, branch_path, ast_hash);
        instrument_branches(&mut func.block, &mut maker);
    }

    let entry_stmt = make_touch_stmt(&fn_name, "fn_entry", ast_hash);
    func.block.stmts.insert(0, entry_stmt);

    quote!(#func).into()
}

/// Mark a function as a protected safety guardrail (circuit breaker, invariant, anti-DoS defense).
///
/// Zero hits in production is healthy and MUST NEVER be auto-pruned.
#[proc_macro_attribute]
pub fn guardrail(attr: TokenStream, item: TokenStream) -> TokenStream {
    let _args = parse_macro_input!(attr as GuardrailArgs);
    let mut func = parse_macro_input!(item as ItemFn);

    if func.sig.constness.is_some() {
        return syn::Error::new_spanned(
            func.sig.constness,
            "#[syntropy::guardrail] cannot be applied to `const fn`",
        )
        .to_compile_error()
        .into();
    }

    let fn_name = func.sig.ident.to_string();
    let ast_hash = fn_ast_hash(&func.sig, &func.block);
    let stmt = make_touch_stmt(&fn_name, "guardrail", ast_hash);
    func.block.stmts.insert(0, stmt);

    quote!(#func).into()
}

/// Mark a function as a time-bounded hypothesis/experiment with an explicit `since` date and `ttl`.
#[proc_macro_attribute]
pub fn hypothesis(attr: TokenStream, item: TokenStream) -> TokenStream {
    let _args = parse_macro_input!(attr as HypothesisArgs);
    let mut func = parse_macro_input!(item as ItemFn);

    if func.sig.constness.is_some() {
        return syn::Error::new_spanned(
            func.sig.constness,
            "#[syntropy::hypothesis] cannot be applied to `const fn`",
        )
        .to_compile_error()
        .into();
    }

    let fn_name = func.sig.ident.to_string();
    let ast_hash = fn_ast_hash(&func.sig, &func.block);
    let stmt = make_touch_stmt(&fn_name, "hypothesis", ast_hash);
    func.block.stmts.insert(0, stmt);

    quote!(#func).into()
}

/// Expression-level protected guardrail block: `guardrail_block!("anti-hashdos", { ... })`.
#[proc_macro]
pub fn guardrail_block(input: TokenStream) -> TokenStream {
    let parsed = parse_macro_input!(input as GuardrailBlockInput);
    let branch_path = guardrail_block_branch_path(&parsed.reason);
    let ast_hash = expr_ast_hash(&parsed.body);
    let stmt = make_touch_stmt("", &branch_path, ast_hash);
    wrap_expr_with_stmt(stmt, parsed.body).into()
}

/// Expression-level time-bounded hypothesis block:
/// `hypothesis_block!(since = "2027-01-01", ttl = "30d", reason = "legacy fallback", { ... })`.
#[proc_macro]
pub fn hypothesis_block(input: TokenStream) -> TokenStream {
    let parsed = parse_macro_input!(input as HypothesisBlockInput);
    let branch_path = hypothesis_block_branch_path(&parsed.args);
    let ast_hash = expr_ast_hash(&parsed.body);
    let stmt = make_touch_stmt("", &branch_path, ast_hash);
    wrap_expr_with_stmt(stmt, parsed.body).into()
}
