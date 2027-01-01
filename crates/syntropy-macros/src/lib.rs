use proc_macro::TokenStream;
use quote::quote;
use syn::{parse_macro_input, ItemFn, Stmt};

use syntropy_core::ast::{
    guardrail_block_branch_path, hypothesis_block_branch_path, instrument_branches, GuardrailArgs,
    GuardrailBlockInput, HypothesisArgs, HypothesisBlockInput, TrackArgs,
};

fn make_touch_stmt(
    explicit_id: Option<&str>,
    fn_name: &str,
    branch_path: &str,
    semantic_hash: u64,
) -> Stmt {
    let explicit_tokens = match explicit_id {
        Some(id) => quote!(::core::option::Option::Some(#id)),
        None => quote!(::core::option::Option::None),
    };
    syn::parse_quote!(
        #[allow(unreachable_code)]
        {
            static __SYNTROPY_LATCH: ::syntropy::rt::ProbeLatch =
                ::syntropy::rt::ProbeLatch::new(0);
            ::syntropy::rt::touch(&__SYNTROPY_LATCH, || ::syntropy::rt::ProbeKey {
                explicit_id: #explicit_tokens,
                file: ::core::file!(),
                fn_name: #fn_name,
                branch_path: #branch_path,
                semantic_hash: #semantic_hash,
            });
        }
    )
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
    let explicit = args.explicit_id.as_deref();

    if !args.fn_only {
        let mut maker = |branch_path: &str, semantic_hash: u64| {
            make_touch_stmt(explicit, &fn_name, branch_path, semantic_hash)
        };
        instrument_branches(&mut func.block, &mut maker);
    }

    let entry_stmt = make_touch_stmt(explicit, &fn_name, "fn_entry", 0);
    func.block.stmts.insert(0, entry_stmt);

    quote!(#func).into()
}

#[proc_macro_attribute]
pub fn guardrail(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args = parse_macro_input!(attr as GuardrailArgs);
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
    let stmt = make_touch_stmt(args.explicit_id.as_deref(), &fn_name, "guardrail", 0);
    func.block.stmts.insert(0, stmt);

    quote!(#func).into()
}

#[proc_macro_attribute]
pub fn hypothesis(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args = parse_macro_input!(attr as HypothesisArgs);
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
    let stmt = make_touch_stmt(args.explicit_id.as_deref(), &fn_name, "hypothesis", 0);
    func.block.stmts.insert(0, stmt);

    quote!(#func).into()
}

#[proc_macro]
pub fn guardrail_block(input: TokenStream) -> TokenStream {
    let parsed = parse_macro_input!(input as GuardrailBlockInput);
    let branch_path = guardrail_block_branch_path(&parsed.reason);
    let stmt = make_touch_stmt(parsed.explicit_id.as_deref(), "", &branch_path, 0);
    wrap_expr_with_stmt(stmt, parsed.body).into()
}

#[proc_macro]
pub fn hypothesis_block(input: TokenStream) -> TokenStream {
    let parsed = parse_macro_input!(input as HypothesisBlockInput);
    let branch_path = hypothesis_block_branch_path(&parsed.args);
    let stmt = make_touch_stmt(parsed.args.explicit_id.as_deref(), "", &branch_path, 0);
    wrap_expr_with_stmt(stmt, parsed.body).into()
}
