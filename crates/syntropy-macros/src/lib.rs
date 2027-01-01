use proc_macro::TokenStream;
use quote::quote;
use syn::{parse_macro_input, ImplItem, Item, ItemFn, ItemImpl, Stmt, TraitItem};

use syntropy_core::ast::{
    guardrail_block_branch_path, hypothesis_block_branch_path, instrument_branches, GuardrailArgs,
    GuardrailBlockInput, HypothesisArgs, HypothesisBlockInput, TrackArgs,
};
use syntropy_core::auto::{
    canonical_fn_name, has_syntropy_skip, has_syntropy_track, impl_scope_name, join_scope,
    should_auto_instrument_fn,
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

fn instrument_block_for_fn(
    block: &mut syn::Block,
    ident: &syn::Ident,
    explicit_id: Option<&str>,
    scope: Option<&str>,
    fn_only: bool,
) {
    let fn_name = canonical_fn_name(scope, &ident.to_string());
    if !fn_only {
        let mut maker = |branch_path: &str, semantic_hash: u64| {
            make_touch_stmt(explicit_id, &fn_name, branch_path, semantic_hash)
        };
        instrument_branches(block, &mut maker);
    }
    let entry_stmt = make_touch_stmt(explicit_id, &fn_name, "fn_entry", 0);
    block.stmts.insert(0, entry_stmt);
}

fn instrument_impl(imp: &mut ItemImpl, parent_scope: Option<&str>, fn_only: bool) {
    if has_syntropy_skip(&imp.attrs) {
        return;
    }
    let impl_scope = join_scope(parent_scope, &impl_scope_name(imp));
    for item in &mut imp.items {
        if let ImplItem::Fn(method) = item {
            if should_auto_instrument_fn(&method.attrs, &method.sig, None) {
                instrument_block_for_fn(
                    &mut method.block,
                    &method.sig.ident,
                    None,
                    Some(&impl_scope),
                    fn_only,
                );
            }
        }
    }
}

fn instrument_mod_items(items: &mut [Item], scope: &str, fn_only: bool) {
    for item in items {
        match item {
            Item::Fn(func) => {
                if should_auto_instrument_fn(&func.attrs, &func.sig, None) {
                    instrument_block_for_fn(
                        &mut func.block,
                        &func.sig.ident,
                        None,
                        Some(scope),
                        fn_only,
                    );
                }
            }
            Item::Impl(imp) => {
                if !has_syntropy_track(&imp.attrs) {
                    instrument_impl(imp, Some(scope), fn_only);
                }
            }
            Item::Trait(tr) => {
                if has_syntropy_skip(&tr.attrs) {
                    continue;
                }
                let trait_scope = join_scope(Some(scope), &tr.ident.to_string());
                for t_item in &mut tr.items {
                    if let TraitItem::Fn(method) = t_item {
                        if let Some(block) = &mut method.default {
                            if should_auto_instrument_fn(&method.attrs, &method.sig, None) {
                                instrument_block_for_fn(
                                    block,
                                    &method.sig.ident,
                                    None,
                                    Some(&trait_scope),
                                    fn_only,
                                );
                            }
                        }
                    }
                }
            }
            Item::Mod(inner) => {
                if has_syntropy_skip(&inner.attrs) || has_syntropy_track(&inner.attrs) {
                    continue;
                }
                if let Some((_, sub_items)) = &mut inner.content {
                    let sub_scope = join_scope(Some(scope), &inner.ident.to_string());
                    instrument_mod_items(sub_items, &sub_scope, fn_only);
                }
            }
            _ => {}
        }
    }
}

#[proc_macro_attribute]
pub fn track(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args = parse_macro_input!(attr as TrackArgs);
    let parsed_item = parse_macro_input!(item as Item);

    match parsed_item {
        Item::Fn(mut func) => {
            if func.sig.constness.is_some() {
                return syn::Error::new_spanned(
                    func.sig.constness,
                    "#[syntropy::track] cannot be applied to `const fn`",
                )
                .to_compile_error()
                .into();
            }
            instrument_block_for_fn(
                &mut func.block,
                &func.sig.ident,
                args.explicit_id.as_deref(),
                args.scope.as_deref(),
                args.fn_only,
            );
            quote!(#func).into()
        }
        Item::Impl(mut imp) => {
            if args.explicit_id.is_some() {
                return syn::Error::new_spanned(
                    imp.impl_token,
                    "`id = \"...\"` is only supported on individual functions, not `impl` blocks",
                )
                .to_compile_error()
                .into();
            }
            instrument_impl(&mut imp, args.scope.as_deref(), args.fn_only);
            quote!(#imp).into()
        }
        Item::Mod(mut item_mod) => {
            if args.explicit_id.is_some() {
                return syn::Error::new_spanned(
                    item_mod.mod_token,
                    "`id = \"...\"` is only supported on individual functions, not `mod` blocks",
                )
                .to_compile_error()
                .into();
            }
            let Some((_, ref mut sub_items)) = item_mod.content else {
                return syn::Error::new_spanned(
                    item_mod.mod_token,
                    "#[syntropy::track] on `mod` requires an inline module `{ ... }`; for out-of-line modules use `syntropy stage` or `syntropy build`",
                )
                .to_compile_error()
                .into();
            };
            let mod_scope = join_scope(args.scope.as_deref(), &item_mod.ident.to_string());
            instrument_mod_items(sub_items, &mod_scope, args.fn_only);
            quote!(#item_mod).into()
        }
        other => syn::Error::new_spanned(
            other,
            "#[syntropy::track] can only be applied to `fn`, `impl`, or inline `mod` items",
        )
        .to_compile_error()
        .into(),
    }
}

/// Opts a function, `impl` block, trait, or module out of automatic tracking.
#[proc_macro_attribute]
pub fn skip(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item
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
