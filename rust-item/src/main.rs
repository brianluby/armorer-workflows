use quote::ToTokens;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::process::ExitCode;
use syn::{Attribute, Fields, ForeignItem, GenericParam, Generics, Ident, Item, UseTree};

const MAX_SOURCE: usize = 1 << 20;
const MAX_CLAIMS: usize = 128;
const MAX_NAME: usize = 128;
const MAX_FRAME: usize = MAX_CLAIMS * (MAX_NAME + 1 + 64 + 1) + 1 + MAX_SOURCE;

fn unsupported(attrs: &[Attribute]) -> bool {
    attrs.iter().filter_map(|a| a.path().get_ident()).any(|id| {
        id == "cfg" || id == "cfg_attr" || id == "r#cfg" || id == "r#cfg_attr" || id == "r#doc"
    })
}

fn check_generics(generics: &Generics) -> Option<()> {
    for param in &generics.params {
        let attrs = match param {
            GenericParam::Lifetime(p) => &p.attrs,
            GenericParam::Type(p) => &p.attrs,
            GenericParam::Const(p) => &p.attrs,
        };
        if unsupported(attrs) {
            return None;
        }
    }
    Some(())
}

fn strip_docs(attrs: &mut Vec<Attribute>) -> Option<()> {
    if unsupported(attrs) {
        return None;
    }
    attrs.retain(|attr| !attr.path().is_ident("doc"));
    Some(())
}

fn normalize_fields(fields: &mut Fields) -> Option<()> {
    for field in fields {
        strip_docs(&mut field.attrs)?;
    }
    Some(())
}

fn fingerprint(item: &mut Item) -> Option<String> {
    match item {
        Item::Struct(s) => {
            strip_docs(&mut s.attrs)?;
            check_generics(&s.generics)?;
            normalize_fields(&mut s.fields)?;
        }
        Item::Enum(e) => {
            strip_docs(&mut e.attrs)?;
            check_generics(&e.generics)?;
            for variant in &mut e.variants {
                strip_docs(&mut variant.attrs)?;
                normalize_fields(&mut variant.fields)?;
            }
        }
        _ => return None,
    }
    let tokens = item.to_token_stream().to_string();
    Some(format!("{:x}", Sha256::digest(tokens)))
}

// A second declaration invalidates the name even if only one digest matches.
#[derive(Default)]
enum Candidate {
    #[default]
    Missing,
    Blocked,
    Digest(String),
}

type Candidates<'a> = HashMap<&'a str, Candidate>;

fn candidate<'a>(names: &'a mut Candidates, id: &Ident) -> Option<&'a mut Candidate> {
    let name = id.to_string();
    // Unicode normalization can alias an ASCII selector, even in an import.
    if !name.is_ascii() {
        for slot in names.values_mut() {
            *slot = Candidate::Blocked;
        }
        return None;
    }
    if let Some(raw) = name.strip_prefix("r#") {
        *names.get_mut(raw)? = Candidate::Blocked;
        return None;
    }
    names.get_mut(name.as_str())
}

fn block_import(names: &mut Candidates, tree: &UseTree, parent: Option<&Ident>) {
    let binding = match tree {
        UseTree::Path(p) => return block_import(names, &p.tree, Some(&p.ident)),
        UseTree::Group(g) => {
            for item in &g.items {
                block_import(names, item, parent);
            }
            return;
        }
        UseTree::Name(n) if n.ident == "self" => parent,
        UseTree::Name(n) => Some(&n.ident),
        UseTree::Rename(r) => Some(&r.rename),
        UseTree::Glob(_) => None,
    };
    if let Some(slot) = binding.and_then(|id| candidate(names, id)) {
        *slot = Candidate::Blocked;
    }
}

fn inspect(source: &[u8], names: &mut Candidates) {
    let Ok(source) = str::from_utf8(source) else {
        return;
    };
    let Ok(mut file) = syn::parse_file(source) else {
        return;
    };
    if unsupported(&file.attrs)
        || file.items.iter().any(|item| match item {
            Item::Verbatim(_) => true,
            Item::ForeignMod(block) => block
                .items
                .iter()
                .any(|foreign| matches!(foreign, ForeignItem::Verbatim(_))),
            _ => false,
        })
    {
        return;
    }
    for item in &mut file.items {
        let id = match item {
            Item::Struct(s) => &s.ident,
            Item::Enum(e) => &e.ident,
            Item::Union(u) => &u.ident,
            Item::Mod(m) => &m.ident,
            Item::Type(t) => &t.ident,
            Item::Trait(t) => &t.ident,
            Item::TraitAlias(t) => &t.ident,
            Item::ExternCrate(c) => c.rename.as_ref().map_or(&c.ident, |(_, name)| name),
            Item::ForeignMod(block) => {
                for foreign in &block.items {
                    if let ForeignItem::Type(t) = foreign
                        && let Some(slot) = candidate(names, &t.ident)
                    {
                        *slot = Candidate::Blocked;
                    }
                }
                continue;
            }
            Item::Use(u) => {
                block_import(names, &u.tree, None);
                continue;
            }
            _ => continue,
        };
        if let Some(slot) = candidate(names, id) {
            *slot = match slot {
                Candidate::Missing => {
                    fingerprint(item).map_or(Candidate::Blocked, Candidate::Digest)
                }
                _ => Candidate::Blocked,
            };
        }
    }
}

fn verify(frame: &[u8]) -> Option<Vec<u8>> {
    let end = frame.windows(2).position(|pair| pair == b"\n\n")?;
    let source = &frame[end + 2..];
    if source.len() > MAX_SOURCE {
        return None;
    }
    let mut claims = Vec::new();
    let mut names = Candidates::new();
    for line in str::from_utf8(&frame[..end]).ok()?.split('\n') {
        let (name, digest) = line.split_once(' ')?;
        if claims.len() == MAX_CLAIMS
            || name.len() > MAX_NAME
            || !matches!(
                name.as_bytes().first(),
                Some(b'A'..=b'Z' | b'a'..=b'z' | b'_')
            )
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || digest.len() != 64
            || !digest
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
        claims.push((name, digest));
        names.entry(name).or_default();
    }
    inspect(source, &mut names);
    Some(
        claims
            .into_iter()
            .map(|(name, expected)| match &names[name] {
                Candidate::Digest(actual) if actual == expected => b'1',
                _ => b'0',
            })
            .collect(),
    )
}

fn main() -> ExitCode {
    // Parser diagnostics must never echo source or claim bytes.
    std::panic::set_hook(Box::new(|_| {}));
    let mut frame = Vec::new();
    if std::env::args_os().len() != 1
        || io::stdin()
            .lock()
            .take(MAX_FRAME as u64 + 1)
            .read_to_end(&mut frame)
            .is_err()
    {
        return ExitCode::FAILURE;
    }
    match verify(&frame) {
        Some(bits) if io::stdout().lock().write_all(&bits).is_ok() => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}
