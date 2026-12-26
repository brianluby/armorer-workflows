use sha2::{Digest, Sha256};
use std::io::Write;
use std::process::{Command, Output, Stdio};

fn run(frame: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_armorer-rust-item"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(frame).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.stderr.is_empty());
    output
}

// Golden preimages are written by hand, independent of the parser and token printer.
fn claim(name: &str, tokens: &str) -> String {
    format!("{name} {:x}\n", Sha256::digest(tokens))
}

fn check(header: &str, source: &str, bits: &[u8]) {
    let output = run(format!("{header}\n{source}").as_bytes());
    assert!(output.status.success());
    assert_eq!(output.stdout, bits);
}

const STRUCT: &str =
    "# [derive (Clone)] pub struct Packet { pub id : u32 , # [serde (default)] mode : u8 , }";
const ENUM: &str =
    "# [repr (u8)] enum State { # [default] Idle , Data (u8) , End { code : u32 } , }";

#[test]
fn golden_items_drop_docs_at_each_level_and_preserve_other_attributes() {
    let claims = claim("State", ENUM) + &claim("Packet", ENUM) + &claim("Packet", STRUCT);
    check(
        &claims,
        r#"
        //! File docs.
        #[cfg(test)] mod tests { struct Packet; }
        /// Item docs.
        #[derive(Clone)]
        #[doc(hidden)]
        pub struct Packet {
            /** Field docs */ pub id: u32,
            #[doc = "field"] #[serde(default)] mode: u8,
        }
        #[doc = "enum"] #[repr(u8)] enum State {
            /// Variant docs.
            #[default] Idle,
            Data(#[doc(hidden)] u8),
            #[doc = "variant"] End { /** Named */ code: u32 },
        }
        impl Packet { fn ignored() {} }
    "#,
        b"101",
    );
    check(
        &claim("Packet", STRUCT),
        "#[derive(Clone)] pub struct Packet {pub id:u32, /*plain*/ #[serde(default)] mode:u8,}",
        b"1",
    );
    check(
        &claim(
            "Packet",
            "# [tool :: doc] # [document] struct Packet (# [doc :: tag] u8) ;",
        ),
        "#[tool::doc] #[document] struct Packet(#[doc::tag] u8);",
        b"1",
    );
}

#[test]
fn shape_and_attribute_changes_do_not_match() {
    let original = "#[derive(Clone)] pub struct Packet {pub id:u32, #[serde(default)] mode:u8,}";
    for (from, to) in [
        ("Clone", "Copy"),
        ("pub struct", "struct"),
        ("u32", "u64"),
        ("id", "key"),
        ("default", "skip"),
    ] {
        check(&claim("Packet", STRUCT), &original.replace(from, to), b"0");
    }
    check(
        &claim("State", ENUM),
        "#[repr(u8)] enum State { #[default] Idle, Data(u8), End { code:u32 }, Retry, }",
        b"0",
    );
}

#[test]
fn conditional_declarations_are_not_evidence_even_with_matching_tokens() {
    for attr in [
        "cfg (test)",
        "cfg_attr (test , derive (Copy))",
        "r#cfg (test)",
        "r#cfg_attr (test , doc (hidden))",
    ] {
        let attr = format!("# [{attr}]");
        for tokens in [
            format!("{attr} struct A ;"),
            format!("struct A < {attr} T > (T) ;"),
            format!("enum A < {attr} const N : usize > {{ B }}"),
            format!("struct A < {attr} 'a > ;"),
            format!("struct A ({attr} u8) ;"),
            format!("enum A {{ {attr} B }}"),
            format!("enum A {{ B {{ {attr} n : u32 }} }}"),
        ] {
            check(&claim("A", &tokens), &tokens, b"0");
        }
        check(
            &claim("A", "struct A ;"),
            &format!("{} struct A;", attr.replace("# ", "#!")),
            b"0",
        );
    }
}

#[test]
fn non_ascii_bindings_and_raw_documentation_are_unsupported() {
    let key = claim("Key", "struct Key ;");
    for other in ["struct Key;", "use x::r#Key;", "type Key = u8;"] {
        check(&key, &format!("struct Key; {other}"), b"0");
        check(&key, &format!("{other} struct Key;"), b"0");
    }
    for raw in [
        "# [r#doc (hidden)] struct Key ;",
        "struct Key < # [r#doc (hidden)] T > (T) ;",
        "enum Key < # [r#doc (hidden)] const N : usize > { A }",
        "struct Key < # [r#doc (hidden)] 'a > ;",
    ] {
        check(&claim("Key", raw), raw, b"0");
    }
}

#[test]
fn ambiguous_names_block_only_the_affected_claim() {
    let claims = claim("A", "struct A ;") + &claim("B", "struct B ;");
    for other in [
        "struct A;",
        "enum A {}",
        "#[cfg(test)] struct A;",
        "type A = u8;",
        "mod A;",
        "union A { n: u32 }",
        "trait A {}",
        "struct r#A;",
        "type r#A = u8;",
        "mod r#A {}",
        "use x::A;",
        "use x::{Y as r#A};",
        "use x::A::{self};",
        "extern crate x as A;",
        "unsafe extern \"C\" { type A; }",
        "unsafe extern \"C\" { type r#A; }",
    ] {
        check(&claims, &format!("struct A; {other} struct B;"), b"01");
        check(&claims, &format!("{other} struct A; struct B;"), b"01");
    }
    check(&claim("A", "struct r#A ;"), "struct r#A;", b"0");
    check(
        &claims,
        "struct A; unsafe extern \"C\" { fn unrelated(); type C; } struct B;",
        b"11",
    );
}

#[test]
fn malformed_source_nested_items_and_macro_tokens_are_not_candidates() {
    let claims = claim("A", "struct A ;") + &claim("B", "enum B { C }");
    for source in [
        "",
        "struct A; enum B { C } fn broken(",
        "mod nested { struct A; }",
        "emit!(struct A;);",
        "// struct A;",
        "type A = u8;",
        "struct A; type A;",
        "struct A; unsafe extern \"C\" { type A = u8; } struct B;",
    ] {
        check(&claims, source, b"00");
    }
    let mut invalid = format!("{claims}\nstruct A; // ").into_bytes();
    invalid.push(0xff);
    let output = run(&invalid);
    assert!(output.status.success());
    assert_eq!(output.stdout, b"00");
}

#[test]
fn invalid_frames_fail_without_output() {
    let valid = claim("A", "struct A ;");
    for frame in [
        String::new(),
        "\n\nstruct A;".into(),
        valid.clone(),
        valid.replace(' ', "\t") + "\n",
        valid.replace('\n', "\r\n") + "\n",
        valid.to_uppercase() + "\n",
        valid.replace(' ', "  ") + "\n",
        valid.replace('A', "0A") + "\n",
        valid.replace('A', "a-b") + "\n",
        valid.replace('A', "Ω") + "\n",
        valid.replace('A', "r#A") + "\n",
        valid.replace('A', &"a".repeat(129)) + "\n",
        valid.repeat(129) + "\n",
        format!("{valid}\n{}", " ".repeat(1_048_577)),
        format!("{valid}A {}\n\nstruct A;", "0".repeat(63)),
    ] {
        let output = run(frame.as_bytes());
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn exact_frame_limits_are_inclusive() {
    let name = "A".repeat(128);
    let claims = claim(&name, &format!("struct {name} ;")).repeat(128);
    let mut source = format!("struct {name};");
    source.extend(std::iter::repeat_n(' ', 1_048_576 - source.len()));
    check(&claims, &source, &[b'1'; 128]);
}
