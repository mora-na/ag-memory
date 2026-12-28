use ag_mem_store::code_anchor::{build_memory_anchors, verify_memory_anchors};
use ag_mem_types::{AnchorKind, DriftStatus};
use std::fs;
use std::os::unix::fs::symlink;
use tempfile::TempDir;

fn write(dir: &TempDir, rel: &str, content: &str) {
    let p = dir.path().join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, content).unwrap();
}

#[test]
fn g1_java_multiline_annotation_change_detected() {
    let d = TempDir::new().unwrap();
    write(
        &d,
        "Svc.java",
        r#"class Svc {
    @Transactional(
        rollbackFor = Exception.class
    )
    public void save(String a) {
        repo.save(a);
    }
}"#,
    );
    let built = build_memory_anchors("M-1", d.path().to_str().unwrap(), &["Svc.java".into()], &["save".into()]);
    assert_eq!(built.anchors[0].anchor_kind, AnchorKind::SymbolBlock);
    write(
        &d,
        "Svc.java",
        r#"class Svc {
    @Transactional(
        readOnly = true
    )
    public void save(String a) {
        repo.save(a);
    }
}"#,
    );
    let r = verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors);
    assert_eq!(r.drift_status, DriftStatus::SymbolModified);
}

#[test]
fn g2_java_multiline_nested_generics_and_throws() {
    let d = TempDir::new().unwrap();
    write(
        &d,
        "Repo.java",
        r#"class Repo {
    public Map<String, List<Integer>> load(
        String id
    ) throws IOException, SQLException {
        return fetch(id);
    }
}"#,
    );
    let built = build_memory_anchors("M-2", d.path().to_str().unwrap(), &["Repo.java".into()], &["load".into()]);
    assert_eq!(built.anchors.len(), 1);
    let r = verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors);
    assert_eq!(r.drift_status, DriftStatus::Ok);
}

#[test]
fn g3_java_text_block_embedded_brace() {
    let d = TempDir::new().unwrap();
    write(
        &d,
        "Sql.java",
        r#"class Sql {
    public String q() {
        String s = """
            SELECT } FROM t
        """;
        return s;
    }
    public void other() {}
}"#,
    );
    let built = build_memory_anchors("M-3", d.path().to_str().unwrap(), &["Sql.java".into()], &["q".into()]);
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::Ok);
}

#[test]
fn g4_java_unrelated_method_change_zero_false_positive() {
    let d = TempDir::new().unwrap();
    write(&d, "A.java", "class A { public void target() { return 1; } public void other() { int x = 1; } }");
    let built = build_memory_anchors("M-4", d.path().to_str().unwrap(), &["A.java".into()], &["target".into()]);
    write(&d, "A.java", "class A { // comment\n public void target() { return 1; }\n public void other() { int x = 999; } }");
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::Ok);
}

#[test]
fn g5_java_inner_class_disambiguation() {
    let d = TempDir::new().unwrap();
    write(
        &d,
        "Outer.java",
        "class Outer { public void exec() { int a = 1; } class Inner { public void exec() { int b = 2; } } }",
    );
    let built = build_memory_anchors("M-5", d.path().to_str().unwrap(), &["Outer.java".into()], &["Inner.exec".into()]);
    write(
        &d,
        "Outer.java",
        "class Outer { public void exec() { int a = 999; } class Inner { public void exec() { int b = 2; } } }",
    );
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::Ok);
    write(
        &d,
        "Outer.java",
        "class Outer { public void exec() { int a = 999; } class Inner { public void exec() { int b = 42; } } }",
    );
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::SymbolModified);
}

#[test]
fn g6_java_overload_reorder_stable_hash() {
    let d = TempDir::new().unwrap();
    write(&d, "O.java", "class O { public void f(int a) { x(a); } public void f(String s) { y(s); } }");
    let built = build_memory_anchors("M-6", d.path().to_str().unwrap(), &["O.java".into()], &["f".into()]);
    write(&d, "O.java", "class O { public void f(String s) { y(s); } public void f(int a) { x(a); } }");
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::Ok);
}

#[test]
fn g7_rust_lifetimes_and_char_literal_brace() {
    let d = TempDir::new().unwrap();
    write(&d, "lib.rs", "pub fn parse<'a>(s: &'a str) -> bool { s.contains('{') }");
    let built = build_memory_anchors("M-7", d.path().to_str().unwrap(), &["lib.rs".into()], &["parse".into()]);
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::Ok);
    // Logical operator inversion MUST trigger SymbolModified!
    write(&d, "lib.rs", "pub fn parse<'a>(s: &'a str) -> bool { !s.contains('{') }");
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::SymbolModified);
}

#[test]
fn g8_rust_raw_string_and_nested_block_comments() {
    let d = TempDir::new().unwrap();
    write(
        &d,
        "lib.rs",
        r###"/* outer /* inner */ still comment */ pub fn run() { let s = r##"fn fake() { }"##; ok(s); }"###,
    );
    let built = build_memory_anchors("M-8", d.path().to_str().unwrap(), &["lib.rs".into()], &["run".into()]);
    assert_eq!(built.anchors[0].anchor_kind, AnchorKind::SymbolBlock);
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::Ok);
}

#[test]
fn g9_rust_impl_trait_with_inline_attr() {
    let d = TempDir::new().unwrap();
    write(
        &d,
        "lib.rs",
        r#"impl<T> Display for Wrap<T> where T: Copy {
    #[inline]
    fn fmt(&self) -> usize { 1 }
}"#,
    );
    let built = build_memory_anchors("M-9", d.path().to_str().unwrap(), &["lib.rs".into()], &["Wrap::fmt".into()]);
    assert_eq!(built.anchors.len(), 1);
    write(
        &d,
        "lib.rs",
        r#"impl<T> Display for Wrap<T> where T: Copy {
    #[inline(always)]
    fn fmt(&self) -> usize { 1 }
}"#,
    );
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::SymbolModified);
}

#[test]
fn g10_rust_multiple_impl_blocks_qualified_lookup() {
    let d = TempDir::new().unwrap();
    write(
        &d,
        "lib.rs",
        "impl A { pub fn go() { 1 } } impl B { pub fn go() { 2 } }",
    );
    let built = build_memory_anchors("M-10", d.path().to_str().unwrap(), &["lib.rs".into()], &["B::go".into()]);
    write(&d, "lib.rs", "impl A { pub fn go() { 99 } } impl B { pub fn go() { 2 } }");
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::Ok);
}

#[test]
fn g11_jsts_template_string_nested_braces() {
    let d = TempDir::new().unwrap();
    write(&d, "a.ts", "export function greet(x: string) { return `hi ${ { a: x }.a }`; }");
    let built = build_memory_anchors("M-11", d.path().to_str().unwrap(), &["a.ts".into()], &["greet".into()]);
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::Ok);
}

#[test]
fn g12_jsts_regex_vs_division() {
    let d = TempDir::new().unwrap();
    write(&d, "r.js", "function test(a, b, c) { const re = /\\{[a-z]+\\}\\/}/g; return a / b / c; }");
    let built = build_memory_anchors("M-12", d.path().to_str().unwrap(), &["r.js".into()], &["test".into()]);
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::Ok);
}

#[test]
fn g13_jsts_single_expr_arrow_asi() {
    let d = TempDir::new().unwrap();
    write(&d, "a.js", "const add = (a, b) => a + b\nconst other = 1\n");
    let built = build_memory_anchors("M-13", d.path().to_str().unwrap(), &["a.js".into()], &["add".into()]);
    write(&d, "a.js", "const add = (a, b) => a + b\nconst other = 2\n");
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::Ok);
    write(&d, "a.js", "const add = (a, b) => a - b\nconst other = 2\n");
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::SymbolModified);
}

#[test]
fn g14_vue_template_change_does_not_drift_script_setup() {
    let d = TempDir::new().unwrap();
    write(
        &d,
        "App.vue",
        "<template><div>v1</div></template>\n<script setup>\nfunction submit() { return 1 }\n</script>\n",
    );
    let built = build_memory_anchors("M-14", d.path().to_str().unwrap(), &["App.vue".into()], &["submit".into()]);
    write(
        &d,
        "App.vue",
        "<template><div>v2 changed</div></template>\n<script setup>\nfunction submit() { return 1 }\n</script>\n",
    );
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::Ok);
}

#[test]
fn g15_pinia_store_method() {
    let d = TempDir::new().unwrap();
    write(&d, "store.js", "export const s = { actions: { async login(u) { return ok(u); } } };");
    let built = build_memory_anchors("M-15", d.path().to_str().unwrap(), &["store.js".into()], &["login".into()]);
    assert_eq!(built.anchors[0].anchor_kind, AnchorKind::SymbolBlock);
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::Ok);
}

#[test]
fn g16_properties_continuation_and_prefix_group() {
    let d = TempDir::new().unwrap();
    write(&d, "app.properties", "app.sec.a=true\napp.sec.b=foo\\\nbar\nother=1\n");
    let built = build_memory_anchors("M-16", d.path().to_str().unwrap(), &["app.properties".into()], &["app.sec".into()]);
    assert_eq!(built.anchors[0].anchor_kind, AnchorKind::ConfigKey);
    write(&d, "app.properties", "app.sec.a=true\napp.sec.b=foo\\\nbar\nother=2\n");
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::Ok);
    write(&d, "app.properties", "app.sec.a=false\napp.sec.b=foo\\\nbar\nother=2\n");
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::SymbolModified);
}

#[test]
fn g17_toml_unrelated_section_zero_drift() {
    let d = TempDir::new().unwrap();
    write(&d, "Cargo.toml", "[package]\nversion = \"9.0.0\"\n[other]\nx = 1\n");
    let built = build_memory_anchors("M-17", d.path().to_str().unwrap(), &["Cargo.toml".into()], &["package.version".into()]);
    write(&d, "Cargo.toml", "[package]\nversion = \"9.0.0\"\n[other]\nx = 2\n");
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::Ok);
}

#[test]
fn g18_json_escaped_quotes_subtree() {
    let d = TempDir::new().unwrap();
    write(&d, "cfg.json", r#"{"a":{"msg":"hi \"world\""},"b":1}"#);
    let built = build_memory_anchors("M-18", d.path().to_str().unwrap(), &["cfg.json".into()], &["a.msg".into()]);
    write(&d, "cfg.json", r#"{"a":{"msg":"hi \"world\""},"b":2}"#);
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::Ok);
}

#[test]
fn g19_yaml_block_scalar() {
    let d = TempDir::new().unwrap();
    write(&d, "a.yml", "script: |\n  echo 1\n  echo 2\nother: ok\n");
    let built = build_memory_anchors("M-19", d.path().to_str().unwrap(), &["a.yml".into()], &["script".into()]);
    write(&d, "a.yml", "script: |\n  echo 1\n  echo 2\nother: changed\n");
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::Ok);
}

#[test]
fn g20_xml_comment_stripped_fallback() {
    let d = TempDir::new().unwrap();
    write(&d, "pom.xml", "<project><!-- v1 --><version>1.0</version></project>");
    let built = build_memory_anchors("M-20", d.path().to_str().unwrap(), &["pom.xml".into()], &[]);
    assert_eq!(built.anchors[0].anchor_kind, AnchorKind::FileStripped);
    write(&d, "pom.xml", "<project><!-- v2 comment --><version>1.0</version></project>");
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::Ok);
    write(&d, "pom.xml", "<project><!-- v2 --><version>2.0</version></project>");
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::FileModified);
}

#[test]
fn g21_python_decorator_and_multiline_sig() {
    let d = TempDir::new().unwrap();
    write(&d, "app.py", "@cache(maxsize=10)\ndef load(\n    x: int,\n):\n    return x + 1\n");
    let built = build_memory_anchors("M-21", d.path().to_str().unwrap(), &["app.py".into()], &["load".into()]);
    assert_eq!(built.anchors[0].anchor_kind, AnchorKind::SymbolBlock);
    write(&d, "app.py", "@cache(maxsize=99)\ndef load(\n    x: int,\n):\n    return x + 1\n");
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::SymbolModified);
}

#[test]
fn g22_python_unindented_triple_quote_sql_does_not_truncate() {
    let d = TempDir::new().unwrap();
    write(
        &d,
        "q.py",
        "def run():\n    s = \"\"\"\nSELECT 1\nFROM dual\n\"\"\"\n    return s\ndef next_fn():\n    return 2\n",
    );
    let built = build_memory_anchors("M-22", d.path().to_str().unwrap(), &["q.py".into()], &["run".into()]);
    write(
        &d,
        "q.py",
        "def run():\n    s = \"\"\"\nSELECT 1\nFROM dual\n\"\"\"\n    return None\ndef next_fn():\n    return 2\n",
    );
    assert_eq!(verify_memory_anchors(d.path().to_str().unwrap(), &built.anchors).drift_status, DriftStatus::SymbolModified);
}

#[test]
fn g23_mxn_cross_binding_and_unresolved_symbol_warning() {
    let d = TempDir::new().unwrap();
    write(&d, "a.rs", "pub fn alpha() { 1 }");
    write(&d, "b.rs", "pub fn beta() { 2 }");
    let built = build_memory_anchors(
        "M-23",
        d.path().to_str().unwrap(),
        &["a.rs".into(), "b.rs".into()],
        &["alpha".into(), "ghost".into()],
    );
    assert!(built.anchors.iter().any(|a| a.rel_path == "a.rs" && a.anchor_kind == AnchorKind::SymbolBlock));
    assert!(built.anchors.iter().any(|a| a.rel_path == "b.rs" && a.anchor_kind == AnchorKind::PathExists));
    assert_eq!(built.unresolved_symbols, vec!["ghost".to_string()]);
    // Symbol-less memory still binds FileStripped
    let sym_less = build_memory_anchors("M-23b", d.path().to_str().unwrap(), &["b.rs".into()], &[]);
    assert!(sym_less.anchors.iter().any(|a| a.rel_path == "b.rs" && a.anchor_kind == AnchorKind::FileStripped));
}

#[test]
fn g24_security_escape_symlink_and_size_cap() {
    let d = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    write(&outside, "secret.rs", "pub fn leak() {}");
    write(&d, "ok.rs", "pub fn ok() {}");
    let _ = symlink(outside.path().join("secret.rs"), d.path().join("link.rs"));
    let huge = "x".repeat(1024 * 1024 + 10);
    write(&d, "huge.rs", &huge);

    let built = build_memory_anchors(
        "M-24",
        d.path().to_str().unwrap(),
        &["../escape.rs".into(), "link.rs".into(), "huge.rs".into(), "ok.rs".into()],
        &[],
    );
    assert_eq!(built.anchors.len(), 1);
    assert_eq!(built.anchors[0].rel_path, "ok.rs");
    assert!(built.warnings.iter().any(|w| w.contains("OUTSIDE")));
    assert!(built.warnings.iter().any(|w| w.contains("SYMLINK")));
    assert!(built.warnings.iter().any(|w| w.contains("exceeds_1mib_limit")));
}

#[test]
fn utf8_cjk_comments_strings_templates_and_identifiers_never_panic() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let rs_src = "/// 自动清理锁冲突\npub fn 自动处理() -> &'static str {\n    let msg = \"\\自定义\\\\值\";\n    \"自动\"\n}\n";
    let java_src = "public class Service {\n    /** 自动同步状态 */\n    public String 查询() {\n        return \"\"\"自动生成\"\"\";\n    }\n}\n";
    let js_src = "export function render(变量) {\n  // 自动渲染\n  return `前缀\\自${变量}后缀`;\n}\n";
    let py_src = "def 计算():\n    \"\"\"自动计算\"\"\"\n    return \"\\自\"\n";
    let vue_src = "<template><div>自动</div></template>\n<script setup>\nconst 标题 = `自动${1}`;\n</script>\n";
    let sql_src = "-- 自动建表\nCREATE TABLE demo (id INT); /* 中文 */\n";

    std::fs::write(root.join("a.rs"), rs_src).unwrap();
    std::fs::write(root.join("Service.java"), java_src).unwrap();
    std::fs::write(root.join("view.js"), js_src).unwrap();
    std::fs::write(root.join("calc.py"), py_src).unwrap();
    std::fs::write(root.join("App.vue"), vue_src).unwrap();
    std::fs::write(root.join("schema.sql"), sql_src).unwrap();

    let built = build_memory_anchors(
        "M-utf8",
        root.to_str().unwrap(),
        &[
            "a.rs".into(),
            "Service.java".into(),
            "view.js".into(),
            "calc.py".into(),
            "App.vue".into(),
            "schema.sql".into(),
        ],
        &[],
    );
    assert_eq!(built.anchors.len(), 6, "warnings: {:?}", built.warnings);
    for a in &built.anchors {
        assert!(!a.block_hash.is_empty(), "empty hash for {}", a.rel_path);
    }

    // Odd-byte boundary stress across multi-byte CJK char '自' (3 bytes)
    let odd_rs = "pub fn f() { /* a */ let x = 自; }".to_string();
    let even_rs = format!("pub fn f() {{ /* {} */ let x = 自; }}", "a".repeat(2));
    let d2 = tempfile::tempdir().unwrap();
    std::fs::write(d2.path().join("o.rs"), &odd_rs).unwrap();
    std::fs::write(d2.path().join("e.rs"), &even_rs).unwrap();
    assert!(!build_memory_anchors(
        "M-utf8-odd",
        d2.path().to_str().unwrap(),
        &["o.rs".into(), "e.rs".into()],
        &[],
    )
    .anchors
    .is_empty());
}
