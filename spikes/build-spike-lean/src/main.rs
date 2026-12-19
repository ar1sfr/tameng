//! THROWAWAY spike (P2.1): proves the hardest dependencies build and run on each target.
use std::time::Instant;
use typst_as_lib::TypstEngine;

static TEMPLATE: &str = include_str!("../templates/report.typ");
static FONT: &[u8] = include_bytes!("../templates/LibertinusSerif-Regular.otf");

fn main() {
    rustls::crypto::ring::default_provider().install_default().expect("ring provider");
    // 1. SQLite (bundled C code)
    let t = Instant::now();
    let conn = rusqlite::Connection::open_in_memory().expect("sqlite open");
    let v: String = conn.query_row("select sqlite_version()", [], |r| r.get(0)).expect("sqlite query");
    println!("[1] sqlite {v} ok ({:?})", t.elapsed());

    // 2. tree-sitter + Java grammar (C code)
    let t = Instant::now();
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&tree_sitter_java::LANGUAGE.into()).expect("java grammar");
    let src = "class A { void f(String s) { Runtime.getRuntime().exec(s); } }";
    let tree = parser.parse(src, None).expect("parse");
    println!("[2] tree-sitter-java root = {} ok ({:?})", tree.root_node().kind(), t.elapsed());

    // 3. HTTPS with rustls: HEAD on a public data URL, no project data (ADR-008 D5)
    let t = Instant::now();
    match ureq::head("https://osv-vulnerabilities.storage.googleapis.com/Maven/modified_id.csv").call() {
        Ok(r) => println!("[3] https HEAD status {} ok ({:?})", r.status(), t.elapsed()),
        Err(e) => println!("[3] https FAILED: {e}"),
    }

    // 4. Typst -> PDF, data passed as JSON; hostile strings must render as text
    let t = Instant::now();
    let data = serde_json::json!({
        "project": "#panic(\"injected\") ] [ = not a heading",
        "findings": [
            { "title": "SQL injection #strong[x]", "snippet": "query(\"select * from t where id=\" + id)" },
            { "title": "Hostile: ` $ < > @ * _", "snippet": "#import \"/etc/passwd\"" }
        ]
    });
    let json = serde_json::to_vec(&data).expect("json");
    let fonts = [FONT];
    let engine = TypstEngine::builder()
        .main_file(TEMPLATE)
        .fonts(fonts)
        .with_static_file_resolver([("data.json", json.as_slice())])
        .build();
    let doc = engine.compile().output.expect("typst compile");
    let pdf = typst_pdf::pdf(&doc, &Default::default()).expect("pdf");
    std::fs::write("spike.pdf", &pdf).expect("write pdf");
    println!("[4] typst pdf {} bytes ok ({:?})", pdf.len(), t.elapsed());
}
