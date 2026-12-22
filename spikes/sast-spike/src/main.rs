// THROWAWAY spike for P2.7. Answers feasibility questions; not production quality.
use std::{collections::{HashMap, HashSet}, time::Instant};
use tree_sitter::{Node, Parser, Tree};

#[derive(Clone, Debug, PartialEq)]
enum Val { Const(Option<String>), Unknown, Taint(Vec<String>) }
use Val::*;
fn join(a: Val, b: Val) -> Val {
    match (a, b) { (Taint(t), _) | (_, Taint(t)) => Taint(t), (Unknown, _) | (_, Unknown) => Unknown, (Const(x), Const(y)) => Const(if x == y { x } else { None }) }
}
type Env = HashMap<String, (Val, String)>; // name -> value, simple type
struct File { path: String, src: String, tree: Tree, declared: HashSet<String>, imports: HashSet<String> }
#[derive(Clone, Copy)] struct Method<'a> { f: usize, node: Node<'a>, class: Node<'a> }
struct Cx<'a> {
    files: &'a [File],
    methods: HashMap<(String, String, usize), Method<'a>>, // class, name, arity
    fields: HashMap<(String, String), (String, Val)>,
    impls: HashMap<String, Vec<String>>,
    records: HashMap<(String, String), String>, classes: HashSet<String>,
    out: HashMap<(String, usize), (u8, String, Vec<String>)>, // 1 safe, 2 pattern, 3 flow
    memo: HashMap<(usize, Vec<u8>), (Val, String)>, use_memo: bool, steps: u64, max_steps: u64, depth: usize, hit_limit: bool,
}
fn tx<'s>(f: &'s File, n: Node) -> &'s str { &f.src[n.byte_range()] }
fn fld<'a>(n: Node<'a>, s: &str) -> Option<Node<'a>> { n.child_by_field_name(s) }
fn kids<'a>(n: Node<'a>) -> Vec<Node<'a>> { let mut c = n.walk(); n.named_children(&mut c).filter(|k| !k.is_extra()).collect() }
fn all<'a>(n: Node<'a>, k: &str, out: &mut Vec<Node<'a>>) { if n.kind() == k { out.push(n) } for c in kids(n) { all(c, k, out) } }
fn simple(t: &str) -> String { t.split('<').next().unwrap().rsplit('.').next().unwrap().trim().to_string() }
fn scalar(t: &str) -> bool { ["int", "long", "short", "byte", "boolean", "double", "float", "char", "Integer", "Long", "Boolean", "UUID"].contains(&t) }
/// Is `name` the library class `pkg.name` here? Imports, wildcard, `import module`, or fully qualified.
fn is_lib(cx: &Cx, f: &File, written: &str, pkg: &str, name: &str) -> bool {
    if written == format!("{pkg}.{name}") { return true }
    if written != name { return false }
    if f.declared.contains(name) { return false } // declared in this file: wins over imports
    let has = |w: String| f.imports.contains(&w);
    has(format!("import {pkg}.{name};")) || (!cx.classes.contains(name) && (has(format!("import {pkg}.*;")) || (pkg == "java.sql" && has("import module java.sql;".into()))))
}
const SOURCES: [(&str, &str); 7] = [("org.springframework.web.bind.annotation", "RequestParam"), ("org.springframework.web.bind.annotation", "PathVariable"), ("org.springframework.web.bind.annotation", "RequestBody"), ("io.micronaut.http.annotation", "QueryValue"), ("io.micronaut.http.annotation", "PathVariable"), ("io.micronaut.http.annotation", "Body"), ("io.micronaut.http.annotation", "Header")];
const SINKS: [(&str, &str, &[&str]); 3] = [
    ("org.springframework.jdbc.core", "JdbcTemplate", &["query", "queryForList", "queryForObject", "queryForMap", "update", "execute", "batchUpdate"]),
    ("java.sql", "Statement", &["executeQuery", "executeUpdate", "execute", "addBatch"]),
    ("java.sql", "Connection", &["prepareStatement", "prepareCall"])];

impl<'a> Cx<'a> {
    fn at(&self, f: usize, n: Node, what: &str) -> String { format!("{}:{} {what} `{}`", self.files[f].path.rsplit('/').next().unwrap(), n.start_position().row + 1, tx(&self.files[f], n).chars().take(50).collect::<String>().replace('\n', " ")) }
    fn var(&self, m: Method, env: &Env, name: &str) -> (Val, String) {
        if let Some(v) = env.get(name) { return v.clone() }
        let mut c = Some(m.class);
        while let Some(k) = c {
            if let Some(n) = fld(k, "name") && let Some((t, v)) = self.fields.get(&(tx(&self.files[m.f], n).into(), name.into())) { return (v.clone(), t.clone()) }
            c = k.parent();
        }
        (Unknown, name.into()) // maybe a class name
    }
    fn eval(&mut self, m: Method<'a>, env: &mut Env, n: Node<'a>) -> (Val, String) {
        self.steps += 1;
        if self.steps > self.max_steps { self.hit_limit = true; return (Unknown, "?".into()) }
        let f = &self.files[m.f]; let q = || "?".to_string();
        match n.kind() {
            "string_literal" => (Const(Some(tx(f, n).trim_matches('"').into())), "String".into()),
            k if k.ends_with("_literal") || k == "true" || k == "false" => (Const(None), "int".into()),
            "identifier" => self.var(m, env, tx(f, n)),
            "field_access" => { let name = tx(f, fld(n, "field").unwrap()); if tx(f, fld(n, "object").unwrap()) == "this" { self.var(m, &Env::new(), name) } else { (Unknown, q()) } }
            "binary_expression" => {
                let (a, ta) = self.eval(m, env, fld(n, "left").unwrap()); let (b, tb) = self.eval(m, env, fld(n, "right").unwrap());
                if tx(f, fld(n, "operator").unwrap()) == "+" && !(scalar(&ta) && scalar(&tb)) { let v = join(if scalar(&ta) { Const(None) } else { a }, if scalar(&tb) { Const(None) } else { b }); (v, "String".into()) } else { (Const(None), "int".into()) }
            }
            "ternary_expression" => { self.eval(m, env, fld(n, "condition").unwrap()); let (a, t) = self.eval(m, env, fld(n, "consequence").unwrap()); let (b, _) = self.eval(m, env, fld(n, "alternative").unwrap()); (join(a, b), t) }
            "cast_expression" => { let v = self.eval(m, env, fld(n, "value").unwrap()).0; (v, simple(tx(f, fld(n, "type").unwrap()))) }
            "assignment_expression" => {
                let r = self.eval(m, env, fld(n, "right").unwrap()); let l = fld(n, "left").unwrap(); let name = tx(f, l).to_string();
                if l.kind() == "identifier" { let old = env.get(&name).cloned(); let t = old.as_ref().map_or(r.1.clone(), |o| o.1.clone()); let v = if tx(f, fld(n, "operator").unwrap()) == "=" { r.0.clone() } else { join(old.map_or(Unknown, |o| o.0), r.0.clone()) }; env.insert(name, (v, t)); }
                r
            }
            "object_creation_expression" => {
                let t = simple(tx(f, fld(n, "type").unwrap())); let mut v = Const(None);
                for a in kids(fld(n, "arguments").unwrap()) { v = join(v, self.eval(m, env, a).0) } (v, t)
            }
            "lambda_expression" => { (Unknown, "lambda".into()) }
            "switch_expression" => {
                self.eval(m, env, fld(n, "condition").unwrap()); let mut v: Option<Val> = None; let base = env.clone();
                for r in kids(fld(n, "body").unwrap()) { let mut e = base.clone(); for k in kids(r) { if k.kind() == "switch_label" { continue }
                    let x = if k.kind() == "expression_statement" { self.eval(m, &mut e, kids(k)[0]).0 } else { self.stmt(m, &mut e, k); let mut y = vec![]; all(k, "yield_statement", &mut y); if y.is_empty() { continue } y.into_iter().fold(Const(None), |a, s| join(a, self.eval(m, &mut e, kids(s)[0]).0)) };
                    v = Some(match v { None => x, Some(o) => join(o, x) }) } for (k, x) in e { let o = env.get(&k).cloned(); if let Some(o) = o { env.insert(k, (join(o.0, x.0), o.1)); } } }
                (v.unwrap_or(Unknown), "String".into())
            }
            "method_invocation" => self.call(m, env, n),
            _ => { let mut v = Const(None); let ks = kids(n); let one = ks.len() == 1; let mut t = q(); for k in ks { let r = self.eval(m, env, k); v = join(v, r.0); if one { t = r.1 } } if n.named_child_count() == 0 { v = Unknown } (v, t) }
        }
    }
    fn call(&mut self, m: Method<'a>, env: &mut Env, n: Node<'a>) -> (Val, String) {
        let files = self.files; let f = &files[m.f]; let name = tx(f, fld(n, "name").unwrap()).to_string();
        let args = kids(fld(n, "arguments").unwrap());
        let own = fld(m.class, "name").map_or("", |c| tx(f, c)).to_string();
        let (rv, rt) = match fld(n, "object") { None => (Const(None), own), Some(o) if o.kind() == "this" => (Const(None), own), Some(o) => self.eval(m, env, o) };
        let vals: Vec<(Val, String)> = args.iter().map(|a| self.eval(m, env, *a)).collect();
        for a in &args { if a.kind() == "lambda_expression" { // parameter carries whatever the receiver carries
            let mut e = env.clone(); if let Some(p) = fld(*a, "parameters") { let mut ids = vec![]; all(p, "identifier", &mut ids); for i in ids { e.insert(tx(f, i).into(), (rv.clone(), "?".into())); } }
            let b = fld(*a, "body").unwrap(); if b.kind() == "block" { self.stmt(m, &mut e, b); } else { self.eval(m, &mut e, b); } } }
        for (pkg, class, ms) in SINKS { if ms.contains(&name.as_str()) && is_lib(self, f, &rt, pkg, class) && let Some((v, _)) = vals.first() {
            let (score, tr) = match v { Const(_) => (1, vec![]), Unknown => (2, vec![]), Taint(t) => { let mut t = t.clone(); t.push(self.at(m.f, n, "sink")); (3, t) } };
            let e = self.out.entry((f.path.clone(), n.end_position().row + 1)).or_insert((0, name.clone(), vec![])); if score > e.0 { *e = (score, name.clone(), tr) } } }
        // project code: follow it
        let mut targets = vec![rt.clone()]; if let Some(i) = self.impls.get(&rt) { targets.extend(i.clone()) }
        let mut res: Option<(Val, String)> = None;
        for t in targets { if let Some(&c) = self.methods.get(&(t.clone(), name.clone(), args.len())) && let Some(body) = fld(c.node, "body") {
            let key = (c.node.id(), vals.iter().map(|v| match v.0 { Const(_) => 0, Unknown => 1, Taint(_) => 2 }).collect::<Vec<u8>>());
            if self.use_memo && let Some(r) = self.memo.get(&key) { let r = r.clone(); res = Some((res.map_or(r.0.clone(), |o| join(o.0, r.0.clone())), r.1)); continue }
            if self.depth >= 8 { self.hit_limit = true; return (Unknown, "?".into()) }
            let mut e = Env::new();
            for (p, v) in params(c.node).into_iter().zip(&vals) { let ty = simple(tx(&files[c.f], fld(p, "type").unwrap())); let nm = tx(&files[c.f], fld(p, "name").unwrap());
                let v = match &v.0 { Taint(t) => { let mut t = t.clone(); t.push(self.at(m.f, n, "call")); Taint(t) } o => o.clone() }; e.insert(nm.into(), (if scalar(&ty) { Const(None) } else { v }, ty)); }
            self.depth += 1; let r = self.stmt(c, &mut e, body); self.depth -= 1;
            let ty = fld(c.node, "type").map_or("?".into(), |t| simple(tx(&files[c.f], t)));
            let r = r.unwrap_or(Const(None)); self.memo.insert(key, (r.clone(), ty.clone())); res = Some((res.map_or(r.clone(), |o| join(o.0, r)), ty));
        } }
        if let Some(r) = res { return r }
        if let Some(t) = self.records.get(&(rt.clone(), name.clone())) { return (if scalar(t) { Const(None) } else { rv }, t.clone()) }
        // library code: small model
        if name.starts_with("parse") || ["length", "size", "equals", "isEmpty", "contains", "matches", "startsWith"].contains(&name.as_str()) { return (Const(None), "int".into()) }
        let ty = match name.as_str() { "createStatement" => "Statement", "getConnection" => "Connection", "prepareStatement" => "PreparedStatement", "formatted" | "format" | "toString" | "strip" | "trim" => "String", "append" => "StringBuilder", _ => "?" };
        let arg = vals.into_iter().map(|v| v.0).fold(Const(None), join);
        let class_recv = fld(n, "object").is_some_and(|o| o.kind() == "identifier" && tx(f, o).starts_with(char::is_uppercase));
        let v = join(if class_recv { Const(None) } else { rv }, arg);
        if matches!(name.as_str(), "append" | "insert" | "add" | "put") { let mut o = fld(n, "object"); while let Some(x) = o { if x.kind() == "identifier" { if let Some(e) = env.get_mut(tx(f, x)) { e.0 = join(e.0.clone(), v.clone()) } } o = fld(x, "object") } }
        (v, ty.into())
    }
    /// Returns the joined value of `return` statements below this statement.
    fn stmt(&mut self, m: Method<'a>, env: &mut Env, n: Node<'a>) -> Option<Val> {
        let f = &self.files[m.f]; let mut ret: Option<Val> = None;
        let mut add = |r: Option<Val>| if let Some(v) = r { ret = Some(match ret.take() { None => v, Some(o) => join(o, v) }) };
        match n.kind() {
            "return_statement" => { let v = kids(n).first().map(|e| self.eval(m, env, *e).0); add(v) }
            "local_variable_declaration" | "resource" => {
                let ty = fld(n, "type").map_or("?".into(), |t| simple(tx(f, t))); let mut ds = vec![]; if n.kind() == "resource" { ds.push(n) } else { ds = kids(n).into_iter().filter(|k| k.kind() == "variable_declarator").collect() }
                for d in ds { let Some(name) = fld(d, "name") else { continue }; let (v, t) = fld(d, "value").map_or((Const(None), "?".into()), |x| self.eval(m, env, x)); let ty = if ty == "var" { t } else { ty.clone() }; let v = if scalar(&ty) { Const(None) } else { v }; env.insert(tx(f, name).into(), (v, ty)); }
            }
            "if_statement" => { self.eval(m, env, fld(n, "condition").unwrap()); let mut a = env.clone(); let mut b = env.clone(); let r = self.stmt(m, &mut a, fld(n, "consequence").unwrap()); add(r); if let Some(x) = fld(n, "alternative") { let r = self.stmt(m, &mut b, x); add(r) } for (k, v) in a { let o = b.remove(&k); env.insert(k, match o { Some(o) => (join(v.0, o.0), v.1), None => v }); } }
            "for_statement" | "while_statement" | "do_statement" | "enhanced_for_statement" => {
                if let (Some(nm), Some(v)) = (fld(n, "name"), fld(n, "value")) { let x = self.eval(m, env, v).0; env.insert(tx(f, nm).into(), (x, simple(tx(f, fld(n, "type").unwrap())))); }
                for _ in 0..3 { let mut e = env.clone(); for k in kids(n) { let r = self.stmt(m, &mut e, k); add(r) } for (k, v) in e { let o = env.get(&k).cloned(); env.insert(k, match o { Some(o) => (join(o.0, v.0), o.1), None => v }); } }
            }
            "expression_statement" => { self.eval(m, env, kids(n)[0]); }
            k if k.ends_with("_expression") || k == "method_invocation" => { self.eval(m, env, n); }
            _ => for k in kids(n) { let r = self.stmt(m, env, k); add(r) }
        }
        ret
    }
}
fn params<'a>(m: Node<'a>) -> Vec<Node<'a>> { fld(m, "parameters").map_or(vec![], |p| kids(p).into_iter().filter(|k| k.kind() == "formal_parameter").collect()) }

/// JLS §3.3: `\uXXXX` is translated before tokens exist. Only when the backslash is not itself escaped.
fn unescape(s: &str) -> String {
    let b: Vec<char> = s.chars().collect(); let (mut o, mut i) = (String::new(), 0);
    while i < b.len() { if b[i] == '\\' { let mut j = i + 1; while j < b.len() && b[j] == 'u' { j += 1 } if j > i + 1 && j + 4 <= b.len() && let Some(c) = u32::from_str_radix(&b[j..j + 4].iter().collect::<String>(), 16).ok().and_then(char::from_u32).filter(|c| matches!(c, ' '..='~' | '\n' | '\r' | '\t')) { o.push(c); i = j + 4; continue } o.push('\\'); if let Some(c) = b.get(i + 1) { o.push(*c) } i += 2; continue } o.push(b[i]); i += 1 }
    o
}
fn errs(n: Node, s: &str, out: &mut Vec<String>) { if n.is_error() || n.is_missing() { out.push(format!("{}:{} {} {:?}", n.start_position().row + 1, n.start_position().column + 1, if n.is_missing() { "MISSING" } else { "ERROR" }, s[n.byte_range()].chars().take(40).collect::<String>())) } let mut c = n.walk(); for k in n.children(&mut c) { errs(k, s, out) } }

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect(); let (mode, rest) = a.split_first().unwrap(); let raw = rest.iter().any(|x| x == "--raw"); let quiet = rest.iter().any(|x| x == "--quiet");
    let mut p = Parser::new(); p.set_language(&tree_sitter_java::LANGUAGE.into()).unwrap(); let t0 = Instant::now();
    let files: Vec<File> = rest.iter().filter(|x| !x.starts_with("--")).map(|path| { let s = std::fs::read_to_string(path).unwrap(); let src = if raw { s } else { unescape(&s) }; let tree = p.parse(&src, None).unwrap();
        let imports = src.lines().map(str::trim).filter(|l| l.starts_with("import ")).map(String::from).collect();
        let mut f = File { path: path.clone(), src, tree, declared: HashSet::new(), imports };
        if mode != "syntax" && mode != "depth" { let mut here = vec![]; for k in ["class_declaration", "interface_declaration", "record_declaration"] { all(f.tree.root_node(), k, &mut here) } let d = here.iter().filter_map(|c| fld(*c, "name")).map(|n| tx(&f, n).to_string()).collect(); f.declared = d; } f }).collect();
    let parsed = t0.elapsed();
    if mode == "depth" { for f in &files { // iterative walk: no recursion
        let mut c = f.tree.walk(); let (mut d, mut max, mut bad, mut n) = (0u32, 0u32, 0u32, 0u64);
        'w: loop { n += 1; max = max.max(d); if c.node().is_error() || c.node().is_missing() { bad += 1 } if c.goto_first_child() { d += 1; continue } while !c.goto_next_sibling() { if !c.goto_parent() { break 'w } d -= 1 } }
        if bad > 0 || !quiet { println!("depth {max} nodes {n} errors {bad} {}", f.path) } } println!("files {} time {:?}", files.len(), t0.elapsed()); return }
    if mode == "syntax" { for f in &files { let mut o = vec![]; errs(f.tree.root_node(), &f.src, &mut o); println!("{} {}", if o.is_empty() { "ok   " } else { "ERROR" }, f.path); for e in o.iter().take(4) { println!("        {e}") } } return }
    let mut cx = Cx { files: &files, methods: HashMap::new(), fields: HashMap::new(), impls: HashMap::new(), records: HashMap::new(), classes: HashSet::new(), out: HashMap::new(), memo: HashMap::new(), use_memo: !rest.iter().any(|x| x == "--no-memo"), steps: 0, max_steps: 2_000_000, depth: 0, hit_limit: false };
    let mut order = vec![];
    for (i, f) in files.iter().enumerate() { for kind in ["class_declaration", "interface_declaration", "record_declaration"] { let mut cs = vec![]; all(f.tree.root_node(), kind, &mut cs); for c in cs {
        let cn = tx(f, fld(c, "name").unwrap()).to_string(); if c.parent().is_some_and(|p| p.kind() == "program") { cx.classes.insert(cn.clone()); }
        if kind == "record_declaration" { for q in params(c) { cx.records.insert((cn.clone(), tx(f, fld(q, "name").unwrap()).into()), simple(tx(f, fld(q, "type").unwrap()))); } }
        if let Some(s) = fld(c, "interfaces") { let mut ts = vec![]; all(s, "type_identifier", &mut ts); for t in ts { cx.impls.entry(tx(f, t).into()).or_default().push(cn.clone()) } }
        for d in kids(fld(c, "body").unwrap()) { match d.kind() {
            "method_declaration" => { let m = Method { f: i, node: d, class: c }; cx.methods.insert((cn.clone(), tx(f, fld(d, "name").unwrap()).into(), params(d).len()), m); order.push(m) }
            "field_declaration" => { let fin = kids(d).first().is_some_and(|k| k.kind() == "modifiers" && tx(f, *k).contains("final")); for v in kids(d).into_iter().filter(|k| k.kind() == "variable_declarator") { let lit = fld(v, "value").filter(|x| fin && x.kind() == "string_literal").map(|x| tx(f, x).trim_matches('"').to_string()); cx.fields.insert((cn.clone(), tx(f, fld(v, "name").unwrap()).into()), (simple(tx(f, fld(d, "type").unwrap())), lit.map_or(Unknown, |l| Const(Some(l))))); } }
            _ => {} } }
    } } }
    if mode == "pattern" { for (i, f) in files.iter().enumerate() {
        let mut cs = vec![]; all(f.tree.root_node(), "method_invocation", &mut cs);
        for c in cs { let Some(o) = fld(c, "object") else { continue }; if tx(f, fld(c, "name").unwrap()) == "getInstance" && is_lib(&cx, f, tx(f, o), "java.security", "MessageDigest") {
            let mut cl = c; while !cl.kind().ends_with("class_declaration") { cl = cl.parent().unwrap() }
            let m = Method { f: i, node: c, class: cl }; let arg = kids(fld(c, "arguments").unwrap())[0]; if let Const(Some(v)) = cx.eval(m, &mut Env::new(), arg).0 && ["MD5", "SHA-1", "SHA1", "MD2"].contains(&v.to_uppercase().as_str()) { cx.out.insert((f.path.clone(), c.start_position().row + 1), (3, format!("weak hash {v}"), vec![])); } } }
        let mut ns = vec![]; all(f.tree.root_node(), "object_creation_expression", &mut ns);
        for c in ns { if is_lib(&cx, f, tx(f, fld(c, "type").unwrap()), "java.util", "Random") { cx.out.insert((f.path.clone(), c.start_position().row + 1), (3, "java.util.Random".into(), vec![])); } }
    } } else { for m in order { let f = &files[m.f]; let mut e = Env::new();
        for q in params(m.node) { let ty = simple(tx(f, fld(q, "type").unwrap())); let mut an = vec![]; all(q, "marker_annotation", &mut an); all(q, "annotation", &mut an);
            let src = an.iter().any(|x| { let w = tx(f, fld(*x, "name").unwrap()); SOURCES.iter().any(|(p, n)| is_lib(&cx, f, w, p, n)) });
            e.insert(tx(f, fld(q, "name").unwrap()).into(), (if scalar(&ty) { Const(None) } else if src { Taint(vec![cx.at(m.f, q, "source")]) } else { Unknown }, ty)); }
        if let Some(b) = fld(m.node, "body") { cx.stmt(m, &mut e, b); } } }
    let total = t0.elapsed(); let name = ["none", "safe", "PATTERN", "FLOW"]; let mut tally: HashMap<(String, &str), u32> = HashMap::new();
    for f in &files { for (i, l) in f.src.lines().enumerate() { let truth = ["vuln", "safe", "unknown"].into_iter().find(|t| l.trim_end().ends_with(&format!("// {t}"))); let got = cx.out.get(&(f.path.clone(), i + 1));
        if truth.is_none() && got.is_none() { continue } let g = name[got.map_or(0, |g| g.0) as usize]; if let Some(t) = truth { *tally.entry((t.into(), g)).or_default() += 1 }
        if !quiet { println!("{:7} truth={:8} {}:{}", g, truth.unwrap_or("-"), f.path.rsplit('/').next().unwrap(), i + 1); if let Some(g) = got { for s in &g.2 { println!("            {s}") } } } } }
    let mut t: Vec<_> = tally.into_iter().collect(); t.sort(); println!("tally {t:?}");
    println!("files {} bytes {} parse {parsed:?} total {total:?} steps {} limit_hit {}", files.len(), files.iter().map(|f| f.src.len()).sum::<usize>(), cx.steps, cx.hit_limit);
}
