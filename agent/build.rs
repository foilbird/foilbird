// SPDX-License-Identifier: Apache-2.0
// Compiles api/proto without protoc (protox) and generates the RPC -> (access
// level, roles) table from the (foilbird.agent.v1alpha1.access) and (foilbird.agent.v1alpha1.roles)
// method options, so the .proto stays the single source of truth for
// authorization. An RPC without a level or without roles fails the build.
use std::{env, fmt::Write, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?).join("../api/proto");
    println!("cargo:rerun-if-changed={}", root.display());

    let mut c = protox::Compiler::new([&root])?;
    c.include_imports(true).include_source_info(false);
    c.open_file("foilbird/agent/v1alpha1/agent.proto")?;
    // Discovery (ADR 0016): the unversioned, frozen service a client asks for the API versions an agent serves
    c.open_file("foilbird/agent/discovery.proto")?;
    let pool = c.descriptor_pool();
    let ext = pool
        .get_extension_by_name("foilbird.agent.v1alpha1.access")
        .ok_or("extension foilbird.agent.v1alpha1.access not found")?;
    let roles_ext = pool
        .get_extension_by_name("foilbird.agent.v1alpha1.roles")
        .ok_or("extension foilbird.agent.v1alpha1.roles not found")?;

    // API version = the package of the one service (foilbird.agent.v1alpha1): reported by the agent (GetInfo.api, header x-foilbird-api)
    // and compared by foilctl, so a client of another package gets "agent API X, foilctl API Y" instead of a bare error.
    // Two services: the versioned NodeAgent (<prefix>.agent.<version>) and Discovery in the unversioned package
    // <prefix>.agent (no method options: any client of the agent's CA may call it, authz.rs).
    let (agents, disc): (Vec<_>, Vec<_>) = pool.services().partition(|s| s.name() == "NodeAgent");
    if agents.len() != 1 || disc.len() != 1 || disc[0].name() != "Discovery" {
        return Err(format!("expected one NodeAgent and one Discovery service, found {:?}", pool.services().map(|s| s.full_name().to_string()).collect::<Vec<_>>()).into());
    }
    let api = agents[0].full_name().rsplit_once('.').map(|(p, _)| p.to_string()).ok_or("service without a package")?;
    let disc_pkg = disc[0].full_name().rsplit_once('.').map(|(p, _)| p.to_string()).ok_or("Discovery without a package")?;
    if api.rsplit_once('.').map(|(p, _)| p) != Some(disc_pkg.as_str()) {
        return Err(format!("Discovery must be in the package of the API without its version: {disc_pkg} vs {api}").into());
    }
    for m in disc[0].methods() {
        if m.options().has_extension(&ext) || m.options().has_extension(&roles_ext) {
            return Err(format!("{}: Discovery carries no access options (any client of the CA)", m.full_name()).into());
        }
    }
    let mut table = format!(
        "pub const API: &str = {api:?};\npub const DISCOVERY: &str = \"/{}/\";\npub const ACCESS: &[(&str, i32, &[i32])] = &[\n",
        disc[0].full_name()
    );
    for svc in agents {
        for m in svc.methods() {
            let opts = m.options();
            if !opts.has_extension(&ext) {
                return Err(format!("{}: no access option", m.full_name()).into());
            }
            let lvl = opts
                .get_extension(&ext)
                .as_enum_number()
                .ok_or("access option is not an enum")?;
            if lvl == 0 {
                return Err(format!("{}: access level UNSPECIFIED", m.full_name()).into());
            }
            let roles: Vec<i32> = if opts.has_extension(&roles_ext) {
                opts.get_extension(&roles_ext)
                    .as_list()
                    .ok_or("roles option is not a list")?
                    .iter()
                    .map(|v| v.as_enum_number().ok_or("role is not an enum"))
                    .collect::<Result<_, _>>()?
            } else {
                Vec::new()
            };
            if roles.is_empty() || roles.contains(&0) {
                return Err(format!("{}: no roles or ROLE_UNSPECIFIED", m.full_name()).into());
            }
            writeln!(table, "    (\"/{}/{}\", {}, &{:?}),", svc.full_name(), m.name(), lvl, roles)?;
        }
    }
    table.push_str("];\n");
    fs::write(PathBuf::from(env::var("OUT_DIR")?).join("access.rs"), table)?;

    // proto3 JSON of every message of the two packages (foilctl -o json|yaml; src/protojson.rs): generated here from the
    // descriptors, so the field names are the .proto's json_name and no runtime crate is needed
    fs::write(PathBuf::from(env::var("OUT_DIR")?).join("protojson.rs"), protojson(&pool)?)?;

    tonic_prost_build::configure()
        .build_client(true)
        .build_server(true)
        .compile_fds(c.file_descriptor_set())?;
    Ok(())
}

/// The Rust module of a package's generated types (src/lib.rs), or None for a package foilctl never prints.
fn rust_module(package: &str) -> Option<&'static str> {
    match package {
        "foilbird.agent.v1alpha1" => Some("crate::pb"),
        "foilbird.agent" => Some("crate::discovery_pb"),
        _ => None,
    }
}

/// A field or oneof name as prost writes the Rust identifier (raw for a keyword).
fn ident(name: &str) -> String {
    const KW: &[&str] = &[
        "as", "async", "await", "box", "break", "const", "continue", "crate", "dyn", "else", "enum", "extern", "false", "fn",
        "for", "gen", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return", "static",
        "struct", "trait", "true", "try", "type", "unsafe", "use", "where", "while", "yield", "abstract", "become", "do",
        "final", "macro", "override", "priv", "typeof", "unsized", "virtual",
    ];
    if KW.contains(&name) { format!("r#{name}") } else { name.to_string() }
}

/// snake_case -> UpperCamelCase (prost: oneof enum and variant names)
fn camel(name: &str) -> String {
    name.split('_').filter(|p| !p.is_empty()).map(|p| p[..1].to_uppercase() + &p[1..]).collect()
}

/// UpperCamelCase -> snake_case (prost: the module of a message's oneof enums)
fn snake(name: &str) -> String {
    let c: Vec<char> = name.chars().collect();
    let mut out = String::new();
    for (i, ch) in c.iter().enumerate() {
        if ch.is_uppercase() {
            let prev_lower = i > 0 && (c[i - 1].is_lowercase() || c[i - 1].is_ascii_digit());
            let acronym_end = i > 0 && c[i - 1].is_uppercase() && c.get(i + 1).is_some_and(|n| n.is_lowercase());
            if prev_lower || acronym_end {
                out.push('_');
            }
            out.extend(ch.to_lowercase());
        } else {
            out.push(*ch);
        }
    }
    out
}

/// The J of one value of field `f`; `v` is an expression of type `&T` (T the Rust type of one element).
fn scalar_j(f: &prost_reflect::FieldDescriptor, v: &str) -> Result<String, String> {
    use prost_reflect::Kind;
    Ok(match f.kind() {
        Kind::String => format!("J::Str(({v}).to_string())"),
        Kind::Bool => format!("J::Bool(*({v}))"),
        Kind::Int32 | Kind::Uint32 | Kind::Sint32 | Kind::Fixed32 | Kind::Sfixed32 => format!("J::Num((*({v})).to_string())"),
        // proto3 JSON: 64-bit integers are strings
        Kind::Int64 | Kind::Uint64 | Kind::Sint64 | Kind::Fixed64 | Kind::Sfixed64 => format!("J::Str((*({v})).to_string())"),
        Kind::Enum(e) => {
            let m = rust_module(e.package_name()).ok_or_else(|| format!("{}: enum of another package", f.full_name()))?;
            if e.parent_message().is_some() {
                return Err(format!("{}: nested enum (add it to protojson in build.rs)", f.full_name()));
            }
            format!("crate::protojson::enum_j({m}::{}::try_from(*({v})).ok().map(|e| e.as_str_name()), *({v}))", e.name())
        }
        Kind::Message(_) => format!("crate::protojson::ToJ::to_j({v})"),
        k => return Err(format!("{}: field kind {k:?} (add it to protojson in build.rs)", f.full_name())),
    })
}

/// `impl ToJ` for every message of the packages in rust_module: every field, unpopulated ones included (a missing
/// message or an unset optional scalar is null), a oneof only as its set member, map entries sorted by key.
fn protojson(pool: &prost_reflect::DescriptorPool) -> Result<String, Box<dyn std::error::Error>> {
    let mut out = String::from("// generated by build.rs (protojson): proto3 JSON of the API messages\n");
    let mut n = 0;
    for m in pool.all_messages() {
        let Some(md) = rust_module(m.package_name()) else { continue };
        if m.is_map_entry() {
            continue; // the entry of a map field: written as a JSON object by its field
        }
        if m.parent_message().is_some() {
            return Err(format!("{}: nested message (add it to protojson in build.rs)", m.full_name()).into());
        }
        n += 1;
        writeln!(out, "impl crate::protojson::ToJ for {md}::{} {{", m.name())?;
        writeln!(out, "    fn to_j(&self) -> crate::protojson::J {{\n        use crate::protojson::J;\n        #[allow(unused_mut)]\n        let mut o: Vec<(String, J)> = Vec::new();")?;
        for f in m.fields() {
            if f.containing_oneof().is_some_and(|o| !o.is_synthetic()) {
                continue; // a real oneof: below
            }
            let x = format!("self.{}", ident(f.name()));
            let e = if f.is_map() {
                let prost_reflect::Kind::Message(entry) = f.kind() else { return Err(format!("{}: map without entry", f.full_name()).into()) };
                if !matches!(entry.map_entry_key_field().kind(), prost_reflect::Kind::String) {
                    return Err(format!("{}: map key is not a string (add it to protojson in build.rs)", f.full_name()).into());
                }
                let val = scalar_j(&entry.map_entry_value_field(), "v")?;
                format!("{{ let mut e: Vec<(String, J)> = {x}.iter().map(|(k, v)| (k.clone(), {val})).collect(); e.sort_by(|a, b| a.0.cmp(&b.0)); J::Obj(e) }}")
            } else if f.is_list() {
                format!("J::Arr({x}.iter().map(|v| {}).collect())", scalar_j(&f, "v")?)
            } else if f.supports_presence() {
                // a message field, or a proto3 optional scalar: Option<T>
                format!("match &{x} {{ Some(v) => {}, None => J::Null }}", scalar_j(&f, "v")?)
            } else {
                scalar_j(&f, &format!("&{x}"))?
            };
            writeln!(out, "        o.push(({:?}.to_string(), {e}));", f.json_name())?;
        }
        for oo in m.oneofs().filter(|o| !o.is_synthetic()) {
            let en = format!("{md}::{}::{}", snake(m.name()), camel(oo.name()));
            writeln!(out, "        match &self.{} {{", ident(oo.name()))?;
            for f in oo.fields() {
                writeln!(out, "            Some({en}::{}(v)) => o.push(({:?}.to_string(), {})),", camel(f.name()), f.json_name(), scalar_j(&f, "v")?)?;
            }
            writeln!(out, "            None => {{}}\n        }}")?;
        }
        writeln!(out, "        J::Obj(o)\n    }}\n}}")?;
    }
    if n == 0 {
        return Err("protojson: no message of the API packages".into());
    }
    Ok(out)
}
