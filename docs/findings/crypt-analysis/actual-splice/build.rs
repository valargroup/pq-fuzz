use std::{env, fs, path::PathBuf};

fn main() {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let source = manifest.join("../../../../../../../../bonsai.port-erase/ledger/src");
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap());

    let scheme_path = source.join("scheme.rs");
    let scheme = fs::read_to_string(&scheme_path).unwrap();
    let scheme = scheme.replacen("//!", "//", 1);
    let scheme = scheme.replace(
        "    fn f(&self, address: &impl Address, value: &Node) -> Node {\n        Array(self.short.hash(&address.compressed().0, &value.0))\n    }",
        "    fn f(&self, address: &impl Address, value: &Node) -> Node {\n        let compressed = address.compressed();\n        let mut node = Array(self.short.hash(&compressed.0, &value.0));\n        crate::fault::tap(&compressed.0, &mut node.0);\n        node\n    }",
    );
    let scheme = scheme.replace(
        "    fn h(&self, address: &impl Address, left: &Node, right: &Node) -> Node {\n        Array(\n            self.short\n                .hash(&address.compressed().0, [left.0, right.0].as_flattened()),\n        )\n    }",
        "    fn h(&self, address: &impl Address, left: &Node, right: &Node) -> Node {\n        let compressed = address.compressed();\n        let mut node = Array(\n            self.short\n                .hash(&compressed.0, [left.0, right.0].as_flattened()),\n        );\n        crate::fault::tap(&compressed.0, &mut node.0);\n        node\n    }",
    );
    let scheme = scheme.replace(
        "        Array(digest[..N].try_into().unwrap())\n    }\n    /// The secret start of chain",
        "        let mut node = Array(digest[..N].try_into().unwrap());\n        crate::fault::tap(&address.compressed().0, &mut node.0);\n        node\n    }\n    /// The secret start of chain",
    );
    let scheme = scheme.replace(
        "        if !path_piece {\n            self.message = key.wots_sign(&address, &self.message, &mut out[..WOTS_BYTES])?;",
        "        if !path_piece {\n            crate::fault::capture_wots_message(layer, &self.message.0);\n            self.message = key.wots_sign(&address, &self.message, &mut out[..WOTS_BYTES])?;",
    );
    if scheme.matches("crate::fault::tap").count() != 3 {
        panic!("failed to instrument the three Ledger hash functions");
    }
    if scheme.matches("crate::fault::capture_wots_message").count() != 1 {
        panic!("failed to instrument the Ledger WOTS message");
    }
    fs::write(output.join("scheme.rs"), scheme).unwrap();

    for name in ["bench.rs", "cache_tag.rs", "lower_cache.rs"] {
        let input = source.join("scheme").join(name);
        fs::copy(&input, output.join(name)).unwrap();
        println!("cargo:rerun-if-changed={}", input.display());
    }
    let fast_path = source.join("scheme/fast.rs");
    let fast = fs::read_to_string(&fast_path).unwrap();
    let fast = fast.replace(
        "fn thumb_rounds(v: &mut [u32; 16], m: &[u32; 16]) {\n    // SAFETY: both arrays contain 16 aligned words. The 160 public schedule\n    // offsets are multiples of four in 0..=60. Only v is written and the\n    // routine retains no pointers.\n    unsafe {\n        b2s_rounds(v, m, &OFFSETS);\n    }\n}",
        "fn thumb_rounds(v: &mut [u32; 16], m: &[u32; 16]) {\n    rounds(v, m);\n}",
    );
    let fast = fast.replacen(
        "#[cfg(feature = \"bench\")]\n#[inline(never)]\nfn rounds",
        "#[inline(never)]\nfn rounds",
        1,
    );
    let fast = fast.replace(
        "core::arch::global_asm!(include_str!(\"rounds.S\"), options(raw));\nextern \"C\" {\n    fn b2s_rounds(v: &mut [u32; 16], m: &[u32; 16], offsets: &[[u8; 16]; 10]);\n}\n",
        "",
    );
    if fast.contains("b2s_rounds") || fast.contains("global_asm") {
        panic!("failed to select the portable BLAKE2s rounds for the host harness");
    }
    fs::write(output.join("fast.rs"), fast).unwrap();
    println!("cargo:rerun-if-changed={}", fast_path.display());
    println!("cargo:rerun-if-changed={}", scheme_path.display());
}
