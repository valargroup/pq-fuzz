//! libFuzzer target `nu8x_bridge_abort`: see `nu8x::targets::bridge_abort`.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    nu8x::targets::known::check("nu8x_bridge_abort", &nu8x::targets::bridge_abort(data));
});
