//! libFuzzer target `nu8x_legacy_script`: see `nu8x::targets::legacy_script`.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    nu8x::targets::known::check("nu8x_legacy_script", &nu8x::targets::legacy_script(data));
});
