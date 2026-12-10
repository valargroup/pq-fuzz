//! libFuzzer target `nu8x_policy`: see `nu8x::targets::policy`.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    nu8x::targets::known::check("nu8x_policy", &nu8x::targets::policy(data));
});
