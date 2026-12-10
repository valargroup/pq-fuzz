//! libFuzzer target `nu8x_coins`: see `nu8x::targets::coins`.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    nu8x::targets::known::check("nu8x_coins", &nu8x::targets::coins(data));
});
