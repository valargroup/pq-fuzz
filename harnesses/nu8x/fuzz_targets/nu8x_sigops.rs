//! libFuzzer target `nu8x_sigops`: see `nu8x::targets::sigops`.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    nu8x::targets::known::check("nu8x_sigops", &nu8x::targets::sigops(data));
});
