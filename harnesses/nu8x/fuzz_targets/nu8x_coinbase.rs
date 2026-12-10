//! libFuzzer target `nu8x_coinbase`: see `nu8x::targets::coinbase`.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    nu8x::targets::known::check("nu8x_coinbase", &nu8x::targets::coinbase(data));
});
