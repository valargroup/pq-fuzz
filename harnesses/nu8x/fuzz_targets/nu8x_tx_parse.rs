//! libFuzzer target `nu8x_tx_parse`: see `nu8x::targets::tx_parse`.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    nu8x::targets::known::check("nu8x_tx_parse", &nu8x::targets::tx_parse(data));
});
