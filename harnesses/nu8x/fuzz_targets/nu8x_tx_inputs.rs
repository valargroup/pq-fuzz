//! libFuzzer target `nu8x_tx_inputs`: see `nu8x::targets::tx_inputs`.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    nu8x::targets::known::check("nu8x_tx_inputs", &nu8x::targets::tx_inputs(data));
});
