//! libFuzzer target `nu8x_tx_rules`: see `nu8x::targets::tx_rules`.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    nu8x::targets::known::check("nu8x_tx_rules", &nu8x::targets::tx_rules(data));
});
