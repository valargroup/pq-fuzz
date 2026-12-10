//! libFuzzer target `nu8x_sighash`: see `nu8x::targets::sighash`.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    nu8x::targets::known::check("nu8x_sighash", &nu8x::targets::sighash(data));
});
