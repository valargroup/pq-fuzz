//! libFuzzer target `nu8x_wallet_build`: see `nu8x::targets::wallet_build`.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    nu8x::targets::known::check("nu8x_wallet_build", &nu8x::targets::wallet_build(data));
});
