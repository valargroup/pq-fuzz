//! libFuzzer target `nu8x_pq_script`: see `nu8x::targets::pq_script`.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    nu8x::targets::known::check("nu8x_pq_script", &nu8x::targets::pq_script(data));
});
