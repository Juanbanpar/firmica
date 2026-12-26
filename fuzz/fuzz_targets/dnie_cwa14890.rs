#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    let _ = firmica_fuzz::dnie_cwa14890(data);
});
