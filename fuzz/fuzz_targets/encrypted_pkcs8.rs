#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    firmica_key_worker::fuzzing::encrypted_pkcs8(input);
});
