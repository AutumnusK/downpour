#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;

const MAX_INPUT_BYTES: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    std::hint::black_box(downpour::fuzzing::content_range(data));
});
