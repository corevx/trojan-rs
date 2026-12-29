#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    trojan_proto::fuzz_entries::fuzz_reverse_frame(data);
});
