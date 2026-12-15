#![no_main]

use aether_ipc::{ClientFrame, ServerFrame, decode_frame_from_slice};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = decode_frame_from_slice::<ClientFrame>(data);
    let _ = decode_frame_from_slice::<ServerFrame>(data);
});
