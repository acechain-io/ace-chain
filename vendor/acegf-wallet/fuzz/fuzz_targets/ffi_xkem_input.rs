#![no_main]

use libfuzzer_sys::fuzz_target;
use std::ffi::CString;

fuzz_target!(|data: &[u8]| {
    let Ok(input) = CString::new(data) else {
        return;
    };
    let output = unsafe { acegf::ffi::acegf_encapsulate_for_xkem(input.as_ptr()) };
    if !output.is_null() {
        unsafe { acegf::ffi::acegf_free_string(output) };
    }
});
