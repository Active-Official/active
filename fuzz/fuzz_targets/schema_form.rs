#![no_main]

use libfuzzer_sys::fuzz_target;

// The retained schema-form decoder is a fail-closed parse surface: arbitrary
// bytes must either rebuild a module or be refused, never panic.
fuzz_target!(|data: &[u8]| {
    let _ = active_core::convert::schema_extract::module_from_schema_form(data);
});
