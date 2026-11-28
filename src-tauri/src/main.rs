// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn setenv(
        name: *const core::ffi::c_char,
        value: *const core::ffi::c_char,
        overwrite: core::ffi::c_int,
    ) -> core::ffi::c_int;
}

#[cfg(target_os = "linux")]
#[used]
#[link_section = ".init_array"]
static INIT_ENV: extern "C" fn() = {
    extern "C" fn init() {
        unsafe {
            setenv(
                b"WEBKIT_DISABLE_DMABUF_RENDERER\0".as_ptr() as *const core::ffi::c_char,
                b"1\0".as_ptr() as *const core::ffi::c_char,
                0,
            );
            setenv(
                b"WEBKIT_DISABLE_COMPOSITING_MODE\0".as_ptr() as *const core::ffi::c_char,
                b"1\0".as_ptr() as *const core::ffi::c_char,
                0,
            );
        }
    }
    init
};

fn main() {
    cryptsapp_lib::run()
}
