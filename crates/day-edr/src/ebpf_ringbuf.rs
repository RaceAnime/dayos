//! Real `libbpf` ring buffer integration for DayOS `day-edr`.
//! Struct layout (`RawEdrEvent`) matches `security/edr/dayos_edr.bpf.c` byte-for-byte.
//!
//! Compile with real libbpf linking:
//!   cargo build --release -p day-edr --features libbpf
//! Without `--features libbpf`, provides the zero-dependency ringbuf decoder & SIGSTOP logic.

use crate::ThreatEvent;

#[cfg_attr(not(feature = "libbpf"), allow(dead_code))]
pub const EVT_PTRACE_INJECT: u32 = 1;
#[cfg_attr(not(feature = "libbpf"), allow(dead_code))]
pub const EVT_MPROTECT_RWX: u32 = 2;
#[cfg_attr(not(feature = "libbpf"), allow(dead_code))]
pub const EVT_WRITE_BURST: u32 = 3;
#[cfg_attr(not(feature = "libbpf"), allow(dead_code))]
pub const EVT_RENAME_BURST: u32 = 4;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RawEdrEvent {
    pub ts_ns: u64,
    pub pid: u32,
    pub tgid: u32,
    pub uid: u32,
    pub kind: u32,
    pub arg0: u64,
    pub arg1: u64,
    pub comm: [u8; 16],
}

#[cfg_attr(not(feature = "libbpf"), allow(dead_code))]
impl RawEdrEvent {
    pub fn comm_str(&self) -> String {
        let end = self.comm.iter().position(|&b| b == 0).unwrap_or(self.comm.len());
        String::from_utf8_lossy(&self.comm[..end]).into_owned()
    }

    pub fn to_threat_event(&self) -> Option<ThreatEvent> {
        let comm = self.comm_str();
        match self.kind {
            EVT_PTRACE_INJECT => Some(ThreatEvent::PtraceInject {
                pid: self.tgid,
                comm,
                target_pid: self.arg1 as u32,
            }),
            EVT_MPROTECT_RWX => Some(ThreatEvent::MprotectRwx {
                pid: self.tgid,
                comm: comm.clone(),
                in_wine_jit: comm.contains("wine") || comm.contains("proton"),
            }),
            EVT_RENAME_BURST | EVT_WRITE_BURST => Some(ThreatEvent::RenameBurst {
                pid: self.tgid,
                comm,
                count_2s: self.arg0 as u32,
            }),
            _ => None,
        }
    }

    /// Decode raw ringbuf bytes safely (verifies exact ABI length).
    pub fn decode_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < core::mem::size_of::<Self>() {
            return None;
        }
        let mut evt = core::mem::MaybeUninit::<Self>::uninit();
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                evt.as_mut_ptr() as *mut u8,
                core::mem::size_of::<Self>(),
            );
            Some(evt.assume_init())
        }
    }
}

#[cfg(feature = "libbpf")]
pub mod live {
    use super::*;
    use core::ffi::{c_char, c_int, c_void};
    use std::ffi::CString;

    type RingBufferSampleFn = extern "C" fn(ctx: *mut c_void, data: *mut c_void, size: usize) -> c_int;

    #[link(name = "bpf")]
    extern "C" {
        fn bpf_object__open_file(path: *const c_char, opts: *const c_void) -> *mut c_void;
        fn bpf_object__load(obj: *mut c_void) -> c_int;
        fn bpf_object__close(obj: *mut c_void);
        fn bpf_object__find_map_fd_by_name(obj: *mut c_void, name: *const c_char) -> c_int;
        fn ring_buffer__new(map_fd: c_int, sample_cb: RingBufferSampleFn, ctx: *mut c_void, opts: *const c_void) -> *mut c_void;
        fn ring_buffer__poll(rb: *mut c_void, timeout_ms: c_int) -> c_int;
        fn ring_buffer__free(rb: *mut c_void);
    }

    #[cfg(unix)]
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }

    const SIGSTOP: i32 = 19;

    extern "C" fn handle_sample(_ctx: *mut c_void, data: *mut c_void, size: usize) -> c_int {
        let slice = unsafe { core::slice::from_raw_parts(data as *const u8, size) };
        if let Some(raw) = RawEdrEvent::decode_bytes(slice) {
            if let Some(evt) = raw.to_threat_event() {
                let d = crate::evaluate(&evt);
                println!("[eBPF-ringbuf] [{}] score={} {}", d.action, d.score, d.reason);
                if d.action == "SIGSTOP_PROMPT" && raw.tgid > 1 {
                    unsafe {
                        // Freeze process immediately; UI prompt lets user kill or resume.
                        let _ = kill(raw.tgid as i32, SIGSTOP);
                    }
                }
            }
        }
        0
    }

    /// Open a compiled `.bpf.o`, attach to `edr_events` ring buffer, and poll events.
    pub fn run_ringbuf_loop(bpf_obj_path: &str, max_polls: Option<usize>) -> Result<(), String> {
        let c_path = CString::new(bpf_obj_path).map_err(|e| e.to_string())?;
        let map_name = CString::new("edr_events").unwrap();
        unsafe {
            let obj = bpf_object__open_file(c_path.as_ptr(), core::ptr::null());
            if obj.is_null() {
                return Err(format!("bpf_object__open_file failed for {bpf_obj_path}"));
            }
            if bpf_object__load(obj) != 0 {
                bpf_object__close(obj);
                return Err("bpf_object__load failed (requires CAP_BPF/root & matching kernel)".into());
            }
            let map_fd = bpf_object__find_map_fd_by_name(obj, map_name.as_ptr());
            if map_fd < 0 {
                bpf_object__close(obj);
                return Err("ringbuf map 'edr_events' not found".into());
            }
            let rb = ring_buffer__new(map_fd, handle_sample, core::ptr::null_mut(), core::ptr::null());
            if rb.is_null() {
                bpf_object__close(obj);
                return Err("ring_buffer__new failed".into());
            }
            println!("[day-edr] Attached to libbpf ringbuf 'edr_events' ({bpf_obj_path})");
            let mut polls = 0usize;
            loop {
                let rc = ring_buffer__poll(rb, 250);
                if rc < 0 {
                    break;
                }
                polls += 1;
                if let Some(limit) = max_polls {
                    if polls >= limit {
                        break;
                    }
                }
            }
            ring_buffer__free(rb);
            bpf_object__close(obj);
        }
        Ok(())
    }
}

#[cfg(not(feature = "libbpf"))]
pub mod live {
    pub fn run_ringbuf_loop(bpf_obj_path: &str, _max_polls: Option<usize>) -> Result<(), String> {
        Err(format!(
            "day-edr built without 'libbpf' feature (target object: {bpf_obj_path}). Rebuild with: cargo build -p day-edr --features libbpf"
        ))
    }
}
