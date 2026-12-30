//! day-edr — DayOS Zero-Trust Behavioral Anti-Malware Policy Engine
//! Evaluates eBPF telemetry events from dayos_edr.bpf.c (via live libbpf ringbuf
//! when built with `--features libbpf`, or simulated/decoded input) and emits
//! enforcement actions (ALLOW, MONITOR, SIGSTOP_PROMPT, QUARANTINE_SAFERUN) + nftables rules.

mod ebpf_ringbuf;

use std::env;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThreatEvent {
    PtraceInject { pid: u32, comm: String, target_pid: u32 },
    MprotectRwx { pid: u32, comm: String, in_wine_jit: bool },
    RenameBurst { pid: u32, comm: String, count_2s: u32 },
    OutboundC2 { pid: u32, comm: String, dst_ip: String },
    UnsignedForeignExec { pid: u32, comm: String, format: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub score: u32,
    pub action: &'static str,
    pub reason: String,
    pub nft_rule: Option<String>,
}

pub fn evaluate(evt: &ThreatEvent) -> Decision {
    match evt {
        ThreatEvent::RenameBurst { pid, comm, count_2s } if *count_2s >= 60 => Decision {
            score: 95,
            action: "SIGSTOP_PROMPT",
            reason: format!("pid {pid} ({comm}) performed {count_2s} renames in 2s (ransomware pattern); freezing process tree immediately."),
            nft_rule: Some(format!("nft add element inet dayos_firewall blocked_outbound_cgroups {{ \"/user.slice/{comm}.scope\" }}")),
        },
        ThreatEvent::PtraceInject { pid, comm, target_pid } => Decision {
            score: 88,
            action: "SIGSTOP_PROMPT",
            reason: format!("pid {pid} ({comm}) attempted ptrace injection into pid {target_pid}; paused pending user approval."),
            nft_rule: None,
        },
        ThreatEvent::OutboundC2 { pid, comm, dst_ip } => Decision {
            score: 90,
            action: "BLOCK_CGROUP_NET",
            reason: format!("pid {pid} ({comm}) contacted flagged C2 destination {dst_ip}; blocked outbound socket & IP."),
            nft_rule: Some(format!("nft add element inet dayos_firewall blocked_c2_ipv4 {{ {dst_ip} timeout 24h }}")),
        },
        ThreatEvent::MprotectRwx { pid, comm, in_wine_jit: true } => Decision {
            score: 30,
            action: "MONITOR",
            reason: format!("pid {pid} ({comm}) transitioned RWX page inside Wine JIT prefix; logging under strict watch."),
            nft_rule: None,
        },
        ThreatEvent::MprotectRwx { pid, comm, in_wine_jit: false } => Decision {
            score: 76,
            action: "SIGSTOP_PROMPT",
            reason: format!("pid {pid} ({comm}) attempted unauthorized writable->executable memory transition outside JIT allowlist."),
            nft_rule: None,
        },
        ThreatEvent::UnsignedForeignExec { pid, comm, format } => Decision {
            score: 62,
            action: "QUARANTINE_SAFERUN",
            reason: format!("pid {pid} ({comm}) is an unsigned {format} binary; recommending disposable Safe Run micro-VM."),
            nft_rule: None,
        },
        ThreatEvent::RenameBurst { pid, comm, count_2s } => Decision {
            score: 10,
            action: "ALLOW",
            reason: format!("pid {pid} ({comm}) rename rate {count_2s}/2s within normal threshold."),
            nft_rule: None,
        },
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(|s| s.as_str()) {
        Some("listen") => {
            let obj = args.get(1).map(|s| s.as_str()).unwrap_or("security/edr/dayos_edr.bpf.o");
            if let Err(err) = ebpf_ringbuf::live::run_ringbuf_loop(obj, None) {
                eprintln!("error: {err}");
                std::process::exit(1);
            }
        }
        Some("abi") => {
            println!(
                "RawEdrEvent ABI: size={} bytes, align={} bytes, libbpf_enabled={}",
                core::mem::size_of::<ebpf_ringbuf::RawEdrEvent>(),
                core::mem::align_of::<ebpf_ringbuf::RawEdrEvent>(),
                cfg!(feature = "libbpf")
            );
        }
        Some("demo") | None => {
            let samples = vec![
                ThreatEvent::RenameBurst { pid: 4120, comm: "crypt_stub.exe".into(), count_2s: 142 },
                ThreatEvent::PtraceInject { pid: 5001, comm: "injector".into(), target_pid: 980 },
                ThreatEvent::MprotectRwx { pid: 3322, comm: "game.exe".into(), in_wine_jit: true },
                ThreatEvent::OutboundC2 { pid: 4120, comm: "crypt_stub.exe".into(), dst_ip: "198.51.100.42".into() },
                ThreatEvent::UnsignedForeignExec { pid: 6102, comm: "keygen.exe".into(), format: "PE32+".into() },
            ];
            println!("DayOS eBPF EDR — Behavioral Policy Evaluation (libbpf={})", cfg!(feature = "libbpf"));
            for e in &samples {
                let d = evaluate(e);
                println!("  [{:<18}] score={:<3} {}", d.action, d.score, d.reason);
                if let Some(rule) = d.nft_rule {
                    println!("      -> {rule}");
                }
            }
        }
        _ => {
            println!("Usage: day-edr [demo | abi | listen <dayos_edr.bpf.o>]");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ebpf_ringbuf::*;

    #[test]
    fn ransomware_burst_triggers_sigstop_and_firewall() {
        let d = evaluate(&ThreatEvent::RenameBurst { pid: 7, comm: "bad".into(), count_2s: 90 });
        assert_eq!(d.action, "SIGSTOP_PROMPT");
        assert!(d.nft_rule.is_some());
    }

    #[test]
    fn wine_jit_rwx_is_monitored_not_false_positived() {
        let d = evaluate(&ThreatEvent::MprotectRwx { pid: 12, comm: "proton.exe".into(), in_wine_jit: true });
        assert_eq!(d.action, "MONITOR");
    }

    #[test]
    fn raw_ringbuf_event_decodes_cleanly() {
        let mut comm = [0u8; 16];
        comm[..8].copy_from_slice(b"crypt.ex");
        let raw = RawEdrEvent {
            ts_ns: 1234,
            pid: 99,
            tgid: 99,
            uid: 1000,
            kind: EVT_RENAME_BURST,
            arg0: 140,
            arg1: 2000,
            comm,
        };
        let bytes = unsafe {
            core::slice::from_raw_parts(&raw as *const RawEdrEvent as *const u8, core::mem::size_of::<RawEdrEvent>())
        };
        let decoded = RawEdrEvent::decode_bytes(bytes).unwrap();
        assert_eq!(decoded.comm_str(), "crypt.ex");
        let evt = decoded.to_threat_event().unwrap();
        assert_eq!(evaluate(&evt).action, "SIGSTOP_PROMPT");
    }
}
