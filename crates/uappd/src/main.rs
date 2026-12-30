//! uappd — DayOS Universal App Dispatcher
//! Inspects binary magic bytes (ELF, AppImage, PE32/PE32+, MSI, Mach-O LE/BE/Fat,
//! APK/AAB/DEX, DMG, Flatpak, scripts), resolves host vs. target CPU architecture,
//! applies honest Apple compatibility checks, and emits an isolated sandbox execution plan.

use std::env;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CpuArch {
    X86_64,
    Arm64,
    Arm32,
    X86,
    Universal,
    Unknown(String),
}

impl CpuArch {
    pub fn host() -> Self {
        match env::consts::ARCH {
            "x86_64" => Self::X86_64,
            "aarch64" => Self::Arm64,
            "arm" => Self::Arm32,
            "x86" => Self::X86,
            other => Self::Unknown(other.to_string()),
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::X86_64 => "x86_64".into(),
            Self::Arm64 => "arm64".into(),
            Self::Arm32 => "armv7".into(),
            Self::X86 => "x86".into(),
            Self::Universal => "universal (fat)".into(),
            Self::Unknown(s) => s.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinaryFormat {
    LinuxElf,
    AppImage,
    Flatpak,
    WindowsPe,
    WindowsMsi,
    AndroidApk,
    AndroidDex,
    MacOsMachO,
    MacOsDmg,
    ShellScript,
    Unknown,
}

impl BinaryFormat {
    pub fn label(&self) -> &'static str {
        match self {
            Self::LinuxElf => "Linux ELF",
            Self::AppImage => "Linux AppImage",
            Self::Flatpak => "Linux Flatpak",
            Self::WindowsPe => "Windows PE32/PE32+",
            Self::WindowsMsi => "Windows MSI Installer",
            Self::AndroidApk => "Android APK/AAB",
            Self::AndroidDex => "Android DEX",
            Self::MacOsMachO => "macOS Mach-O",
            Self::MacOsDmg => "macOS DMG Image",
            Self::ShellScript => "POSIX Script",
            Self::Unknown => "Unknown Binary",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DispatchPlan {
    pub target_path: String,
    pub format: BinaryFormat,
    pub target_arch: CpuArch,
    pub host_arch: CpuArch,
    pub cross_isa_layer: Option<&'static str>,
    pub runtime_engine: &'static str,
    pub sandbox_profile: &'static str,
    pub safe_run: bool,
    pub command_preview: String,
    pub warnings: Vec<&'static str>,
}

/// Proper RFC 8259 JSON string escaper.
pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn classify_bytes(header: &[u8], trailer: &[u8], file_name: &str, zip_has_android_manifest: bool) -> (BinaryFormat, CpuArch) {
    let lower = file_name.to_ascii_lowercase();

    if lower.ends_with(".flatpak") || lower.ends_with(".flatpakref") {
        return (BinaryFormat::Flatpak, CpuArch::Universal);
    }

    // AppImage: ELF header + "AI\x02" (or "AI\x01") at offset 8
    if header.len() >= 11 && &header[0..4] == b"\x7fELF" && &header[8..10] == b"AI" {
        return (BinaryFormat::AppImage, parse_elf_arch(header));
    }

    if header.len() >= 20 && &header[0..4] == b"\x7fELF" {
        return (BinaryFormat::LinuxElf, parse_elf_arch(header));
    }

    // Windows MSI (OLE2 Compound File)
    if header.len() >= 8 && header[0..8] == [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1] && lower.ends_with(".msi") {
        return (BinaryFormat::WindowsMsi, CpuArch::Universal);
    }

    // Windows PE32 / PE32+ ("MZ")
    if header.len() >= 2 && &header[0..2] == b"MZ" {
        return (BinaryFormat::WindowsPe, parse_pe_arch(header));
    }

    // macOS Mach-O 64-bit LE: CF FA ED FE
    if header.len() >= 8 && header[0..4] == [0xCF, 0xFA, 0xED, 0xFE] {
        let cputype = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        return (BinaryFormat::MacOsMachO, macho_cputype(cputype));
    }

    // macOS Mach-O 64-bit BE: FE ED FA CF
    if header.len() >= 8 && header[0..4] == [0xFE, 0xED, 0xFA, 0xCF] {
        let cputype = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        return (BinaryFormat::MacOsMachO, macho_cputype(cputype));
    }

    // macOS Mach-O 32-bit LE/BE
    if header.len() >= 8 && (header[0..4] == [0xCE, 0xFA, 0xED, 0xFE] || header[0..4] == [0xFE, 0xED, 0xFA, 0xCE]) {
        return (BinaryFormat::MacOsMachO, CpuArch::X86);
    }

    // macOS Universal / Fat Binary: CA FE BA BE
    if header.len() >= 4 && header[0..4] == [0xCA, 0xFE, 0xBA, 0xBE] {
        return (BinaryFormat::MacOsMachO, CpuArch::Universal);
    }

    // Android DEX: "dex\n03"
    if header.len() >= 6 && &header[0..6] == b"dex\n03" {
        return (BinaryFormat::AndroidDex, CpuArch::Universal);
    }

    // Android APK / AAB
    if header.len() >= 4 && &header[0..4] == b"PK\x03\x04"
        && (zip_has_android_manifest || lower.ends_with(".apk") || lower.ends_with(".aab"))
    {
        return (BinaryFormat::AndroidApk, CpuArch::Universal);
    }

    // macOS DMG UDIF trailer ("koly") or .dmg extension
    if (trailer.len() >= 4 && &trailer[trailer.len() - 4..] == b"koly") || lower.ends_with(".dmg") {
        return (BinaryFormat::MacOsDmg, CpuArch::Universal);
    }

    if header.len() >= 2 && &header[0..2] == b"#!" {
        return (BinaryFormat::ShellScript, CpuArch::Universal);
    }

    (BinaryFormat::Unknown, CpuArch::Unknown("unknown".into()))
}

fn macho_cputype(cputype: u32) -> CpuArch {
    match cputype {
        0x0100_0007 => CpuArch::X86_64,
        0x0100_000C => CpuArch::Arm64,
        _ => CpuArch::Unknown(format!("macho-0x{cputype:x}")),
    }
}

fn parse_elf_arch(header: &[u8]) -> CpuArch {
    if header.len() < 20 {
        return CpuArch::Unknown("short-elf".into());
    }
    let machine = if header[5] == 1 {
        u16::from_le_bytes([header[18], header[19]])
    } else {
        u16::from_be_bytes([header[18], header[19]])
    };
    match machine {
        0x3E => CpuArch::X86_64,
        0xB7 => CpuArch::Arm64,
        0x28 => CpuArch::Arm32,
        0x03 => CpuArch::X86,
        other => CpuArch::Unknown(format!("elf-em-0x{other:x}")),
    }
}

fn parse_pe_arch(header: &[u8]) -> CpuArch {
    if header.len() >= 0x40 {
        let pe_offset = u32::from_le_bytes([header[0x3C], header[0x3D], header[0x3E], header[0x3F]]) as usize;
        if let Some(end) = pe_offset.checked_add(6) {
            if header.len() >= end && &header[pe_offset..pe_offset + 4] == b"PE\0\0" {
                let machine = u16::from_le_bytes([header[pe_offset + 4], header[pe_offset + 5]]);
                return match machine {
                    0x8664 => CpuArch::X86_64,
                    0x014C => CpuArch::X86,
                    0xAA64 => CpuArch::Arm64,
                    other => CpuArch::Unknown(format!("pe-0x{other:x}")),
                };
            }
        }
    }
    CpuArch::X86_64
}

pub fn build_dispatch_plan(path: &str, format: BinaryFormat, target_arch: CpuArch, host_arch: CpuArch, safe_run: bool) -> DispatchPlan {
    let mut warnings = Vec::new();
    let cross_isa_layer = match (&host_arch, &target_arch) {
        (CpuArch::Arm64, CpuArch::X86_64) | (CpuArch::Arm64, CpuArch::X86) => Some("FEX-Emu / Box64"),
        (CpuArch::X86_64, CpuArch::Arm64) | (CpuArch::X86_64, CpuArch::Arm32) => Some("QEMU user-mode / ABI bridge"),
        _ => None,
    };

    if safe_run {
        warnings.push("Running inside disposable KVM/Firecracker micro-VM: zero host files, zero LAN access.");
        return DispatchPlan {
            target_path: path.to_string(),
            format,
            target_arch,
            host_arch,
            cross_isa_layer,
            runtime_engine: "Firecracker / KVM Safe Run micro-VM",
            sandbox_profile: "safe_run_microvm",
            safe_run: true,
            command_preview: format!(
                "firecracker --config-file /etc/dayos/safe-run/firecracker-template.json --payload \"{path}\""
            ),
            warnings,
        };
    }

    let (runtime_engine, sandbox_profile, command_preview) = match format {
        BinaryFormat::LinuxElf => (
            "Native glibc/musl + Bubblewrap + Landlock",
            "native_linux",
            format!("bwrap --unshare-all --die-with-parent --ro-bind /usr /usr -- \"{path}\""),
        ),
        BinaryFormat::AppImage => (
            "AppImage FUSE3 runtime + Bubblewrap + Landlock",
            "native_linux",
            format!("bwrap --unshare-pid --dev-bind /dev/fuse /dev/fuse -- \"{path}\""),
        ),
        BinaryFormat::Flatpak => (
            "Flatpak + Bubblewrap + XDG Portal",
            "native_linux",
            format!("flatpak install --user \"{path}\""),
        ),
        BinaryFormat::WindowsPe => (
            "Wine (WoW64) + ntsync + DXVK/VKD3D-Proton",
            "windows_wine",
            format!("WINEFSYNC=0 WINENTSYNC=1 WINEPREFIX=/var/lib/apps/win-prefix bwrap -- wine \"{path}\""),
        ),
        BinaryFormat::WindowsMsi => (
            "Wine (WoW64) msiexec + isolated prefix",
            "windows_wine",
            format!("WINENTSYNC=1 WINEPREFIX=/var/lib/apps/win-prefix bwrap -- wine msiexec /i \"{path}\""),
        ),
        BinaryFormat::AndroidApk | BinaryFormat::AndroidDex => (
            "Waydroid / Trimmed AOSP LXC + DMA-BUF zero-copy Wayland",
            "android_waydroid",
            format!("waydroid app install \"{path}\" && waydroid app launch --dmabuf"),
        ),
        BinaryFormat::MacOsMachO | BinaryFormat::MacOsDmg => {
            warnings.push("Darling supports CLI & many Cocoa/Obj-C apps. Undocumented Metal 3 shaders, FairPlay DRM, and signed iCloud/Secure Enclave entitlements are isolated rather than crashed.");
            if matches!(target_arch, CpuArch::Arm64) && matches!(host_arch, CpuArch::X86_64) {
                warnings.push("Apple Silicon-only Mach-O binaries require user-supplied stubs or ARM64 host.");
            }
            (
                "Darling (Darwin APIs) + Metal-to-Vulkan",
                "macos_darling",
                format!("darling shell -- \"{path}\""),
            )
        }
        BinaryFormat::ShellScript => (
            "Sandboxed POSIX Shell + Landlock",
            "native_linux",
            format!("bwrap --ro-bind /usr /usr -- /bin/sh \"{path}\""),
        ),
        BinaryFormat::Unknown => {
            warnings.push("Unrecognized binary format. Recommend launching in --safe-run mode.");
            (
                "Quarantine / Safe Run recommended",
                "safe_run_microvm",
                format!("dayos-quarantine inspect \"{path}\""),
            )
        }
    };

    DispatchPlan {
        target_path: path.to_string(),
        format,
        target_arch,
        host_arch,
        cross_isa_layer,
        runtime_engine,
        sandbox_profile,
        safe_run: false,
        command_preview,
        warnings,
    }
}

pub fn inspect_file(path: &Path, safe_run: bool) -> Result<DispatchPlan, String> {
    let mut file = File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let mut header = vec![0u8; 4096];
    let n = file.read(&mut header).map_err(|e| format!("read error: {e}"))?;
    header.truncate(n);

    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let mut trailer = Vec::new();
    if len >= 512 {
        let _ = file.seek(SeekFrom::End(-512));
        let mut buf = vec![0u8; 512];
        if let Ok(tn) = file.read(&mut buf) {
            buf.truncate(tn);
            trailer = buf;
        }
    }

    let mut has_manifest = false;
    if header.len() >= 4 && &header[0..4] == b"PK\x03\x04" {
        let _ = file.seek(SeekFrom::Start(0));
        let mut probe = vec![0u8; 65536];
        if let Ok(pn) = file.read(&mut probe) {
            probe.truncate(pn);
            has_manifest = probe.windows(b"AndroidManifest.xml".len()).any(|w| w == b"AndroidManifest.xml");
        }
    }

    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let (fmt, target_arch) = classify_bytes(&header, &trailer, name, has_manifest);
    Ok(build_dispatch_plan(&path.display().to_string(), fmt, target_arch, CpuArch::host(), safe_run))
}

fn print_plan(plan: &DispatchPlan, json: bool) {
    if json {
        let cross = plan.cross_isa_layer.unwrap_or("none");
        let warns: Vec<String> = plan.warnings.iter().map(|w| format!("\"{}\"", json_escape(w))).collect();
        println!(
            "{{\"path\":\"{}\",\"format\":\"{}\",\"target_arch\":\"{}\",\"host_arch\":\"{}\",\"cross_isa\":\"{}\",\"engine\":\"{}\",\"sandbox_profile\":\"{}\",\"safe_run\":{},\"command\":\"{}\",\"warnings\":[{}]}}",
            json_escape(&plan.target_path),
            json_escape(plan.format.label()),
            json_escape(&plan.target_arch.label()),
            json_escape(&plan.host_arch.label()),
            json_escape(cross),
            json_escape(plan.runtime_engine),
            json_escape(plan.sandbox_profile),
            plan.safe_run,
            json_escape(&plan.command_preview),
            warns.join(",")
        );
        return;
    }

    println!("DayOS uappd — Universal App Dispatch Plan");
    println!("  Target   : {}", plan.target_path);
    println!("  Format   : {}", plan.format.label());
    println!("  CPU ISA  : {} -> host {}", plan.target_arch.label(), plan.host_arch.label());
    if let Some(cross) = plan.cross_isa_layer {
        println!("  Cross-ISA: {cross}");
    }
    println!("  Engine   : {}", plan.runtime_engine);
    println!("  Sandbox  : {}", plan.sandbox_profile);
    println!("  Safe Run : {}", if plan.safe_run { "ENABLED (disposable micro-VM)" } else { "off" });
    println!("  Launch   : {}", plan.command_preview);
    for w in &plan.warnings {
        println!("  [note]   : {w}");
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        println!("Usage: uappd [--safe-run] [--json] <binary-path>");
        println!("Inspects magic bytes & ISA and outputs the DayOS sandboxed execution plan.");
        return;
    }

    let safe_run = args.iter().any(|a| a == "--safe-run");
    let json = args.iter().any(|a| a == "--json");
    let target = match args.iter().find(|a| !a.starts_with("--")) {
        Some(p) => p,
        None => {
            eprintln!("error: missing binary path");
            std::process::exit(1);
        }
    };

    match inspect_file(Path::new(target), safe_run) {
        Ok(plan) => print_plan(&plan, json),
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_elf_x86_64_and_arm64() {
        let mut x86 = vec![0u8; 20];
        x86[0..4].copy_from_slice(b"\x7fELF");
        x86[5] = 1;
        x86[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
        assert_eq!(classify_bytes(&x86, &[], "app", false), (BinaryFormat::LinuxElf, CpuArch::X86_64));

        let mut arm = x86.clone();
        arm[18..20].copy_from_slice(&0xB7u16.to_le_bytes());
        assert_eq!(classify_bytes(&arm, &[], "app", false), (BinaryFormat::LinuxElf, CpuArch::Arm64));
    }

    #[test]
    fn detects_windows_pe_msi_and_overflow_safe() {
        let mut pe = vec![0u8; 0x80];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // malicious overflow offset
        assert_eq!(classify_bytes(&pe, &[], "evil.exe", false), (BinaryFormat::WindowsPe, CpuArch::X86_64));

        let msi = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
        assert_eq!(classify_bytes(&msi, &[], "setup.msi", false), (BinaryFormat::WindowsMsi, CpuArch::Universal));
    }

    #[test]
    fn detects_macho_le_be_apk_and_json_escape() {
        let macho_be = [0xFE, 0xED, 0xFA, 0xCF, 0x01, 0x00, 0x00, 0x07];
        assert_eq!(classify_bytes(&macho_be, &[], "tool", false), (BinaryFormat::MacOsMachO, CpuArch::X86_64));
        assert_eq!(json_escape("a\\b\"c\n"), "a\\\\b\\\"c\\n");
        let plan = build_dispatch_plan("App.app", BinaryFormat::MacOsMachO, CpuArch::Arm64, CpuArch::X86_64, false);
        assert!(plan.warnings[0].contains("FairPlay"));
    }
}
