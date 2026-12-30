# DayOS — Prism Glass (Universal Lightweight Expressive OS)

[![DayOS CI & Bootable ISO](https://github.com/RaceAnime/dayos/actions/workflows/build-iso.yml/badge.svg)](https://github.com/RaceAnime/dayos/actions/workflows/build-iso.yml)

Implementation of the **Universal Lightweight OS Architecture Blueprint** (Steps 1–8) featuring a **zero-dependency Rust userspace core**, **real `libbpf` ringbuf eBPF anti-malware**, a **Smithay Wayland compositor layout & shader engine**, an **expressive Glass & Funky Arch personalization studio** (with audio-reactive visualizer bars, custom color pickers, and Lua/WASM widget sandbox), and a **real hybrid UEFI + BIOS bootable `.iso` pipeline**.

## Architecture & Repository Map

| Blueprint Step | Files | Status |
| :--- | :--- | :--- |
| **Step 1: Boot, UKI & Kernel** | [`boot/kernel/dayos.config`](boot/kernel/dayos.config), [`boot/uki/build-uki.sh`](boot/uki/build-uki.sh), [`boot/uki/os-release`](boot/uki/os-release) | Ready |
| **Step 2: Immutable Base & A/B** | [`build/mkosi/mkosi.conf`](build/mkosi/mkosi.conf), [`build/ab-update/ab-slot.conf`](build/ab-update/ab-slot.conf), [`build/rootfs-overlay/etc/systemd/zram-generator.conf`](build/rootfs-overlay/etc/systemd/zram-generator.conf), [`build/rootfs-overlay/etc/sysctl.d/99-dayos-mem.conf`](build/rootfs-overlay/etc/sysctl.d/99-dayos-mem.conf) | Ready (`mkfs.erofs` image built inside ISO) |
| **Step 3: Universal Binary Router** | [`compatibility/binfmt.d/dayos-universal.conf`](compatibility/binfmt.d/dayos-universal.conf), [`crates/uappd/src/main.rs`](crates/uappd/src/main.rs) | **Compiled & tested** (ELF, AppImage, Flatpak, PE32/PE32+, MSI, Mach-O LE/BE/Fat, APK/DEX, DMG, cross-ISA, Safe Run) |
| **Step 4: Graphics & Audio** | [`graphics/pipewire/99-dayos-lowlatency.conf`](graphics/pipewire/99-dayos-lowlatency.conf), [`graphics/compositor-arch.md`](graphics/compositor-arch.md) | Ready |
| **Step 5: Smithay Compositor & Theme Studio** | [`crates/day-compositor/src/main.rs`](crates/day-compositor/src/main.rs), [`crates/day-theme/src/main.rs`](crates/day-theme/src/main.rs), [`shell/dayos-desktop-studio.html`](shell/dayos-desktop-studio.html) | **Compiled & tested** (BSP tiling, Snap Layouts, ribbon layout, GPU shader uniforms, audio-reactive bars, custom color pickers, Lua/WASM widget preview) |
| **Step 6: Zero-Trust & eBPF EDR** | [`security/edr/dayos_edr.bpf.c`](security/edr/dayos_edr.bpf.c), [`crates/day-edr/src/ebpf_ringbuf.rs`](crates/day-edr/src/ebpf_ringbuf.rs), [`crates/day-edr/src/main.rs`](crates/day-edr/src/main.rs), [`security/nftables/dayos.nft`](security/nftables/dayos.nft), [`security/landlock/sandbox-profiles.toml`](security/landlock/sandbox-profiles.toml), [`security/safe-run/firecracker-template.json`](security/safe-run/firecracker-template.json) | **Compiled eBPF `.bpf.o` + linked against `libbpf.so.1`** |
| **Step 7: Unified `pkg` Store** | [`crates/pkg/src/main.rs`](crates/pkg/src/main.rs) | **Compiled & tested** (pure-Rust SHA-256, CAS deduplication, tamper `verify`, `inspect`, `dedup-stats`, traversal protection) |
| **Step 8: Bootable ISO & CI** | [`iso/build-iso.sh`](iso/build-iso.sh), [`.github/workflows/build-iso.yml`](.github/workflows/build-iso.yml), [`ci/qemu-smoke-test.sh`](ci/qemu-smoke-test.sh), [`docs/SUPER_SYSTEM_ROADMAP.md`](docs/SUPER_SYSTEM_ROADMAP.md) | Hybrid UEFI + BIOS ISO builder + GitHub Actions artifact upload |

## Build & Run Commands

```bash
# Run all 12 unit tests across all 5 Rust crates (zero external crates!)
cargo test --manifest-path crates/Cargo.toml --workspace

# Compile the real eBPF CO-RE probe
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include -I/usr/include/x86_64-linux-gnu \
  -c security/edr/dayos_edr.bpf.c -o security/edr/dayos_edr.bpf.o

# Build day-edr linked against real libbpf
cargo build --manifest-path crates/Cargo.toml -p day-edr --release --features libbpf

# Customize & export a Funky Arch theme TOML
cargo run --manifest-path crates/Cargo.toml -p day-theme -- export funky-arch --primary "#00FFAA" --gap 18

# Build the bootable hybrid UEFI + BIOS DayOS ISO
bash iso/build-iso.sh

# Boot it in QEMU (serial console) or flash to USB with dd/Rufus/Ventoy
qemu-system-x86_64 -m 1024 -cdrom out/dayos-1.0-prism-glass-x86_64.iso -nographic
```

## Flashing the ISO to a PC
1. Download `dayos-1.0-prism-glass-x86_64.iso` (built locally in `out/` or from **GitHub Actions → Artifacts**).
2. Flash using **Rufus**, **BalenaEtcher**, **Ventoy**, or:
   ```bash
   sudo dd if=out/dayos-1.0-prism-glass-x86_64.iso of=/dev/sdX bs=4M status=progress oflag=sync
   ```
3. Boot from USB (BIOS or UEFI — disable Secure Boot for unsigned dev builds until signed with your own UKI keys).

## Current Scope Note
The bootable `.iso` boots a real Linux kernel + immutable `dayos-usr.erofs` payload + BusyBox live shell containing **all 5 compiled DayOS Rust tools** (`uappd`, `pkg`, `day-theme`, `day-edr` linked with `libbpf`, `day-compositor`) and the compiled `dayos_edr.bpf.o` probe. Full graphical Wayland compositing (Smithay DRM/KMS), Wine/WoW64, Waydroid, FEX-Emu, and Darling runtime bundles are layered on top via the `mkosi` and `SUPER_SYSTEM_ROADMAP.md` phases.
