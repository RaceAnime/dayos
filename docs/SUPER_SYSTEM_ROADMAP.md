# DayOS — Super-System Recommendations & Personalization Architecture

This document expands the attached **Universal Lightweight OS Architecture Blueprint** (Steps 1–8) into a true next-generation **"super system"** while keeping idle RAM around ~400–600 MB and boot times under 6 seconds on NVMe.

---

## 1. Powerful Expressive Personalization Engine ("Chameleon Shell")

Rather than locking users into one rigid desktop metaphor, the Smithay/Rust compositor ships a **declarative GPU-shader & layout engine** driven by hot-reloadable TOML files (`day-theme`):

| Layer | What Users Can Customize Live |
| :--- | :--- |
| **Desktop Archetypes** | One-click morph between **Prism Glass**, **Funky Arch** (Hyprland-style BSP tiling), **Windows Next**, **Cyber Bento**, **Minimal Zen**, and **Neo-Retro Y2K** |
| **Bar / Dock Morphing** | Floating pill, Windows bottom taskbar, Split Arch top bar, Bento island, or minimal dot dock — independent of window layout |
| **Window Engine** | Free floating + Windows Snap Layouts, **Funky BSP Auto-Tiling** with glowing active borders & configurable gaps, or **Scrollable Niri-style Ribbon** |
| **Glass & Shaders** | Frosted blur radius, opacity, specular rim highlight, chromatic edge refraction, film noise grain, corner radius, per-window transparency rules |
| **Ambient Wallpapers** | Zero-video-bloat live GPU shaders (Aurora Orbs, Prism Flow, Liquid Mesh, Synth Grid, Sunset Holo, Minimal Ink) + optional reactive audio spectrum |
| **Motion Physics** | Silky spring, Funky bouncy, Wobbly gel, or Zero-Latency (battery/focus mode) |
| **Icon & Sound Packs** | Squircle / hexagon / pill / circle / Y2K blob icon masks + cohesive micro-interaction sound packs |
| **Portable Dotfile Capsules** | Export/import an entire desktop rice (theme + shaders + keybinds + bar widgets + fonts) as one signed `.daytheme` archive |

---

## 2. Recommended "Super-System" Features Beyond the Blueprint

### Productivity & Workflow Superpowers
1. **Local-First AI OS Copilot (Opt-In, Offline, Zero Telemetry)**
   - Embedded quantized small model (`llama.cpp` / Vulkan) summoned from the Start/Command Palette.
   - Understands OS intents ("tile VS Code left and Day Browser right", "find invoices from last month", "switch to Funky Arch low-power mode", "why did this `.exe` ask for network?").
   - Runs strictly inside its own Landlock sandbox with zero automatic file exfiltration.
2. **Time-Machine Workspace Snapshots**
   - Combines Btrfs CoW snapshots with compositor session metadata so users can rewind not only files, but entire **project workspaces** (open tabs, window positions, virtual desktop layout).
3. **Universal Clipboard & Drop-Shelf ("Orbit Shelf")**
   - Encrypted history for text, images, files, and code snippets across Linux, Windows (Wine), Android (Waydroid), and macOS apps—plus a magnetic screen-edge shelf for drag-and-drop staging.
4. **Power-User Programmable Bar & Widget Canvas**
   - Lightweight WASM/Lua desktop widgets (GPU temps, live audio visualizer, Pomodoro, crypto/weather, eBPF shield live meter) that run sandboxed with strict memory caps.

### Performance, Gaming & Battery Intelligence
5. **Auto Game-Mode & Creator-Mode Scheduler Lock**
   - Automatically detects fullscreen Vulkan/DXVK/VKD3D apps or compilers, pins foreground threads via `BORE/EEVDF`, disables heavy glass blur on unfocused monitors, and boosts PipeWire quantum stability.
6. **Shader Pre-Cache Cloud + Local Peer Sync**
   - Shares compiled Vulkan/DXVK pipeline caches across Btrfs snapshots and optional local LAN peers so Windows games launch without stutter.
7. **Adaptive Glass Power Governor**
   - When battery drops below 20% or thermals spike, smoothly dials down shader blur passes and switches ambient shaders to static frosted gradients—no jarring theme swap.

### Connectivity & Ecosystem Magic
8. **Nearby Beam (Zero-Cloud Cross-Device Transfer)**
   - Encrypted Wi-Fi Direct / LAN discovery for instant phone-to-PC drops, clipboard sync, and phone notification mirroring—built to pair cleanly with Android apps like **Day Glasser** and **Day Scanner**.
9. **Per-App Time & Attention Guardrails**
   - OS-level focus schedules that auto-hide distracting apps, switch the desktop mood to **Minimal Zen**, and pause outbound notifications.

### Security & Resilience Upgrades
10. **Cryptographic Panic / Rollback Key & Hardware Key Integration**
    - Hold `Shift` at UKI boot (or pick from the minimal `systemd-boot` menu) to jump instantly into **Last Known Good Slot (A/B)** or **Read-Only Recovery Desktop** with a single click.
11. **Live Visual Permissions Graph**
    - Inside the Unified Control Panel, show an interactive map of which apps currently have Mic, Camera, SSH, Home Folder, or Outbound Internet access—with instant revoke switches backed by XDG Portals + `nftables` cgroups.
12. **Smart Honeypot Decoy Files for Anti-Ransomware**
    - Seed invisible decoy canary files inside user folders alongside the eBPF `renameat2` burst probe so even slow, stealthy encryptors get `SIGSTOP`-frozen on their very first touch.
13. **Ephemeral Guest / Kiosk Profiles**
    - Spin up a disposable RAM-backed tmpfs desktop session in seconds (ideal for lending a laptop or building on your `day-print-kiosk` / `printstudio-kiosk` projects!).

---

## 3. Realistic Implementation Order
- **V0.1 (Completed in this repo):** Boot/kernel config, A/B & EROFS layout, `binfmt_misc` router, `nftables` + eBPF EDR probe, Firecracker Safe Run spec, zero-dependency Rust core tools (`uappd`, `pkg`, `day-theme`, `day-edr`), CI script, and interactive Glass & Funky Arch desktop studio prototype.
- **V0.2 (Next):** Build actual Smithay Wayland compositor reading `day-theme` TOML live + integrate real `libbpf` ringbuf listener inside `day-edr`.
- **V0.3:** Produce first bootable `x86_64` and `aarch64` disk images via `mkosi` and verify `<500 MB` idle RAM in QEMU/KVM CI.
- **V0.4+:** Wine/WoW64 + `ntsync` integration, Waydroid DMA-BUF zero-copy bridge, FEX-Emu/Box64 cross-ISA, and Darling Mach-O layer polish.
