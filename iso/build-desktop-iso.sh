#!/usr/bin/env bash
# DayOS 1.1 (Prism Glass Desktop) — Full Graphical Live ISO Builder
# Builds a real bootable hybrid BIOS + UEFI desktop ISO (~1.0–1.8 GB compressed with zstd)
# containing:
#   - Full Ubuntu 24.04 Noble systemd + live-boot rootfs + Linux 6.8 kernel + linux-firmware
#   - Wayland Desktop: labwc (Prism Glass floating) + sway (Funky Arch BSP tiling)
#   - Glass UI: waybar, wofi, foot, thunar, mako, grim, epiphany-browser, fonts, icons
#   - GPU & Audio: Mesa/Vulkan drivers, Xwayland, PipeWire + WirePlumber, NetworkManager
#   - Windows Layer: Wine (64-bit) + DXVK tarball cached in /usr/share/dxvk
#   - Android Layer: LXC + Waydroid (from official repo.waydro.id) + runtime setup helper
#   - Cross-ISA: qemu-user-static + DayOS binfmt rules
#   - DayOS Rust Core: uappd, pkg, day-theme, day-edr (libbpf), day-compositor + dayos_edr.bpf.o
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: build-desktop-iso.sh requires root (run with: sudo bash iso/build-desktop-iso.sh)" >&2
  exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT}/out"
WORK="${TMPDIR:-/tmp}/dayos-desktop-build"
CHROOT="${WORK}/rootfs"
ISO_DIR="${WORK}/iso"
ISO_NAME="dayos-1.1-prism-glass-desktop-x86_64.iso"
ISO_PATH="${OUT_DIR}/${ISO_NAME}"
INCLUDE_FIRMWARE="${INCLUDE_FIRMWARE:-1}"
INCLUDE_WINE="${INCLUDE_WINE:-1}"
INCLUDE_WAYDROID="${INCLUDE_WAYDROID:-1}"
INCLUDE_DXVK="${INCLUDE_DXVK:-1}"
ZSTD_LEVEL="${ZSTD_LEVEL:-15}"

mkdir -p "${OUT_DIR}"
# Clean any leftover chroot mounts safely before wiping
for mp in dev/pts dev proc sys run; do
  mountpoint -q "${CHROOT}/${mp}" 2>/dev/null && umount -lf "${CHROOT}/${mp}" || true
done
rm -rf "${WORK}"
mkdir -p "${CHROOT}" "${ISO_DIR}/boot/grub" "${ISO_DIR}/live"

cleanup() {
  for mp in dev/pts dev proc sys run; do
    mountpoint -q "${CHROOT}/${mp}" 2>/dev/null && umount -lf "${CHROOT}/${mp}" || true
  done
}
trap cleanup EXIT

echo "[desktop-iso] 1/7 Ensuring DayOS Rust binaries & eBPF probe are built..."
if [[ ! -f "${ROOT}/security/edr/dayos_edr.bpf.o" ]]; then
  clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include -I/usr/include/x86_64-linux-gnu \
    -c "${ROOT}/security/edr/dayos_edr.bpf.c" -o "${ROOT}/security/edr/dayos_edr.bpf.o"
fi
for bin in uappd pkg day-theme day-edr day-compositor; do
  if [[ ! -x "${ROOT}/crates/target/release/${bin}" ]]; then
    echo "error: missing release binary ${bin}; build crates first before sudo." >&2
    exit 1
  fi
done

echo "[desktop-iso] 2/7 Bootstrapping Ubuntu 24.04 (noble) base rootfs..."
debootstrap --arch=amd64 --variant=minbase noble "${CHROOT}" http://archive.ubuntu.com/ubuntu

cat > "${CHROOT}/etc/apt/sources.list" <<'EOF'
deb http://archive.ubuntu.com/ubuntu noble main restricted universe multiverse
deb http://archive.ubuntu.com/ubuntu noble-updates main restricted universe multiverse
deb http://archive.ubuntu.com/ubuntu noble-security main restricted universe multiverse
EOF

mount --bind /dev "${CHROOT}/dev"
mount --bind /dev/pts "${CHROOT}/dev/pts"
mount -t proc proc "${CHROOT}/proc"
mount -t sysfs sysfs "${CHROOT}/sys"
mount -t tmpfs tmpfs "${CHROOT}/run"
cp -L /etc/resolv.conf "${CHROOT}/etc/resolv.conf" || true

echo "[desktop-iso] 3/7 Installing kernel, firmware, Wayland desktop, GPU, audio, Wine & cross-ISA..."
chroot "${CHROOT}" env DEBIAN_FRONTEND=noninteractive bash -c '
  set -euo pipefail
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends \
    linux-image-generic \
    live-boot \
    systemd-sysv \
    initramfs-tools \
    dbus \
    dbus-user-session \
    sudo \
    ca-certificates \
    curl \
    iproute2 \
    network-manager \
    wpasupplicant \
    bluez \
    pciutils \
    usbutils \
    btrfs-progs \
    erofs-utils \
    nftables \
    bubblewrap \
    libbpf1 \
    libelf1t64 \
    zlib1g \
    xdg-desktop-portal \
    xdg-desktop-portal-wlr \
    mesa-vulkan-drivers \
    libegl-mesa0 \
    libgl1-mesa-dri \
    vulkan-tools \
    xwayland \
    labwc \
    sway \
    swaybg \
    waybar \
    wofi \
    foot \
    thunar \
    mako-notifier \
    grim \
    slurp \
    wl-clipboard \
    epiphany-browser \
    pipewire \
    pipewire-pulse \
    wireplumber \
    fonts-dejavu-core \
    fonts-noto-color-emoji \
    papirus-icon-theme \
    lxc \
    qemu-user-static \
    binfmt-support \
    python3
'

if [[ "${INCLUDE_FIRMWARE}" == "1" ]]; then
  echo "[desktop-iso] Installing linux-firmware (Wi-Fi/BT/Ethernet/GPU)..."
  chroot "${CHROOT}" env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends linux-firmware || true
fi

if [[ "${INCLUDE_WINE}" == "1" ]]; then
  echo "[desktop-iso] Installing Wine 9.0 (Windows layer)..."
  chroot "${CHROOT}" env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends wine wine64 || true
fi

if [[ "${INCLUDE_WAYDROID}" == "1" ]]; then
  echo "[desktop-iso] Installing Waydroid (Android LXC layer)..."
  chroot "${CHROOT}" env DEBIAN_FRONTEND=noninteractive bash -c '
    curl -fsSL https://repo.waydro.id | bash && apt-get install -y -qq --no-install-recommends waydroid
  ' || echo "[desktop-iso] [warn] Waydroid repo skipped (can install later via: dayos-runtime-setup waydroid-init)"
fi

if [[ "${INCLUDE_DXVK}" == "1" ]]; then
  echo "[desktop-iso] Fetching latest DXVK release into /usr/share/dxvk..."
  TMP_DXVK="$(mktemp -d)"
  DXVK_URL="$(curl -fsSL https://api.github.com/repos/doitsujin/dxvk/releases/latest 2>/dev/null | grep -oE 'https://[^"]+dxvk-[0-9.]+\.tar\.gz' | head -n1 || true)"
  if [[ -n "${DXVK_URL}" ]]; then
    curl -fsSL "${DXVK_URL}" -o "${TMP_DXVK}/dxvk.tar.gz" && \
      mkdir -p "${CHROOT}/usr/share/dxvk" && \
      tar -xzf "${TMP_DXVK}/dxvk.tar.gz" -C "${CHROOT}/usr/share/dxvk" --strip-components=1
    echo "[desktop-iso] DXVK bundled: ${DXVK_URL}"
  else
    echo "[desktop-iso] [warn] DXVK fetch skipped (run dayos-runtime-setup dxvk on first boot)"
  fi
  rm -rf "${TMP_DXVK}"
fi

# Strip apt caches, docs & non-English locales to keep final ISO comfortably under 2.0 GiB
chroot "${CHROOT}" apt-get clean
rm -rf "${CHROOT}/var/lib/apt/lists/"* "${CHROOT}/usr/share/doc/"* "${CHROOT}/usr/share/man/"*
find "${CHROOT}/usr/share/locale" -mindepth 1 -maxdepth 1 ! -name 'en*' -exec rm -rf {} + 2>/dev/null || true

echo "[desktop-iso] 4/7 Installing DayOS Rust tools, eBPF probe, configs & Prism Glass desktop..."
for bin in uappd pkg day-theme day-edr day-compositor; do
  cp "${ROOT}/crates/target/release/${bin}" "${CHROOT}/usr/local/bin/${bin}"
  chmod +x "${CHROOT}/usr/local/bin/${bin}"
done
mkdir -p "${CHROOT}/lib/dayos" "${CHROOT}/usr/share/dayos" "${CHROOT}/etc/dayos" "${CHROOT}/etc/binfmt.d"
cp "${ROOT}/security/edr/dayos_edr.bpf.o" "${CHROOT}/lib/dayos/dayos_edr.bpf.o"
cp "${ROOT}/shell/dayos-desktop-studio.html" "${CHROOT}/usr/share/dayos/dayos-desktop-studio.html"
cp "${ROOT}/docs/SUPER_SYSTEM_ROADMAP.md" "${CHROOT}/usr/share/dayos/SUPER_SYSTEM_ROADMAP.md"
cp "${ROOT}/boot/uki/os-release" "${CHROOT}/etc/os-release"
cp "${ROOT}/compatibility/binfmt.d/dayos-universal.conf" "${CHROOT}/etc/binfmt.d/dayos-universal.conf"
cp -r "${ROOT}/security" "${ROOT}/graphics" "${ROOT}/boot" "${CHROOT}/etc/dayos/"
cp -r "${ROOT}/build/desktop-overlay/." "${CHROOT}/"
chmod +x "${CHROOT}/usr/local/bin/dayos-session" "${CHROOT}/usr/local/bin/dayos-runtime-setup" "${CHROOT}/etc/xdg/labwc/autostart"

# Generate crisp 1280x720 Prism Glass ambient gradient wallpaper using pure Python stdlib
python3 - <<PY
import struct, zlib, math
w, h = 1280, 720
rows = []
for y in range(h):
    v = y / h
    row = bytearray([0])
    for x in range(w):
        u = x / w
        d1 = math.exp(-((u-0.25)**2 + (v-0.32)**2) * 7.5)
        d2 = math.exp(-((u-0.78)**2 + (v-0.42)**2) * 6.5)
        d3 = math.exp(-((u-0.52)**2 + (v-0.82)**2) * 8.0)
        r = int(min(255, 8 + 34*d1 + 168*d2 + 52*d3))
        g = int(min(255, 13 + 211*d1 + 85*d2 + 211*d3))
        b = int(min(255, 28 + 238*d1 + 247*d2 + 153*d3))
        row.extend((r, g, b))
    rows.append(bytes(row))
raw = b"".join(rows)
def chunk(tag, data):
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff)
png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b"")
with open("${CHROOT}/usr/share/dayos/wallpaper-prism.png", "wb") as f:
    f.write(png)
PY

# Create live user `day` (password: dayos) with passwordless sudo & auto-login -> Wayland desktop
chroot "${CHROOT}" bash -c '
  set -euo pipefail
  echo "dayos" > /etc/hostname
  useradd -m -s /bin/bash -G sudo,video,audio,render,input,netdev day || true
  echo "day:dayos" | chpasswd
  echo "root:dayos" | chpasswd
  echo "day ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/dayos-live
  chmod 0440 /etc/sudoers.d/dayos-live
  systemctl enable NetworkManager 2>/dev/null || true
'

mkdir -p "${CHROOT}/etc/systemd/system/getty@tty1.service.d"
cat > "${CHROOT}/etc/systemd/system/getty@tty1.service.d/autologin.conf" <<'EOF'
[Service]
ExecStart=
ExecStart=-/sbin/agetty --autologin day --noclear %I $TERM
EOF

cat > "${CHROOT}/home/day/.bash_profile" <<'EOF'
if [ -z "${WAYLAND_DISPLAY:-}" ] && [ "$(tty)" = "/dev/tty1" ]; then
  exec /usr/local/bin/dayos-session prism-glass
fi
EOF
chroot "${CHROOT}" chown day:day /home/day/.bash_profile

echo "[desktop-iso] 5/7 Extracting kernel & initramfs for live boot..."
VMLINUZ="$(find "${CHROOT}/boot" -maxdepth 1 -name 'vmlinuz-*' | sort | tail -n1)"
INITRD="$(find "${CHROOT}/boot" -maxdepth 1 -name 'initrd.img-*' | sort | tail -n1)"
if [[ -z "${VMLINUZ}" || -z "${INITRD}" ]]; then
  echo "error: kernel or initrd not generated inside chroot!" >&2
  exit 1
fi
cp "${VMLINUZ}" "${ISO_DIR}/boot/vmlinuz"
cp "${INITRD}" "${ISO_DIR}/boot/initrd.img"

# Unmount chroot virtual filesystems before packing SquashFS
cleanup

echo "[desktop-iso] 6/7 Compressing rootfs into SquashFS (zstd level ${ZSTD_LEVEL})..."
mksquashfs "${CHROOT}" "${ISO_DIR}/live/filesystem.squashfs" \
  -comp zstd -Xcompression-level "${ZSTD_LEVEL}" -b 1M -noappend -quiet
echo "[desktop-iso] SquashFS size: $(du -h "${ISO_DIR}/live/filesystem.squashfs" | awk '{print $1}')"

cat > "${ISO_DIR}/boot/grub/grub.cfg" <<'EOF'
set timeout=5
set default=0

menuentry "DayOS 1.1 — Prism Glass Desktop (Floating Wayland)" {
    linux /boot/vmlinuz boot=live quiet splash dayos.theme=prism-glass
    initrd /boot/initrd.img
}

menuentry "DayOS 1.1 — Funky Arch Desktop (Sway BSP Tiling)" {
    linux /boot/vmlinuz boot=live quiet splash dayos.theme=funky-arch
    initrd /boot/initrd.img
}

menuentry "DayOS 1.1 — Safe Graphics / VirtualBox Mode (nomodeset)" {
    linux /boot/vmlinuz boot=live nomodeset dayos.theme=prism-glass
    initrd /boot/initrd.img
}

menuentry "DayOS 1.1 — Debug Serial Console (ttyS0)" {
    linux /boot/vmlinuz boot=live console=ttyS0,115200n8 dayos.theme=prism-glass
    initrd /boot/initrd.img
}

menuentry "Reboot" { reboot }
menuentry "Power Off" { halt }
EOF

echo "[desktop-iso] 7/7 Building hybrid BIOS + UEFI ISO with grub-mkrescue..."
grub-mkrescue -o "${ISO_PATH}" "${ISO_DIR}" -volid "DAYOS_DESKTOP_1_1" >/dev/null 2>&1

ls -lh "${ISO_PATH}"
(cd "${OUT_DIR}" && sha256sum "${ISO_NAME}" > SHA256SUMS.txt)
cat "${OUT_DIR}/SHA256SUMS.txt"
echo "[desktop-iso] SUCCESS: ${ISO_PATH}"
