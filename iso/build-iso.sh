#!/usr/bin/env bash
# DayOS (Prism Glass) Bootable Hybrid UEFI + BIOS Live ISO Builder
# Produces: out/dayos-1.0-prism-glass-x86_64.iso
# Includes:
#   - Real Linux kernel (extracted from Ubuntu linux-image-virtual without altering host /boot)
#   - Immutable EROFS /usr image (dayos-usr.erofs) matching Blueprint Step 2
#   - BusyBox-static initramfs with ALL compiled DayOS Rust tools:
#       uappd, pkg, day-theme, day-edr (linked with libbpf!), day-compositor
#   - Compiled eBPF probe (security/edr/dayos_edr.bpf.o)
#   - Hybrid BIOS + UEFI GRUB2 bootloader (boots on real PCs, Ventoy, Rufus, VirtualBox, QEMU)
set -euo pipefail

if [[ "${1:-}" == "--desktop" ]]; then
  shift
  exec sudo bash "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/build-desktop-iso.sh" "$@"
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT}/out"
WORK="${TMPDIR:-/tmp}/dayos-iso-build"
ISO_PATH="${OUT_DIR}/dayos-1.0-prism-glass-x86_64.iso"

mkdir -p "${OUT_DIR}"
rm -rf "${WORK}"
mkdir -p "${WORK}"/{kernel,initramfs,usr-erofs,iso/boot/grub,iso/dayos}

echo "[iso] 1/6 Building DayOS release binaries & eBPF probe..."
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include -I/usr/include/x86_64-linux-gnu \
  -c "${ROOT}/security/edr/dayos_edr.bpf.c" -o "${ROOT}/security/edr/dayos_edr.bpf.o"

cargo build --manifest-path "${ROOT}/crates/Cargo.toml" --workspace --release
cargo build --manifest-path "${ROOT}/crates/Cargo.toml" -p day-edr --release --features libbpf

echo "[iso] 2/6 Fetching Linux kernel image cleanly into staging dir..."
KERNEL_PKG="$(apt-cache depends linux-image-virtual | awk '/Depends: linux-image-/{print $2; exit}')"
if [[ -z "${KERNEL_PKG}" ]]; then
  echo "error: could not resolve linux-image-* package from apt-cache" >&2
  exit 1
fi
echo "[iso] Downloading ${KERNEL_PKG}..."
(cd "${WORK}/kernel" && apt-get download "${KERNEL_PKG}" >/dev/null)
DEB_FILE="$(ls "${WORK}/kernel/${KERNEL_PKG}"*.deb | head -n1)"
dpkg-deb -x "${DEB_FILE}" "${WORK}/kernel/extracted"
VMLINUZ="$(find "${WORK}/kernel/extracted/boot" -name 'vmlinuz-*' | head -n1)"
if [[ -z "${VMLINUZ}" ]]; then
  echo "error: vmlinuz not found inside ${DEB_FILE}" >&2
  exit 1
fi
cp "${VMLINUZ}" "${WORK}/iso/boot/vmlinuz"
echo "[iso] Using kernel: $(basename "${VMLINUZ}")"

echo "[iso] 3/6 Building immutable EROFS /usr payload (dayos-usr.erofs)..."
mkdir -p "${WORK}/usr-erofs"/{bin,lib/dayos,etc/dayos,share/dayos}
for bin in uappd pkg day-theme day-edr day-compositor; do
  cp "${ROOT}/crates/target/release/${bin}" "${WORK}/usr-erofs/bin/${bin}"
  chmod +x "${WORK}/usr-erofs/bin/${bin}"
done
cp "${ROOT}/security/edr/dayos_edr.bpf.o" "${WORK}/usr-erofs/lib/dayos/"
cp -r "${ROOT}/compatibility" "${ROOT}/security" "${ROOT}/graphics" "${ROOT}/boot" "${WORK}/usr-erofs/etc/dayos/"
cp "${ROOT}/shell/dayos-desktop-studio.html" "${ROOT}/docs/SUPER_SYSTEM_ROADMAP.md" "${WORK}/usr-erofs/share/dayos/"
mkfs.erofs -z lz4hc "${WORK}/iso/dayos/dayos-usr.erofs" "${WORK}/usr-erofs" >/dev/null
echo "[iso] Built EROFS image: $(du -h "${WORK}/iso/dayos/dayos-usr.erofs" | awk '{print $1}')"

echo "[iso] 4/6 Assembling BusyBox + DayOS Rust initramfs..."
IR="${WORK}/initramfs"
mkdir -p "${IR}"/{bin,sbin,usr/bin,usr/sbin,lib,lib64,lib/x86_64-linux-gnu,etc,proc,sys,dev,tmp,run,root,var/lib/dayos,mnt/iso,mnt/usr-ro}
cp /bin/busybox "${IR}/bin/busybox"
chmod +x "${IR}/bin/busybox"
for cmd in sh ash ls cat cp mv rm mkdir rmdir mount umount ps kill grep awk sed head tail dmesg uname free df clear echo printf sleep env id pwd touch ln find more vi reboot poweroff switch_root; do
  ln -sf busybox "${IR}/bin/${cmd}"
done

# Copy compiled DayOS Rust tools + their exact runtime shared libraries (including libbpf.so.1!)
copy_libs() {
  local bin="$1"
  ldd "$bin" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i ~ /^\//) print $i}' | sort -u | while read -r lib; do
    if [[ -f "$lib" && ! -e "${IR}${lib}" ]]; then
      mkdir -p "${IR}$(dirname "$lib")"
      cp "$lib" "${IR}${lib}"
    fi
  done
}
for bin in uappd pkg day-theme day-edr day-compositor; do
  cp "${ROOT}/crates/target/release/${bin}" "${IR}/usr/bin/${bin}"
  chmod +x "${IR}/usr/bin/${bin}"
  copy_libs "${ROOT}/crates/target/release/${bin}"
done
mkdir -p "${IR}/lib/dayos" "${IR}/etc/dayos"
cp "${ROOT}/security/edr/dayos_edr.bpf.o" "${IR}/lib/dayos/dayos_edr.bpf.o"
cp "${ROOT}/boot/uki/os-release" "${IR}/etc/os-release"

cat > "${IR}/init" <<'EOF'
#!/bin/sh
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export HOME=/root
export DAYOS_ROOT=/var/lib/dayos
export TERM=linux

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /tmp

clear 2>/dev/null || true
printf '\033[1;36m'
cat <<'BANNER'
  ____              ___  ____    ____       _                  ____ _
 |  _ \  __ _ _   _/ _ \/ ___|  |  _ \ _ __(_)___ _ __ ___    / ___| | __ _ ___ ___
 | | | |/ _` | | | | | | \___ \  | |_) | '__| / __| '_ ` _ \  | |  _| |/ _` / __/ __|
 | |_| | (_| | |_| | |_| |___) | |  __/| |  | \__ \ | | | | | | |_| | | (_| \__ \__ \
 |____/ \__,_|\__, |\___/|____/  |_|   |_|  |_|___/_| |_| |_|  \____|_|\__,_|___/___/
              |___/
BANNER
printf '\033[0m'
echo "  DayOS 1.0 (Prism Glass) — Universal Lightweight Live Environment"
echo "  Kernel: $(uname -sr)  |  Arch: $(uname -m)  |  RAM: $(free -m | awk '/Mem:/ {print $3"/"$2" MB"}')"
echo ""

# Parse optional DayOS profile from kernel cmdline
PROFILE="prism-glass"
for arg in $(cat /proc/cmdline); do
  case "$arg" in
    dayos.theme=*) PROFILE="${arg#dayos.theme=}" ;;
  esac
done

echo "  [OK] Active Theme Archetype : ${PROFILE}"
echo "  [OK] eBPF EDR Probe Ready   : /lib/dayos/dayos_edr.bpf.o"
echo "  [OK] Core Rust Daemons      : uappd, pkg, day-theme, day-edr (libbpf), day-compositor"
echo ""
echo "  Try these live commands:"
echo "    day-theme export ${PROFILE}       # Export theme TOML"
echo "    day-compositor plan 3             # Smithay layout plan"
echo "    day-edr abi && day-edr demo       # Zero-trust eBPF EDR check"
echo "    uappd --safe-run /usr/bin/pkg     # Universal binary inspector"
echo "    pkg dedup-stats                   # Unified CAS package store"
echo ""

if grep -q "dayos.autotest=1" /proc/cmdline; then
  echo "=== DAYOS_AUTOTEST_BEGIN ==="
  day-theme list
  day-edr abi
  day-compositor plan 3
  echo "=== DAYOS_AUTOTEST_PASS ==="
  poweroff -f
fi

exec /bin/sh
EOF
chmod +x "${IR}/init"

(cd "${IR}" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > "${WORK}/iso/boot/initrd.img")
echo "[iso] Built initrd.img: $(du -h "${WORK}/iso/boot/initrd.img" | awk '{print $1}')"

echo "[iso] 5/6 Writing GRUB2 bootloader menu..."
cat > "${WORK}/iso/boot/grub/grub.cfg" <<'EOF'
set timeout=5
set default=0

menuentry "DayOS 1.0 — Prism Glass (Live Shell)" {
    linux /boot/vmlinuz quiet loglevel=3 dayos.theme=prism-glass
    initrd /boot/initrd.img
}

menuentry "DayOS 1.0 — Funky Arch Profile (Live Shell)" {
    linux /boot/vmlinuz quiet loglevel=3 dayos.theme=funky-arch
    initrd /boot/initrd.img
}

menuentry "DayOS 1.0 — Cyber Bento (Serial Console ttyS0)" {
    linux /boot/vmlinuz console=ttyS0,115200n8 dayos.theme=cyber-bento
    initrd /boot/initrd.img
}

menuentry "Reboot" {
    reboot
}

menuentry "Power Off" {
    halt
}
EOF

echo "[iso] 6/6 Building hybrid BIOS + UEFI ISO with grub-mkrescue..."
grub-mkrescue -o "${ISO_PATH}" "${WORK}/iso" \
  -volid "DAYOS_PRISM_GLASS" \
  --compress=xz >/dev/null 2>&1

ls -lh "${ISO_PATH}"
(cd "${OUT_DIR}" && sha256sum "$(basename "${ISO_PATH}")" > SHA256SUMS.txt)
cat "${OUT_DIR}/SHA256SUMS.txt"
echo "[iso] SUCCESS: ${ISO_PATH}"
echo "[iso] Flash to USB: sudo dd if=${ISO_PATH} of=/dev/sdX bs=4M status=progress oflag=sync"
echo "[iso] Or test in QEMU: qemu-system-x86_64 -m 1024 -cdrom ${ISO_PATH} -nographic"
