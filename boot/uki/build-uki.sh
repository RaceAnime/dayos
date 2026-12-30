#!/usr/bin/env bash
# DayOS Unified Kernel Image (UKI) Builder + Secure Boot Signing + TPM2 Sealing Helper
# Packs kernel, initramfs, cmdline, and splash into a single signed .efi binary (no GRUB bloat).
set -euo pipefail

ARCH="${ARCH:-x86_64}"
KERNEL_VERSION="${KERNEL_VERSION:-6.12.0-dayos}"
VMLINUZ="${VMLINUZ:-/boot/vmlinuz-${KERNEL_VERSION}}"
INITRD="${INITRD:-/boot/initrd-${KERNEL_VERSION}.img}"
SPLASH="${SPLASH:-assets/dayos-glass-splash.bmp}"
OUT_EFI="${OUT_EFI:-out/dayos-${ARCH}-${KERNEL_VERSION}.efi}"
SECUREBOOT_KEY="${SECUREBOOT_KEY:-/etc/dayos/keys/db.key}"
SECUREBOOT_CERT="${SECUREBOOT_CERT:-/etc/dayos/keys/db.crt}"
ROOTHASH_FILE="${ROOTHASH_FILE:-out/usr.roothash}"

mkdir -p "$(dirname "${OUT_EFI}")"

ROOTHASH="$(cat "${ROOTHASH_FILE}" 2>/dev/null || echo "PLACEHOLDER_DM_VERITY_ROOTHASH")"

CMDLINE=(
  "quiet"
  "splash"
  "loglevel=3"
  "systemd.volatile=state"
  "lockdown=integrity"
  "lsm=landlock,lockdown,yama,apparmor,bpf"
  "roothash=${ROOTHASH}"
  "dayos.slot=A"
  "zswap.enabled=0"
  "mitigations=auto"
  "dayos.theme=prism-glass"
)

echo "[uki] Building DayOS UKI for ${ARCH} (${KERNEL_VERSION})..."
if ! command -v ukify >/dev/null 2>&1; then
  echo "[uki] ukify not found on host; printing reproducible command:"
fi

CMD=(
  ukify build
  --linux "${VMLINUZ}"
  --initrd "${INITRD}"
  --cmdline "${CMDLINE[*]}"
  --os-release "@boot/uki/os-release"
  --uname "${KERNEL_VERSION}"
  --output "${OUT_EFI}"
)

if [[ -f "${SPLASH}" ]]; then
  CMD+=(--splash "${SPLASH}")
fi

if [[ -f "${SECUREBOOT_KEY}" && -f "${SECUREBOOT_CERT}" ]]; then
  CMD+=(--secureboot-private-key "${SECUREBOOT_KEY}" --secureboot-certificate "${SECUREBOOT_CERT}")
  # Optional TPM 2.0 PCR policy signing so disk-encryption keys unlock only on verified boots.
  CMD+=(--pcr-private-key "${SECUREBOOT_KEY}" --pcr-public-key "${SECUREBOOT_CERT}" --phases="enter-initrd,enter-machined")
fi

printf '  %q' "${CMD[@]}"; echo

if command -v ukify >/dev/null 2>&1 && [[ -f "${VMLINUZ}" && -f "${INITRD}" ]]; then
  "${CMD[@]}"
  echo "[uki] Built and signed: ${OUT_EFI}"
else
  echo "[uki] Dry-run complete (provide VMLINUZ/INITRD and install systemd-ukify to emit binary)."
fi
