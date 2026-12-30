# DayOS Smithay Wayland Compositor Architecture (`day-compositor`)

Target RAM budget: **60–100 MB idle** (Rust + Smithay + Vulkan/GLES2 custom glass shader pass).

## Layer Diagram

```text
+-------------------------------------------------------------------+
|  User Apps & Foreign Runtimes                                     |
|  Native Wayland | Xwayland (on-demand) | Wine/DXVK | Waydroid     |
|  (DMA-BUF zero-copy) | Darling (Metal->Vulkan) | Safe Run vsock   |
+-------------------------------------------------------------------+
                               |
                               v
+-------------------------------------------------------------------+
|  day-compositor (Smithay)                                         |
|  1. xdg-shell + wlr-layer-shell (taskbar/top bar/widgets)         |
|  2. LayoutEngine (Floating+Snap | Funky BSP Tiling | Ribbon)      |
|  3. ThemeHotReload (watches ~/.config/dayos/theme.toml via notify)|
|  4. GlassShaderPass (Dual-Kawase blur + chromatic rim + grain)    |
|  5. AudioReactiveUniforms (PipeWire FFT -> bar heights/glow)      |
|  6. WidgetHost (sandboxed Lua / WASM overlay surfaces)            |
+-------------------------------------------------------------------+
                               |
                               v
+-------------------------------------------------------------------+
|  Hardware Backend (Smithay)                                       |
|  DRM/KMS (atomic modeset) | GBM/DMA-BUF | libinput | PipeWire     |
+-------------------------------------------------------------------+
```

## Glass Shader Pass (GLSL / WGSL)
1. **Background Capture**: Render wallpaper shader (or live desktop region) into half-res FBO.
2. **Dual-Kawase Blur**: Run `N` downsample/upsample passes scaled by `blur_px` (automatically reduced to `1` pass when battery `<20%` via the Adaptive Glass Power Governor).
3. **Chromatic Edge Refraction**: Offset R/B channels along SDF rounded-rect edge normals proportional to `refraction_chromatic`.
4. **Specular Rim + Noise Grain**: Add subtle top-edge Fresnel highlight and triangular-PDF grain to prevent gradient banding.
5. **Audio-Reactive Accent Pulse**: Feed 16-band PipeWire FFT energy into border glow & visualizer layer surfaces.

## Security Boundaries
- Safe Run micro-VM surfaces connect exclusively via `AF_VSOCK` with a distinctamber/rose security border drawn **by the compositor itself** (unspoofable by the guest!).
- eBPF `SIGSTOP` alerts render on the top-most `Overlay` layer shell surface, preventing malicious apps from covering or clickjacking the prompt.
- Per-app screenshot/screencast access is gated through `xdg-desktop-portal-dayos`.
