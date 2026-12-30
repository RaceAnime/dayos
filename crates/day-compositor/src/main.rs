//! day-compositor — DayOS Smithay Wayland Compositor Core (Layout, Shaders & Theme Hot-Reload)
//! Pure-Rust geometry, BSP auto-tiling, Snap Layouts, scrollable ribbon layout,
//! GPU GlassUniforms packing, and declarative TOML theme loader designed to plug straight
//! into Smithay's `State`, `Space<Window>`, and Vulkan/GLES2 custom renderer pipeline.

use std::env;
use std::fs;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutMode {
    FloatingSnap,
    BspTiling,
    ScrollRibbon,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapZone {
    LeftHalf,
    RightHalf,
    TopLeft,
    TopRight,
    BottomLeft,
    BottomRight,
    Maximize,
    LeftThird,
    CenterThird,
    RightThird,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GlassUniforms {
    pub blur_px: f32,
    pub opacity: f32,
    pub corner_radius_px: f32,
    pub border_width_px: f32,
    pub chromatic_offset: f32,
    pub noise_grain: f32,
    pub audio_energy: f32,
    pub adaptive_power_scale: f32,
    pub primary_rgba: [f32; 4],
    pub secondary_rgba: [f32; 4],
    pub tertiary_rgba: [f32; 4],
}

impl Default for GlassUniforms {
    fn default() -> Self {
        Self {
            blur_px: 26.0,
            opacity: 0.62,
            corner_radius_px: 20.0,
            border_width_px: 1.0,
            chromatic_offset: 0.35,
            noise_grain: 0.04,
            audio_energy: 0.0,
            adaptive_power_scale: 1.0,
            primary_rgba: hex_to_rgba("#22D3EE", 1.0),
            secondary_rgba: hex_to_rgba("#A855F7", 1.0),
            tertiary_rgba: hex_to_rgba("#34D399", 1.0),
        }
    }
}

/// Parse `#RRGGBB` hex string into normalized linear `[r, g, b, a]`.
pub fn hex_to_rgba(hex: &str, alpha: f32) -> [f32; 4] {
    let clean = hex.trim().trim_start_matches('#');
    if clean.len() == 6 {
        let r = u8::from_str_radix(&clean[0..2], 16).unwrap_or(255) as f32 / 255.0;
        let g = u8::from_str_radix(&clean[2..4], 16).unwrap_or(255) as f32 / 255.0;
        let b = u8::from_str_radix(&clean[4..6], 16).unwrap_or(255) as f32 / 255.0;
        return [r, g, b, alpha];
    }
    [0.13, 0.83, 0.93, alpha]
}

/// Adaptive Glass Power Governor: dials down GPU blur passes smoothly on low battery.
pub fn adaptive_blur_passes(uniforms: &GlassUniforms, battery_pct: u8, on_battery: bool) -> u32 {
    if uniforms.blur_px <= 0.5 {
        return 0;
    }
    if on_battery && battery_pct <= 20 {
        return 1;
    }
    let scaled = uniforms.blur_px * uniforms.adaptive_power_scale;
    ((scaled / 8.0).ceil() as u32).clamp(1, 6)
}

/// Compute Funky Arch BSP tiling geometry (master + vertical stack) with gaps.
pub fn compute_bsp_layout(area: Rect, count: usize, gap: i32, master_ratio: f32) -> Vec<Rect> {
    if count == 0 {
        return Vec::new();
    }
    let inner = Rect {
        x: area.x + gap,
        y: area.y + gap,
        w: (area.w - gap * 2).max(1),
        h: (area.h - gap * 2).max(1),
    };
    if count == 1 {
        return vec![inner];
    }
    let ratio = master_ratio.clamp(0.25, 0.75);
    let master_w = (((inner.w - gap) as f32) * ratio).round() as i32;
    let stack_w = (inner.w - gap - master_w).max(1);
    let mut rects = Vec::with_capacity(count);
    rects.push(Rect {
        x: inner.x,
        y: inner.y,
        w: master_w.max(1),
        h: inner.h,
    });
    let stack_n = (count - 1) as i32;
    let slot_h = ((inner.h - gap * (stack_n - 1)) / stack_n).max(1);
    for i in 0..stack_n {
        let y = inner.y + i * (slot_h + gap);
        let h = if i == stack_n - 1 { (inner.y + inner.h - y).max(1) } else { slot_h };
        rects.push(Rect {
            x: inner.x + master_w + gap,
            y,
            w: stack_w,
            h,
        });
    }
    rects
}

/// Compute scrollable Niri-style ribbon columns.
pub fn compute_ribbon_layout(area: Rect, count: usize, gap: i32, col_width: i32, scroll_x: i32) -> Vec<Rect> {
    let h = (area.h - gap * 2).max(1);
    let w = col_width.max(120);
    (0..count)
        .map(|i| Rect {
            x: area.x + gap + (i as i32) * (w + gap) - scroll_x,
            y: area.y + gap,
            w,
            h,
        })
        .collect()
}

/// Compute Windows Snap Layout zone rectangle inside `area`.
pub fn compute_snap_rect(area: Rect, zone: SnapZone, gap: i32) -> Rect {
    let iw = (area.w - gap * 2).max(1);
    let ih = (area.h - gap * 2).max(1);
    let hw = ((iw - gap) / 2).max(1);
    let hh = ((ih - gap) / 2).max(1);
    let tw = ((iw - gap * 2) / 3).max(1);
    let x0 = area.x + gap;
    let y0 = area.y + gap;
    match zone {
        SnapZone::LeftHalf => Rect { x: x0, y: y0, w: hw, h: ih },
        SnapZone::RightHalf => Rect { x: x0 + hw + gap, y: y0, w: iw - hw - gap, h: ih },
        SnapZone::TopLeft => Rect { x: x0, y: y0, w: hw, h: hh },
        SnapZone::TopRight => Rect { x: x0 + hw + gap, y: y0, w: iw - hw - gap, h: hh },
        SnapZone::BottomLeft => Rect { x: x0, y: y0 + hh + gap, w: hw, h: ih - hh - gap },
        SnapZone::BottomRight => Rect { x: x0 + hw + gap, y: y0 + hh + gap, w: iw - hw - gap, h: ih - hh - gap },
        SnapZone::Maximize => Rect { x: x0, y: y0, w: iw, h: ih },
        SnapZone::LeftThird => Rect { x: x0, y: y0, w: tw, h: ih },
        SnapZone::CenterThird => Rect { x: x0 + tw + gap, y: y0, w: tw, h: ih },
        SnapZone::RightThird => Rect { x: x0 + (tw + gap) * 2, y: y0, w: iw - (tw + gap) * 2, h: ih },
    }
}

/// Minimal hot-reload TOML loader matching `day-theme export` output (zero deps).
pub fn load_uniforms_from_toml(toml: &str) -> (LayoutMode, i32, GlassUniforms) {
    let mut mode = LayoutMode::FloatingSnap;
    let mut gap = 12;
    let mut u = GlassUniforms::default();

    for raw in toml.lines() {
        let mut in_quotes = false;
        let mut cut = raw.len();
        for (idx, ch) in raw.char_indices() {
            match ch {
                '"' => in_quotes = !in_quotes,
                '#' if !in_quotes => { cut = idx; break; }
                _ => {}
            }
        }
        let line = raw[..cut].trim();
        let Some((k, v)) = line.split_once('=') else { continue };
        let key = k.trim();
        let val = v.trim().trim_matches('"');
        match key {
            "layout_mode" => {
                mode = match val {
                    "bsp-tiling" => LayoutMode::BspTiling,
                    "scroll-ribbon" => LayoutMode::ScrollRibbon,
                    _ => LayoutMode::FloatingSnap,
                };
            }
            "window_gap_px" => if let Ok(n) = val.parse::<i32>() { gap = n.clamp(0, 64); },
            "blur_px" => if let Ok(n) = val.parse::<f32>() { u.blur_px = n.clamp(0.0, 64.0); },
            "glass_opacity" => if let Ok(n) = val.parse::<f32>() { u.opacity = n.clamp(0.2, 1.0); },
            "corner_radius_px" => if let Ok(n) = val.parse::<f32>() { u.corner_radius_px = n.clamp(0.0, 48.0); },
            "border_width_px" => if let Ok(n) = val.parse::<f32>() { u.border_width_px = n.clamp(0.0, 8.0); },
            "refraction_chromatic" => if let Ok(n) = val.parse::<f32>() { u.chromatic_offset = n.clamp(0.0, 1.0); },
            "noise_grain" => if let Ok(n) = val.parse::<f32>() { u.noise_grain = n.clamp(0.0, 0.5); },
            "primary" => u.primary_rgba = hex_to_rgba(val, 1.0),
            "secondary" => u.secondary_rgba = hex_to_rgba(val, 1.0),
            "tertiary" => u.tertiary_rgba = hex_to_rgba(val, 1.0),
            _ => {}
        }
    }
    (mode, gap, u)
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().map(|s| s.as_str()) == Some("plan") {
        let count = args.get(1).and_then(|s| s.parse::<usize>().ok()).unwrap_or(3);
        let theme_toml = args.get(2).and_then(|p| fs::read_to_string(p).ok()).unwrap_or_default();
        let (mode, gap, uniforms) = load_uniforms_from_toml(&theme_toml);
        let screen = Rect { x: 0, y: 0, w: 1920, h: 1080 };
        let rects = match mode {
            LayoutMode::BspTiling => compute_bsp_layout(screen, count, gap, 0.5),
            LayoutMode::ScrollRibbon => compute_ribbon_layout(screen, count, gap, 680, 0),
            LayoutMode::FloatingSnap => vec![
                compute_snap_rect(screen, SnapZone::LeftHalf, gap),
                compute_snap_rect(screen, SnapZone::TopRight, gap),
                compute_snap_rect(screen, SnapZone::BottomRight, gap),
            ].into_iter().take(count).collect(),
        };
        println!("DayOS Smithay Compositor Layout Plan ({mode:?}, gap={gap}px, blur_passes={})",
            adaptive_blur_passes(&uniforms, 85, false));
        for (i, r) in rects.iter().enumerate() {
            println!("  window[{i}] = x:{} y:{} w:{} h:{}", r.x, r.y, r.w, r.h);
        }
        return;
    }

    println!("DayOS day-compositor (Smithay Core Layout & Glass Shader Planner)");
    println!("Usage: day-compositor plan [window-count] [theme.toml]");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bsp_layout_fills_area_without_overlap() {
        let area = Rect { x: 0, y: 0, w: 1920, h: 1080 };
        let rects = compute_bsp_layout(area, 3, 12, 0.5);
        assert_eq!(rects.len(), 3);
        assert!(rects[0].x + rects[0].w + 12 <= rects[1].x);
        assert!(rects[1].y + rects[1].h + 12 <= rects[2].y);
    }

    #[test]
    fn toml_loader_parses_funky_arch_uniforms() {
        let sample = r##"
        [shell]
        layout_mode = "bsp-tiling"
        [glass]
        blur_px = 18
        window_gap_px = 16
        glass_opacity = 0.72
        refraction_chromatic = 0.65
        [palette]
        primary = "#FF5DA2"
        "##;
        let (mode, gap, u) = load_uniforms_from_toml(sample);
        assert_eq!(mode, LayoutMode::BspTiling);
        assert_eq!(gap, 16);
        assert_eq!(u.blur_px, 18.0);
        assert!((u.primary_rgba[0] - 1.0).abs() < 0.01);
        assert_eq!(adaptive_blur_passes(&u, 15, true), 1);
    }

    #[test]
    fn snap_zones_stay_in_bounds() {
        let area = Rect { x: 0, y: 0, w: 1280, h: 720 };
        let r = compute_snap_rect(area, SnapZone::RightThird, 10);
        assert!(r.x + r.w <= 1270);
        assert!(r.w > 300);
    }
}
