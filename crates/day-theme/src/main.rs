//! day-theme — Expressive Glass & Funky Arch Personalization Engine
//! Exports declarative TOML and compositor JSON theme bundles including custom palettes,
//! audio-reactive visualizer config, and WASM/Lua desktop widget defaults.

use std::env;

#[derive(Debug, Clone)]
pub struct ThemeArchetype {
    pub id: String,
    pub name: String,
    pub vibe: String,
    pub layout_mode: String,
    pub taskbar_style: String,
    pub blur_px: u32,
    pub glass_opacity: f32,
    pub corner_radius_px: u32,
    pub window_gap_px: u32,
    pub border_width_px: u32,
    pub refraction_chromatic: f32,
    pub noise_grain: f32,
    pub motion_physics: String,
    pub wallpaper_shader: String,
    pub accent_primary: String,
    pub accent_secondary: String,
    pub accent_tertiary: String,
    pub sound_pack: String,
    pub icon_shape: String,
    pub light_mode: bool,
    pub audio_reactive: bool,
}

fn make(
    id: &str, name: &str, vibe: &str, layout: &str, bar: &str,
    blur: u32, opacity: f32, radius: u32, gap: u32, border: u32,
    chroma: f32, grain: f32, motion: &str, wall: &str,
    p: &str, s: &str, tr: &str, sound: &str, icon: &str, light: bool,
) -> ThemeArchetype {
    ThemeArchetype {
        id: id.into(), name: name.into(), vibe: vibe.into(),
        layout_mode: layout.into(), taskbar_style: bar.into(),
        blur_px: blur, glass_opacity: opacity, corner_radius_px: radius, window_gap_px: gap,
        border_width_px: border, refraction_chromatic: chroma, noise_grain: grain,
        motion_physics: motion.into(), wallpaper_shader: wall.into(),
        accent_primary: p.into(), accent_secondary: s.into(), accent_tertiary: tr.into(),
        sound_pack: sound.into(), icon_shape: icon.into(), light_mode: light, audio_reactive: true,
    }
}

pub fn archetypes() -> Vec<ThemeArchetype> {
    vec![
        make("prism-glass", "Prism Glass", "Modern expressive liquid frosted glass with cyan-violet ambient orbs", "floating-snap", "floating-pill", 26, 0.62, 20, 12, 1, 0.35, 0.04, "spring-silky", "aurora-orbs", "#22D3EE", "#A855F7", "#34D399", "crystal-soft", "squircle", false),
        make("funky-arch", "Funky Arch", "Playful Hyprland-inspired BSP tiling with glowing borders, chunky gaps & split bar", "bsp-tiling", "split-arch-top", 18, 0.72, 16, 16, 2, 0.65, 0.07, "spring-bouncy", "prism-flow", "#FF5DA2", "#38BDF8", "#FACC15", "synth-pop", "hexagon", false),
        make("windows-next", "Windows Next", "Ultra-light familiar bottom taskbar, Snap Layouts & crisp Mica frosting", "floating-snap", "windows-taskbar", 22, 0.78, 12, 8, 1, 0.12, 0.02, "snappy-fluent", "liquid-mesh", "#60A5FA", "#818CF8", "#2DD4BF", "fluent-chime", "rounded-square", false),
        make("cyber-bento", "Cyber Bento", "Bold bento island dock, scrollable ribbon tiling & electric lime/cyan highlights", "scroll-ribbon", "bento-island", 20, 0.68, 22, 14, 2, 0.55, 0.05, "spring-elastic", "synth-grid", "#A3E635", "#22D3EE", "#F472B6", "glitch-crisp", "pill", false),
        make("minimal-zen", "Minimal Zen", "Distraction-free whisper-thin frosted slate with ultra-low GPU overhead", "bsp-tiling", "minimal-dock", 10, 0.88, 10, 10, 1, 0.00, 0.01, "instant-focus", "minimal-ink", "#CBD5E1", "#94A3B8", "#64748B", "muted", "circle", false),
        make("neo-retro", "Neo-Retro Y2K", "Candy translucent glass, playful wobble physics & sunset holographic accents", "floating-snap", "floating-pill", 30, 0.55, 28, 18, 2, 0.85, 0.08, "wobbly-gel", "sunset-holo", "#FB7185", "#FBBF24", "#38BDF8", "aqua-bubble", "blob", true),
    ]
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

pub fn render_toml(t: &ThemeArchetype) -> String {
    format!(
        "[theme]\nid = \"{}\"\nname = \"{}\"\nvibe = \"{}\"\nlight_mode = {}\n\n[shell]\nlayout_mode = \"{}\"\ntaskbar_style = \"{}\"\nicon_shape = \"{}\"\nsound_pack = \"{}\"\n\n[glass]\nblur_px = {}\nglass_opacity = {:.2}\ncorner_radius_px = {}\nwindow_gap_px = {}\nborder_width_px = {}\nrefraction_chromatic = {:.2}\nnoise_grain = {:.2}\n\n[motion]\nphysics = \"{}\"\nwallpaper_shader = \"{}\"\n\n[palette]\nprimary = \"{}\"\nsecondary = \"{}\"\ntertiary = \"{}\"\n\n[widgets]\naudio_visualizer = {}\nsystem_shield = true\npomodoro_clock = true\nlua_wasm_sandbox = true\n",
        t.id, t.name, t.vibe, t.light_mode, t.layout_mode, t.taskbar_style, t.icon_shape, t.sound_pack,
        t.blur_px, t.glass_opacity, t.corner_radius_px, t.window_gap_px, t.border_width_px,
        t.refraction_chromatic, t.noise_grain, t.motion_physics, t.wallpaper_shader,
        t.accent_primary, t.accent_secondary, t.accent_tertiary, t.audio_reactive
    )
}

pub fn render_json(t: &ThemeArchetype) -> String {
    format!(
        "{{\"id\":\"{}\",\"name\":\"{}\",\"light\":{},\"audio_reactive\":{},\"layout\":\"{}\",\"taskbar\":\"{}\",\"blur_px\":{},\"opacity\":{:.2},\"radius_px\":{},\"gap_px\":{},\"border_px\":{},\"chromatic\":{:.2},\"grain\":{:.2},\"motion\":\"{}\",\"wallpaper\":\"{}\",\"palette\":[\"{}\",\"{}\",\"{}\"]}}",
        json_escape(&t.id), json_escape(&t.name), t.light_mode, t.audio_reactive,
        json_escape(&t.layout_mode), json_escape(&t.taskbar_style), t.blur_px, t.glass_opacity,
        t.corner_radius_px, t.window_gap_px, t.border_width_px, t.refraction_chromatic,
        t.noise_grain, json_escape(&t.motion_physics), json_escape(&t.wallpaper_shader),
        json_escape(&t.accent_primary), json_escape(&t.accent_secondary), json_escape(&t.accent_tertiary)
    )
}

fn apply_flags(t: &mut ThemeArchetype, args: &[String]) {
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--blur" if i + 1 < args.len() => { if let Ok(v) = args[i + 1].parse() { t.blur_px = v; } i += 1; }
            "--opacity" if i + 1 < args.len() => { if let Ok(v) = args[i + 1].parse() { t.glass_opacity = v; } i += 1; }
            "--radius" if i + 1 < args.len() => { if let Ok(v) = args[i + 1].parse() { t.corner_radius_px = v; } i += 1; }
            "--gap" if i + 1 < args.len() => { if let Ok(v) = args[i + 1].parse() { t.window_gap_px = v; } i += 1; }
            "--layout" if i + 1 < args.len() => { t.layout_mode = args[i + 1].clone(); i += 1; }
            "--bar" if i + 1 < args.len() => { t.taskbar_style = args[i + 1].clone(); i += 1; }
            "--primary" if i + 1 < args.len() => { t.accent_primary = args[i + 1].clone(); i += 1; }
            "--secondary" if i + 1 < args.len() => { t.accent_secondary = args[i + 1].clone(); i += 1; }
            "--tertiary" if i + 1 < args.len() => { t.accent_tertiary = args[i + 1].clone(); i += 1; }
            "--light" => t.light_mode = true,
            "--no-audio" => t.audio_reactive = false,
            _ => {}
        }
        i += 1;
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let list = archetypes();
    match args.first().map(|s| s.as_str()) {
        Some("list") | None => {
            println!("DayOS Expressive Desktop Archetypes:");
            for t in &list {
                println!("  {:<14} | {:<14} | {:<16} | {}", t.id, t.layout_mode, t.taskbar_style, t.vibe);
            }
        }
        Some("export") if args.len() >= 2 => {
            let id = &args[1];
            let json = args.iter().any(|a| a == "--json");
            match list.iter().find(|t| t.id == *id).cloned() {
                Some(mut t) => {
                    apply_flags(&mut t, &args[2..]);
                    if json { println!("{}", render_json(&t)); } else { print!("{}", render_toml(&t)); }
                }
                None => { eprintln!("error: unknown archetype '{id}'"); std::process::exit(1); }
            }
        }
        _ => println!("Usage: day-theme [list | export <id> [--json] [--blur N] [--gap N] [--primary #HEX] [--light] [--no-audio]]"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_flags_override_archetype() {
        let mut t = archetypes().into_iter().find(|a| a.id == "funky-arch").unwrap();
        let flags = vec!["--primary".into(), "#00FFAA".into(), "--gap".into(), "22".into(), "--light".into()];
        apply_flags(&mut t, &flags);
        let toml = render_toml(&t);
        assert!(toml.contains("#00FFAA"));
        assert!(toml.contains("window_gap_px = 22"));
        assert!(toml.contains("light_mode = true"));
        assert!(toml.contains("audio_visualizer = true"));
    }
}
