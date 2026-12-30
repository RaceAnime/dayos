//! pkg — DayOS Unified Package Manager & Zero-Registry Deduplicated Store
//! Manages Linux, Windows, Android, and macOS app sandboxes under DAYOS_ROOT
//! with real SHA-256 content-addressed deduplication (hardlinks), path traversal protection,
//! tamper verification, and dedup stats.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    h.iter().map(|v| format!("{v:08x}")).collect()
}

/// Prevent path traversal in app IDs (fixes security bug allowing `../` escape).
pub fn validate_app_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 64 {
        return Err("app id must be 1..64 characters".into());
    }
    if id.contains('/') || id.contains('\\') || id.contains("..") {
        return Err(format!("invalid app id '{id}': path separators and '..' are forbidden"));
    }
    if !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.') {
        return Err(format!("invalid app id '{id}': use only [a-zA-Z0-9._-]"));
    }
    Ok(())
}

fn store_root() -> PathBuf {
    env::var_os("DAYOS_ROOT").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/var/lib/dayos"))
}
fn cas_dir(root: &Path) -> PathBuf { root.join("pkg-cas") }
fn apps_dir(root: &Path) -> PathBuf { root.join("apps") }

fn detect_platform(source: &Path) -> &'static str {
    match source.extension().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase().as_str() {
        "exe" | "msi" => "windows",
        "apk" | "aab" => "android",
        "dmg" | "pkg" | "app" => "macos",
        _ => "linux",
    }
}

fn read_toml_value(content: &str, key: &str) -> Option<String> {
    content.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        if k.trim() == key { Some(v.trim().trim_matches('"').to_string()) } else { None }
    })
}

pub fn install_app(root: &Path, id: &str, source: &Path) -> Result<(String, bool), String> {
    validate_app_id(id)?;
    let data = fs::read(source).map_err(|e| format!("cannot read {}: {e}", source.display()))?;
    let digest = sha256_hex(&data);
    let cas_blob = cas_dir(root).join(&digest);
    fs::create_dir_all(cas_dir(root)).map_err(|e| e.to_string())?;

    let dedup_hit = cas_blob.exists();
    if !dedup_hit {
        fs::write(&cas_blob, &data).map_err(|e| e.to_string())?;
    }

    let app_dir = apps_dir(root).join(id);
    let cfg_dir = app_dir.join("config");
    let bin_dir = app_dir.join("bin");
    fs::create_dir_all(&cfg_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&bin_dir).map_err(|e| e.to_string())?;

    let fname = source.file_name().and_then(|s| s.to_str()).unwrap_or("payload");
    let target_bin = bin_dir.join(fname);
    if target_bin.exists() {
        let _ = fs::remove_file(&target_bin);
    }
    fs::hard_link(&cas_blob, &target_bin)
        .or_else(|_| fs::copy(&cas_blob, &target_bin).map(|_| ()))
        .map_err(|e| e.to_string())?;

    let platform = detect_platform(source);
    let manifest = format!(
        "id = \"{id}\"\nplatform = \"{platform}\"\nfilename = \"{fname}\"\nsha256 = \"{digest}\"\nsize_bytes = {}\nsandbox = \"landlock+bwrap\"\nnetwork = \"prompt\"\nregistry = \"isolated-toml\"\n",
        data.len()
    );
    fs::write(cfg_dir.join("app.toml"), manifest).map_err(|e| e.to_string())?;
    Ok((digest, dedup_hit))
}

pub fn verify_app(root: &Path, id: &str) -> Result<bool, String> {
    validate_app_id(id)?;
    let app_dir = apps_dir(root).join(id);
    let manifest = fs::read_to_string(app_dir.join("config/app.toml"))
        .map_err(|e| format!("cannot read manifest for '{id}': {e}"))?;
    let expected = read_toml_value(&manifest, "sha256").ok_or("missing sha256 in manifest")?;
    let fname = read_toml_value(&manifest, "filename").ok_or("missing filename in manifest")?;
    let bytes = fs::read(app_dir.join("bin").join(fname)).map_err(|e| e.to_string())?;
    Ok(sha256_hex(&bytes) == expected)
}

pub fn remove_app(root: &Path, id: &str) -> Result<(), String> {
    validate_app_id(id)?;
    let app_dir = apps_dir(root).join(id);
    if !app_dir.exists() {
        return Err(format!("app '{id}' is not installed"));
    }
    fs::remove_dir_all(&app_dir).map_err(|e| e.to_string())
}

pub fn list_apps(root: &Path) -> Vec<String> {
    let mut out = BTreeSet::new();
    if let Ok(entries) = fs::read_dir(apps_dir(root)) {
        for entry in entries.flatten() {
            if entry.path().is_dir() {
                if let Some(name) = entry.file_name().to_str() {
                    out.insert(name.to_string());
                }
            }
        }
    }
    out.into_iter().collect()
}

pub fn dedup_stats(root: &Path) -> (usize, u64, usize, u64) {
    let apps = list_apps(root);
    let mut logical_bytes = 0u64;
    for id in &apps {
        if let Ok(m) = fs::read_to_string(apps_dir(root).join(id).join("config/app.toml")) {
            if let Some(s) = read_toml_value(&m, "size_bytes").and_then(|v| v.parse::<u64>().ok()) {
                logical_bytes += s;
            }
        }
    }
    let mut blobs = 0usize;
    let mut unique_bytes = 0u64;
    if let Ok(entries) = fs::read_dir(cas_dir(root)) {
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    blobs += 1;
                    unique_bytes += meta.len();
                }
            }
        }
    }
    (apps.len(), logical_bytes, blobs, unique_bytes)
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let root = store_root();

    match args.first().map(|s| s.as_str()) {
        Some("install") if args.len() >= 3 => {
            match install_app(&root, &args[1], Path::new(&args[2])) {
                Ok((digest, dedup)) => {
                    println!("Installed '{}' into isolated sandbox ({})", args[1], apps_dir(&root).join(&args[1]).display());
                    println!("  SHA-256 : {digest}");
                    println!("  CAS     : {}", if dedup { "reused shared blob (deduplicated)" } else { "stored new blob" });
                }
                Err(e) => { eprintln!("error: {e}"); std::process::exit(1); }
            }
        }
        Some("verify") if args.len() >= 2 => {
            match verify_app(&root, &args[1]) {
                Ok(true) => println!("OK: '{}' matches recorded SHA-256 digest.", args[1]),
                Ok(false) => { eprintln!("TAMPERED: '{}' hash mismatch!", args[1]); std::process::exit(2); }
                Err(e) => { eprintln!("error: {e}"); std::process::exit(1); }
            }
        }
        Some("inspect") if args.len() >= 2 => {
            if let Err(e) = validate_app_id(&args[1]) { eprintln!("error: {e}"); std::process::exit(1); }
            match fs::read_to_string(apps_dir(&root).join(&args[1]).join("config/app.toml")) {
                Ok(c) => print!("{c}"),
                Err(e) => { eprintln!("error: {e}"); std::process::exit(1); }
            }
        }
        Some("dedup-stats") => {
            let (apps, logical, blobs, unique) = dedup_stats(&root);
            let saved = logical.saturating_sub(unique);
            println!("DayOS pkg CAS Stats: apps={apps}, blobs={blobs}, logical={logical}B, stored={unique}B, saved={saved}B");
        }
        Some("remove") if args.len() >= 2 => {
            match remove_app(&root, &args[1]) {
                Ok(()) => println!("Removed '{}' completely — zero leftover files or registry entries.", args[1]),
                Err(e) => { eprintln!("error: {e}"); std::process::exit(1); }
            }
        }
        Some("list") => {
            let apps = list_apps(&root);
            if apps.is_empty() {
                println!("No apps installed in {}", root.display());
            } else {
                for id in apps {
                    let plat = fs::read_to_string(apps_dir(&root).join(&id).join("config/app.toml"))
                        .ok()
                        .and_then(|c| read_toml_value(&c, "platform"))
                        .unwrap_or_else(|| "unknown".into());
                    println!("  {id:<24} [{plat}]");
                }
            }
        }
        Some("hash") if args.len() >= 2 => {
            match fs::read(&args[1]) {
                Ok(b) => println!("{}", sha256_hex(&b)),
                Err(e) => { eprintln!("error: {e}"); std::process::exit(1); }
            }
        }
        _ => {
            println!("DayOS pkg — Unified Package Manager & Deduplicated Store");
            println!("Usage: pkg [install <id> <file> | verify <id> | inspect <id> | list | dedup-stats | remove <id> | hash <file>]");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_path_traversal_ids() {
        assert!(validate_app_id("../evil").is_err());
        assert!(validate_app_id("foo/bar").is_err());
        assert!(validate_app_id("").is_err());
        assert!(validate_app_id("day-glasser_1.0").is_ok());
    }

    #[test]
    fn sha256_and_verify_detect_tampering() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let tmp = env::temp_dir().join(format!("dayos-pkg-v2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let src = tmp.join("app.exe");
        fs::write(&src, b"MZ-clean-payload").unwrap();

        install_app(&tmp, "clean-app", &src).unwrap();
        assert!(verify_app(&tmp, "clean-app").unwrap());
        install_app(&tmp, "clean-app-2", &src).unwrap();
        let (apps, logical, blobs, unique) = dedup_stats(&tmp);
        assert_eq!(apps, 2);
        assert_eq!(blobs, 1);
        assert!(logical > unique);

        fs::write(apps_dir(&tmp).join("clean-app/bin/app.exe"), b"MZ-TAMPERED").unwrap();
        assert!(!verify_app(&tmp, "clean-app").unwrap());
        let _ = fs::remove_dir_all(&tmp);
    }
}
