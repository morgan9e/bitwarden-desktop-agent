use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

const MANIFEST: &str = "com.8bit.bitwarden.json";
const DESCRIPTION: &str = "Bitwarden browser <-> bw-agent bridge";
const INTERVAL: Duration = Duration::from_secs(10);

pub fn manifest_dirs() -> Vec<PathBuf> {
    let home = std::env::var("HOME").map(PathBuf::from).unwrap_or_default();

    #[cfg(target_os = "macos")]
    {
        let s = home.join("Library/Application Support");
        [
            "Google/Chrome",
            "Chromium",
            "BraveSoftware/Brave-Browser",
            "Microsoft Edge",
            "Vivaldi",
            "Mozilla",
        ]
        .iter()
        .map(|b| s.join(b).join("NativeMessagingHosts"))
        .collect()
    }

    #[cfg(not(target_os = "macos"))]
    {
        let c = match std::env::var("XDG_CONFIG_HOME") {
            Ok(v) if !v.is_empty() => PathBuf::from(v),
            _ => home.join(".config"),
        };
        let mut dirs: Vec<PathBuf> = [
            "google-chrome",
            "chromium",
            "BraveSoftware/Brave-Browser",
            "microsoft-edge",
            "vivaldi",
        ]
        .iter()
        .map(|b| c.join(b).join("NativeMessagingHosts"))
        .collect();
        dirs.push(home.join(".mozilla/native-messaging-hosts"));
        dirs
    }
}

pub fn proxy_path() -> Option<PathBuf> {
    let proxy = std::env::current_exe().ok()?.parent()?.join("bw-proxy");
    proxy.is_file().then_some(proxy)
}

pub fn installed(dirs: &[PathBuf]) -> Vec<(PathBuf, Option<String>)> {
    dirs.iter()
        .map(|d| d.join(MANIFEST))
        .filter_map(|path| {
            let raw = fs::read(&path).ok()?;
            let target = serde_json::from_slice::<Value>(&raw)
                .ok()
                .and_then(|m| m.get("path")?.as_str().map(str::to_string));
            Some((path, target))
        })
        .collect()
}

pub struct Repair {
    pub path: PathBuf,
    pub previous: String,
    pub result: Result<(), String>,
}

pub fn repair(dirs: &[PathBuf], proxy: &Path) -> Vec<Repair> {
    let proxy_str = proxy.to_string_lossy();
    let mut repairs = Vec::new();

    for (path, target) in installed(dirs) {
        if target.as_deref() == Some(&*proxy_str) {
            continue;
        }
        let previous = target.unwrap_or_else(|| "(unreadable)".into());
        let result = rewrite(&path, &proxy_str);
        repairs.push(Repair { path, previous, result });
    }
    repairs
}

fn rewrite(path: &Path, proxy: &str) -> Result<(), String> {
    let raw = fs::read(path).map_err(|e| e.to_string())?;
    let mut manifest: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    let obj = manifest.as_object_mut().ok_or("manifest is not a JSON object")?;
    obj.insert("path".into(), Value::from(proxy));
    obj.insert("description".into(), Value::from(DESCRIPTION));

    let mut out = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    out.push(b'\n');
    crate::blob::write_atomic(path, &out)
}

pub fn watch(proxy: PathBuf) {
    let dirs = manifest_dirs();
    std::thread::spawn(move || {
        let mut failing: HashMap<PathBuf, String> = HashMap::new();
        loop {
            for r in repair(&dirs, &proxy) {
                match r.result {
                    Ok(()) => {
                        failing.remove(&r.path);
                        crate::log::warn(&format!(
                            "{} pointed at {}, repointed to {}",
                            r.path.display(),
                            r.previous,
                            proxy.display()
                        ));
                    }
                    Err(e) => {
                        if failing.get(&r.path) != Some(&e) {
                            crate::log::error(&format!("cannot repair {}: {e}", r.path.display()));
                            failing.insert(r.path, e);
                        }
                    }
                }
            }
            std::thread::sleep(INTERVAL);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("bw-nmhost-test-{name}-{}", std::process::id()));
        fs::remove_dir_all(&d).ok();
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn write(dir: &Path, manifest: &Value) {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join(MANIFEST), serde_json::to_vec(manifest).unwrap()).unwrap();
    }

    fn read(dir: &Path) -> Value {
        serde_json::from_slice(&fs::read(dir.join(MANIFEST)).unwrap()).unwrap()
    }

    #[test]
    fn a_hijacked_manifest_is_repointed_and_keeps_its_origins() {
        let root = tmpdir("hijacked");
        let dir = root.join("Chromium");
        let origins = json!(["chrome-extension://a/", "chrome-extension://b/"]);
        write(&dir, &json!({
            "name": "com.8bit.bitwarden",
            "path": "/Applications/Bitwarden.app/Contents/MacOS/desktop_proxy",
            "type": "stdio",
            "allowed_origins": origins,
        }));

        let repairs = repair(&[dir.clone()], Path::new("/opt/bw-proxy"));
        assert_eq!(repairs.len(), 1);
        assert!(repairs[0].result.is_ok());
        assert_eq!(repairs[0].previous, "/Applications/Bitwarden.app/Contents/MacOS/desktop_proxy");

        let m = read(&dir);
        assert_eq!(m["path"], "/opt/bw-proxy");
        assert_eq!(m["allowed_origins"], origins);
        assert_eq!(m["name"], "com.8bit.bitwarden");

        assert!(repair(&[dir], Path::new("/opt/bw-proxy")).is_empty());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_manifest_already_naming_bw_proxy_is_untouched() {
        let root = tmpdir("ours");
        let dir = root.join("Mozilla");
        write(&dir, &json!({"path": "/opt/bw-proxy", "allowed_extensions": ["x"]}));
        let before = fs::read(dir.join(MANIFEST)).unwrap();

        assert!(repair(&[dir.clone()], Path::new("/opt/bw-proxy")).is_empty());
        assert_eq!(fs::read(dir.join(MANIFEST)).unwrap(), before);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_missing_manifest_is_not_created() {
        let root = tmpdir("missing");
        let dir = root.join("Vivaldi");

        assert!(repair(&[dir.clone()], Path::new("/opt/bw-proxy")).is_empty());
        assert!(!dir.exists());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn an_unparseable_manifest_is_reported_and_left_alone() {
        let root = tmpdir("garbage");
        let dir = root.join("Edge");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(MANIFEST), b"not json").unwrap();

        let repairs = repair(&[dir.clone()], Path::new("/opt/bw-proxy"));
        assert_eq!(repairs.len(), 1);
        assert!(repairs[0].result.is_err());
        assert_eq!(fs::read(dir.join(MANIFEST)).unwrap(), b"not json");
        fs::remove_dir_all(&root).ok();
    }
}
