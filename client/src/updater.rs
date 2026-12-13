use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde::Deserialize;

pub const REPO: &str = "zhengjnforever/pinnace-desktop";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const CURRENT_COMMIT: &str = env!("PINNACE_GIT_SHA");
pub const RELEASES_LATEST_WEB_URL: &str = "https://github.com/zhengjnforever/pinnace-desktop/releases/latest";

const WINDOWS_ASSET: &str = "PinnaceDesktop-windows-x64.zip";
const MACOS_ASSET: &str = "PinnaceDesktop-macos-arm64.zip";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub tag: String,
    pub name: String,
    pub body: String,
    pub html_url: String,
    pub asset_name: String,
    pub download_url: String,
    pub asset_size: u64,
}

#[derive(Debug, Clone, Default)]
pub enum UpdateStatus {
    #[default]
    Idle,
    Checking,
    UpToDate,
    Available(ReleaseInfo),
    Downloading {
        progress: f32,
        downloaded_mb: f32,
        total_mb: f32,
    },
    Installing,
    Error(String),
}

#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    body: String,
    html_url: String,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

fn target_asset_name() -> &'static str {
    if cfg!(target_os = "windows") {
        WINDOWS_ASSET
    } else {
        MACOS_ASSET
    }
}

fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

fn extract_tag_commit(tag: &str) -> Option<&str> {
    let (_, suffix) = tag.trim().split_once('-')?;
    let candidate = suffix.split('+').next()?;
    if candidate.len() >= 7 && candidate.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(&candidate[..7])
    } else {
        None
    }
}

/// Returns true if `release_tag` (e.g. `v0.2.0-abc1234`) is newer than `(current_version, current_commit)`.
pub fn is_newer_release(release_tag: &str, current_version: &str, current_commit: &str) -> bool {
    let Some(rel_ver) = parse_semver(release_tag) else {
        return false;
    };
    let Some(cur_ver) = parse_semver(current_version) else {
        return false;
    };
    if rel_ver > cur_ver {
        return true;
    }
    if rel_ver < cur_ver {
        return false;
    }
    if let Some(rel_sha) = extract_tag_commit(release_tag)
        && current_commit != "dev"
        && current_commit.len() >= 7
    {
        return !rel_sha.eq_ignore_ascii_case(&current_commit[..7]);
    }
    false
}

pub async fn check_latest_release() -> Result<Option<ReleaseInfo>> {
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent(format!("pinnace-desktop/{CURRENT_VERSION}"))
        .build()?;

    let url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let resp = http
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .context("连接 GitHub Releases 失败")?;

    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !resp.status().is_success() {
        bail!("检查更新失败（HTTP {}）", resp.status());
    }

    let gh: GhRelease = resp.json().await.context("解析 Release JSON 失败")?;
    if !is_newer_release(&gh.tag_name, CURRENT_VERSION, CURRENT_COMMIT) {
        return Ok(None);
    }

    let wanted = target_asset_name();
    let Some(asset) = gh.assets.into_iter().find(|a| a.name == wanted) else {
        return Ok(None);
    };

    Ok(Some(ReleaseInfo {
        tag: gh.tag_name,
        name: if gh.name.is_empty() { "新版本".to_owned() } else { gh.name },
        body: gh.body,
        html_url: gh.html_url,
        asset_name: asset.name,
        download_url: asset.browser_download_url,
        asset_size: asset.size,
    }))
}

fn sanitize_tag(tag: &str) -> String {
    tag.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' { c } else { '_' })
        .collect()
}

fn build_download_url(raw_url: &str, mirror_prefix: Option<&str>) -> String {
    let prefix = mirror_prefix.unwrap_or("").trim();
    if prefix.is_empty() {
        raw_url.to_owned()
    } else if prefix.ends_with('/') {
        format!("{prefix}{raw_url}")
    } else {
        format!("{prefix}/{raw_url}")
    }
}

/// Generates a self-cleaning Windows `.cmd` updater script that waits for `pid` to exit,
/// copies the extracted release files over `install_dir`, relaunches `exe_name`, and deletes temp files.
pub fn generate_windows_updater_script(
    pid: u32,
    stage_dir: &Path,
    install_dir: &Path,
    zip_path: &Path,
    exe_name: &str,
) -> String {
    let stage = stage_dir.display();
    let install = install_dir.display();
    let zip = zip_path.display();
    format!(
        "@echo off\r\n\
         chcp 65001 >nul\r\n\
         setlocal\r\n\
         for /L %%i in (1,1,25) do (\r\n\
           tasklist /FI \"PID eq {pid}\" 2>nul | find \"{pid}\" >nul\r\n\
           if errorlevel 1 goto :apply\r\n\
           timeout /t 1 /nobreak >nul\r\n\
         )\r\n\
         :apply\r\n\
         xcopy /Y /E /I \"{stage}\\*\" \"{install}\\\" >nul\r\n\
         start \"\" \"{install}\\{exe_name}\"\r\n\
         rmdir /S /Q \"{stage}\" >nul 2>&1\r\n\
         del /F /Q \"{zip}\" >nul 2>&1\r\n\
         del /F /Q \"%~f0\" >nul 2>&1\r\n"
    )
}

pub async fn download_and_apply(
    release: &ReleaseInfo,
    mirror_prefix: Option<&str>,
    on_progress: impl Fn(f32, f32, f32),
) -> Result<()> {
    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(20))
        .user_agent(format!("pinnace-desktop/{CURRENT_VERSION}"))
        .build()?;

    let url = build_download_url(&release.download_url, mirror_prefix);
    let mut resp = http.get(&url).send().await.context("下载更新包失败")?;
    if !resp.status().is_success() {
        bail!("下载更新包失败（HTTP {}）", resp.status());
    }

    let total_bytes = resp.content_length().unwrap_or(release.asset_size);
    let temp_dir = std::env::temp_dir();
    let zip_path = temp_dir.join(format!("pinnace-update-{}.zip", sanitize_tag(&release.tag)));
    let mut file = fs::File::create(&zip_path).with_context(|| format!("创建临时文件失败: {}", zip_path.display()))?;

    let mut downloaded: u64 = 0;
    while let Some(chunk) = resp.chunk().await.context("读取更新包数据流失败")? {
        file.write_all(&chunk)?;
        downloaded += chunk.len() as u64;
        let total_mb = (total_bytes as f32) / (1024.0 * 1024.0);
        let dl_mb = (downloaded as f32) / (1024.0 * 1024.0);
        let progress = if total_bytes > 0 {
            (downloaded as f32 / total_bytes as f32).clamp(0.0, 1.0)
        } else {
            0.0
        };
        on_progress(progress, dl_mb, total_mb);
    }
    file.flush()?;
    drop(file);

    if downloaded < 1024 {
        bail!("下载的更新包过小（{downloaded} 字节），可能下载中断");
    }

    apply_downloaded_zip(&zip_path)
}

#[cfg(target_os = "windows")]
fn apply_downloaded_zip(zip_path: &Path) -> Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let temp_dir = std::env::temp_dir();
    let stage_dir = temp_dir.join(format!("pinnace-update-stage-{}", std::process::id()));
    let _ = fs::remove_dir_all(&stage_dir);
    fs::create_dir_all(&stage_dir)?;

    let ps_cmd = format!(
        "Expand-Archive -Path '{}' -DestinationPath '{}' -Force",
        zip_path.display().to_string().replace('\'', "''"),
        stage_dir.display().to_string().replace('\'', "''"),
    );
    let status = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps_cmd])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .context("调用 PowerShell 解压更新包失败")?;
    if !status.success() {
        bail!("解压更新包失败（退出码 {:?}）", status.code());
    }

    // Handle either flat zip or nested folder containing pinnace-desktop.exe
    let effective_stage = if stage_dir.join("pinnace-desktop.exe").exists() {
        stage_dir.clone()
    } else {
        fs::read_dir(&stage_dir)?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .find(|p| p.is_dir() && p.join("pinnace-desktop.exe").exists())
            .ok_or_else(|| anyhow!("更新包中未找到 pinnace-desktop.exe"))?
    };

    let current_exe = std::env::current_exe().context("无法获取当前程序路径")?;
    let install_dir = current_exe
        .parent()
        .ok_or_else(|| anyhow!("无法获取当前安装目录"))?;
    let exe_name = current_exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("pinnace-desktop.exe");

    let script = generate_windows_updater_script(
        std::process::id(),
        &effective_stage,
        install_dir,
        zip_path,
        exe_name,
    );
    let cmd_path = temp_dir.join(format!("pinnace-apply-update-{}.cmd", std::process::id()));
    fs::write(&cmd_path, script.as_bytes()).context("写入更新脚本失败")?;

    std::process::Command::new("cmd")
        .args(["/C", &cmd_path.display().to_string()])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .context("启动后台更新脚本失败")?;

    Ok(())
}

#[cfg(target_os = "macos")]
fn apply_downloaded_zip(zip_path: &Path) -> Result<()> {
    let temp_dir = std::env::temp_dir();
    let stage_dir = temp_dir.join(format!("pinnace-update-stage-{}", std::process::id()));
    let _ = fs::remove_dir_all(&stage_dir);
    fs::create_dir_all(&stage_dir)?;

    let status = std::process::Command::new("/usr/bin/unzip")
        .args(["-qo", &zip_path.display().to_string(), "-d", &stage_dir.display().to_string()])
        .status()
        .context("解压 macOS 更新包失败")?;
    if !status.success() {
        bail!("解压 macOS 更新包失败");
    }

    let new_app = stage_dir.join("PinnaceDesktop.app");
    if !new_app.exists() {
        let _ = std::process::Command::new("open").arg(&stage_dir).spawn();
        return Ok(());
    }

    let current_exe = std::env::current_exe().context("无法获取当前程序路径")?;
    let maybe_app: Option<PathBuf> = current_exe
        .ancestors()
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("app"))
        .map(Path::to_path_buf);

    if let Some(target_app) = maybe_app {
        let pid = std::process::id();
        let sh = format!(
            "while kill -0 {pid} 2>/dev/null; do sleep 0.3; done; \
             rm -rf '{target}' && mv '{src}' '{target}' && open '{target}'; \
             rm -rf '{stage}' '{zip}'",
            target = target_app.display(),
            src = new_app.display(),
            stage = stage_dir.display(),
            zip = zip_path.display(),
        );
        std::process::Command::new("/bin/sh")
            .args(["-c", &sh])
            .spawn()
            .context("启动 macOS 更新替换脚本失败")?;
    } else {
        let _ = std::process::Command::new("open").arg(&stage_dir).spawn();
    }
    Ok(())
}

#[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
fn apply_downloaded_zip(zip_path: &Path) -> Result<()> {
    let _ = zip_path;
    bail!("当前平台请从浏览器手动下载解压更新");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_and_commit_comparison() {
        assert!(is_newer_release("v0.3.0", "0.2.0", "abc1234"));
        assert!(is_newer_release("v0.2.1-1111111", "0.2.0", "abc1234"));
        assert!(is_newer_release("v0.2.0-def5678", "0.2.0", "abc1234"));
        assert!(!is_newer_release("v0.2.0-abc1234", "0.2.0", "abc1234"));
        assert!(!is_newer_release("v0.1.9", "0.2.0", "abc1234"));
        assert!(!is_newer_release("v0.2.0-def5678", "0.2.0", "dev"));
    }

    #[test]
    fn windows_updater_script_quotes_paths_safely() {
        let script = generate_windows_updater_script(
            4321,
            Path::new(r"C:\Users\Test User\AppData\Local\Temp\stage"),
            Path::new(r"C:\Program Files\Pinnace Desktop"),
            Path::new(r"C:\Users\Test User\AppData\Local\Temp\update.zip"),
            "pinnace-desktop.exe",
        );
        assert!(script.contains("PID eq 4321"));
        assert!(script.contains(r#"xcopy /Y /E /I "C:\Users\Test User\AppData\Local\Temp\stage\*" "C:\Program Files\Pinnace Desktop\""#));
        assert!(script.contains(r#"start "" "C:\Program Files\Pinnace Desktop\pinnace-desktop.exe""#));
    }
}
