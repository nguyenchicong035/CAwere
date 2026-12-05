use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Verified GitHub & contact metadata for the project author.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorContactInfo {
    pub author_name: String,
    pub github_login: String,
    pub github_profile_url: String,
    pub repo_owner: String,
    pub repo_name: String,
    pub repo_url: String,
    pub releases_url: String,
    pub issues_url: String,
    pub company: String,
    pub website: String,
    pub bio: String,
    pub hotline: String,
    pub app_version: String,
}

impl Default for AuthorContactInfo {
    fn default() -> Self {
        Self {
            author_name: "CongDev".into(),
            github_login: "nguyenchicong035".into(),
            github_profile_url: "https://github.com/nguyenchicong035".into(),
            repo_owner: "nguyenchicong035".into(),
            repo_name: "CAwere".into(),
            repo_url: "https://github.com/nguyenchicong035/CAwere".into(),
            releases_url: "https://github.com/nguyenchicong035/CAwere/releases".into(),
            issues_url: "https://github.com/nguyenchicong035/CAwere/issues".into(),
            company: "Dịch vụ mạng xã hội Nguyễn Chí Công".into(),
            website: "Cong.Profile".into(),
            bio: "Chuyên gia an ninh mạng — Hỗ trợ kỹ thuật máy tính, mua bán phần mềm bản quyền"
                .into(),
            hotline: "0333532607 - 0814923222".into(),
            app_version: env!("CARGO_PKG_VERSION").into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAssetInfo {
    pub name: String,
    pub size: u64,
    pub browser_download_url: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStatus {
    UpdateAvailable,
    UpToDate,
    NoReleasesYet,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub status: UpdateStatus,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub release_name: Option<String>,
    pub release_notes: Option<String>,
    pub published_at: Option<String>,
    pub release_url: String,
    pub assets: Vec<ReleaseAssetInfo>,
}

#[derive(Debug, Deserialize)]
struct GitHubReleaseApi {
    tag_name: String,
    name: Option<String>,
    body: Option<String>,
    html_url: String,
    published_at: Option<String>,
    #[serde(default)]
    assets: Vec<GitHubAssetApi>,
}

#[derive(Debug, Deserialize)]
struct GitHubAssetApi {
    name: String,
    size: u64,
    browser_download_url: String,
}

/// Checks GitHub Releases for newer versions of `nguyenchicong035/CAwere`.
pub struct GitHubUpdater {
    client: reqwest::Client,
    api_url: String,
    fallback_releases_url: String,
    current_version: String,
}

impl Default for GitHubUpdater {
    fn default() -> Self {
        let contact = AuthorContactInfo::default();
        Self::new(
            format!(
                "https://api.github.com/repos/{}/{}/releases/latest",
                contact.repo_owner, contact.repo_name
            ),
            contact.releases_url,
            contact.app_version,
        )
    }
}

impl GitHubUpdater {
    pub fn new(
        api_url: impl Into<String>,
        fallback_releases_url: impl Into<String>,
        current_version: impl Into<String>,
    ) -> Self {
        let client = reqwest::Client::builder()
            .user_agent(format!("CAwere/{}", env!("CARGO_PKG_VERSION")))
            .timeout(std::time::Duration::from_secs(12))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            client,
            api_url: api_url.into(),
            fallback_releases_url: fallback_releases_url.into(),
            current_version: current_version.into(),
        }
    }

    /// Queries the GitHub Releases API and compares the latest tag with `current_version`.
    pub async fn check(&self) -> Result<UpdateCheckResult, String> {
        let resp = self
            .client
            .get(&self.api_url)
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            .map_err(|e| format!("Không thể kết nối GitHub Releases API: {e}"))?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(UpdateCheckResult {
                status: UpdateStatus::NoReleasesYet,
                current_version: self.current_version.clone(),
                latest_version: None,
                release_name: None,
                release_notes: Some(
                    "Repository chưa có bản phát hành (GitHub Release) chính thức nào.".into(),
                ),
                published_at: None,
                release_url: self.fallback_releases_url.clone(),
                assets: Vec::new(),
            });
        }

        if !resp.status().is_success() {
            return Err(format!(
                "GitHub API trả về mã lỗi HTTP {}",
                resp.status().as_u16()
            ));
        }

        let release: GitHubReleaseApi = resp
            .json()
            .await
            .map_err(|e| format!("Lỗi đọc dữ liệu JSON từ GitHub Releases: {e}"))?;

        Ok(evaluate_release(&self.current_version, release))
    }

    /// Downloads a selected release asset into `dest_dir` and returns the saved file path.
    pub async fn download_asset(
        &self,
        url: &str,
        dest_dir: impl AsRef<Path>,
        filename: &str,
    ) -> Result<PathBuf, String> {
        if !url.starts_with("https://github.com/")
            && !url.starts_with("https://objects.githubusercontent.com/")
        {
            return Err("URL tải xuống không thuộc domain GitHub hợp lệ".into());
        }
        let safe_name = Path::new(filename)
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| "Tên file tải xuống không hợp lệ".to_string())?;

        let dest_dir = dest_dir.as_ref();
        tokio::fs::create_dir_all(dest_dir)
            .await
            .map_err(|e| format!("Không tạo được thư mục tải xuống: {e}"))?;

        let bytes = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|e| format!("Lỗi tải file cập nhật: {e}"))?
            .error_for_status()
            .map_err(|e| format!("Lỗi HTTP khi tải cập nhật: {e}"))?
            .bytes()
            .await
            .map_err(|e| format!("Lỗi đọc dữ liệu tải xuống: {e}"))?;

        let target = dest_dir.join(safe_name);
        tokio::fs::write(&target, &bytes)
            .await
            .map_err(|e| format!("Không ghi được file cập nhật: {e}"))?;

        Ok(target)
    }
}

fn evaluate_release(current_version: &str, release: GitHubReleaseApi) -> UpdateCheckResult {
    let normalized_tag = release.tag_name.trim_start_matches(['v', 'V']).to_string();
    let update_available = is_newer_version(current_version, &normalized_tag);

    UpdateCheckResult {
        status: if update_available {
            UpdateStatus::UpdateAvailable
        } else {
            UpdateStatus::UpToDate
        },
        current_version: current_version.to_string(),
        latest_version: Some(normalized_tag),
        release_name: release.name,
        release_notes: release.body,
        published_at: release.published_at,
        release_url: release.html_url,
        assets: release
            .assets
            .into_iter()
            .map(|a| ReleaseAssetInfo {
                name: a.name,
                size: a.size,
                browser_download_url: a.browser_download_url,
            })
            .collect(),
    }
}

/// Parses `MAJOR.MINOR.PATCH` (ignoring optional `-prerelease` / `+build` suffixes).
pub fn parse_semver(input: &str) -> Option<(u64, u64, u64)> {
    let core = input
        .trim()
        .trim_start_matches(['v', 'V'])
        .split(['-', '+'])
        .next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

/// Returns `true` if `candidate` is strictly newer than `current`.
pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_semver(current), parse_semver(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => false,
    }
}
