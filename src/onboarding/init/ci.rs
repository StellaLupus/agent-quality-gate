//! Managed Contour 4 CI workflow generation (`<forge>/workflows/quality-gate.yml`)
//! and external `ci-gate` collision detection for `init` and `upgrade`.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use crate::audit::state_dir::verify_no_symlink_ancestors;
use crate::onboarding::workspace::{self, YamlNode};
use crate::policy::Forge;

/// First-line header identifying a `quality-guard`-managed CI workflow file.
pub const MANAGED_CI_MARKER: &str = "# managed-by: quality-guard";

const VERSION_PLACEHOLDER: &str = "__QUALITY_GUARD_VERSION__";

/// Embedded GitHub Actions workflow template for Contour 4.
pub const GITHUB_QUALITY_GATE_TEMPLATE: &str =
    include_str!("../../../templates/ci/github-quality-gate.yml");
/// Embedded Forgejo Actions workflow template for Contour 4.
pub const FORGEJO_QUALITY_GATE_TEMPLATE: &str =
    include_str!("../../../templates/ci/forgejo-quality-gate.yml");
/// Embedded `GitVerse` Actions workflow template for Contour 4.
pub const GITVERSE_QUALITY_GATE_TEMPLATE: &str =
    include_str!("../../../templates/ci/gitverse-quality-gate.yml");

/// Planned write or preservation for `<forge>/workflows/quality-gate.yml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiWorkflowPlan {
    pub rel_path: String,
    pub content: Option<Vec<u8>>,
    pub existed: bool,
    pub warnings: Vec<String>,
}

/// Returns `true` when `content` starts with [`MANAGED_CI_MARKER`] on its first line
/// (tolerant of `CRLF` line endings).
#[must_use]
pub fn is_managed_ci_workflow(content: &str) -> bool {
    content
        .lines()
        .next()
        .is_some_and(|line| line == MANAGED_CI_MARKER)
}

/// Returns the repository-relative path of the managed CI workflow for `forge`.
#[must_use]
pub const fn ci_workflow_rel_path(forge: Forge) -> &'static str {
    match forge {
        Forge::Github => ".github/workflows/quality-gate.yml",
        Forge::Forgejo => ".forgejo/workflows/quality-gate.yml",
        Forge::Gitverse => ".gitverse/workflows/quality-gate.yml",
    }
}

const fn ci_workflows_dir_rel_path(forge: Forge) -> &'static str {
    match forge {
        Forge::Github => ".github/workflows",
        Forge::Forgejo => ".forgejo/workflows",
        Forge::Gitverse => ".gitverse/workflows",
    }
}

/// Renders the managed Contour 4 workflow for `forge` and `version`.
///
/// When `use_fallback_aggregator` is `true`, renames the aggregator job key and `name:`
/// from `ci-gate` to `quality-gate` to avoid colliding with an existing `ci-gate` job.
#[must_use]
pub fn render_ci_workflow(forge: Forge, version: &str, use_fallback_aggregator: bool) -> String {
    let template = match forge {
        Forge::Github => GITHUB_QUALITY_GATE_TEMPLATE,
        Forge::Forgejo => FORGEJO_QUALITY_GATE_TEMPLATE,
        Forge::Gitverse => GITVERSE_QUALITY_GATE_TEMPLATE,
    };
    let rendered = template.replace(VERSION_PLACEHOLDER, version);
    if !use_fallback_aggregator {
        return rendered;
    }
    rendered
        .replace("\n  ci-gate:\n", "\n  quality-gate:\n")
        .replace("\n    name: ci-gate\n", "\n    name: quality-gate\n")
        .replace(
            "AGGREGATOR_NAME: \"ci-gate\"",
            "AGGREGATOR_NAME: \"quality-gate\"",
        )
}

/// Inspects `<forge>/workflows` via direct `fs::read_dir` and returns `true` if any other
/// `*.yml`/`*.yaml` workflow (excluding `quality-gate.yml`, case-insensitively) defines a
/// job with key `ci-gate` or `name: ci-gate`.
///
/// # Errors
///
/// Returns an error if `<forge>/workflows` traverses a symlink or cannot be read.
pub fn has_external_ci_gate(repo_root: &Path, forge: Forge) -> Result<bool, String> {
    let wf_dir_rel = ci_workflows_dir_rel_path(forge);
    let wf_dir = repo_root.join(wf_dir_rel);
    verify_no_symlink_ancestors(repo_root, &wf_dir)?;

    match fs::symlink_metadata(&wf_dir) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(format!(
                "failed to stat '{wf_dir_rel}' (fail-closed): {err}"
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "'{wf_dir_rel}' must be a real directory, not a symlink or file (fail-closed)"
                ));
            }
        }
    }

    let entries = fs::read_dir(&wf_dir)
        .map_err(|err| format!("failed to read '{wf_dir_rel}' (fail-closed): {err}"))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|err| {
            format!("failed to read entry in '{wf_dir_rel}' (fail-closed): {err}")
        })?;
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if !is_external_workflow_filename(name) {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let rel = Path::new(wf_dir_rel).join(name);
        let Ok(raw) = workspace::read_repo_file_utf8(repo_root, &rel) else {
            continue;
        };
        let Ok(doc) = workspace::parse_yaml_bounded(&raw) else {
            continue;
        };
        if workflow_defines_ci_gate(&doc) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn is_external_workflow_filename(name: &str) -> bool {
    if name.eq_ignore_ascii_case("quality-gate.yml") {
        return false;
    }
    Path::new(name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml"))
}

fn workflow_defines_ci_gate(doc: &YamlNode) -> bool {
    let Some(jobs) = doc.get("jobs").and_then(YamlNode::as_map) else {
        return false;
    };
    jobs.iter().any(|(job_key, job_val)| {
        job_key.as_str() == Some("ci-gate")
            || job_val.get("name").and_then(YamlNode::as_str) == Some("ci-gate")
    })
}

/// Plans creation, update, or preservation of `<forge>/workflows/quality-gate.yml`.
///
/// Fails closed if the target path or any ancestor is a symlink, non-regular file, or
/// hardlink (`nlink != 1`). Preserves an existing unmanaged `quality-gate.yml` byte-for-byte
/// with a warning.
///
/// # Errors
///
/// Returns an error on symlink/hardlink violations or IO errors.
pub fn plan_ci_workflow(
    repo_root: &Path,
    forge: Forge,
    version: &str,
) -> Result<CiWorkflowPlan, String> {
    let rel_path = ci_workflow_rel_path(forge);
    let target = repo_root.join(rel_path);
    verify_no_symlink_ancestors(repo_root, &target)?;

    match fs::symlink_metadata(&target) {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let (rendered, warnings) = render_with_collision_warning(repo_root, forge, version)?;
            Ok(CiWorkflowPlan {
                rel_path: rel_path.to_owned(),
                content: Some(rendered.into_bytes()),
                existed: false,
                warnings,
            })
        }
        Ok(meta) => {
            verify_regular_not_hardlinked(&meta, rel_path)?;
            let existing = workspace::read_repo_file_bytes(repo_root, Path::new(rel_path))?;
            let managed = std::str::from_utf8(&existing).is_ok_and(is_managed_ci_workflow);
            if !managed {
                return Ok(CiWorkflowPlan {
                    rel_path: rel_path.to_owned(),
                    content: None,
                    existed: true,
                    warnings: vec![format!(
                        "Existing '{rel_path}' without '{MANAGED_CI_MARKER}' header was preserved untouched."
                    )],
                });
            }
            let (rendered, warnings) = render_with_collision_warning(repo_root, forge, version)?;
            let desired = rendered.into_bytes();
            let content = if existing == desired && super::check_unix_mode(&meta, 0o644) {
                None
            } else {
                Some(desired)
            };
            Ok(CiWorkflowPlan {
                rel_path: rel_path.to_owned(),
                content,
                existed: true,
                warnings,
            })
        }
        Err(err) => Err(format!("failed to stat '{rel_path}' (fail-closed): {err}")),
    }
}

fn render_with_collision_warning(
    repo_root: &Path,
    forge: Forge,
    version: &str,
) -> Result<(String, Vec<String>), String> {
    let use_fallback = has_external_ci_gate(repo_root, forge)?;
    let rendered = render_ci_workflow(forge, version, use_fallback);
    let mut warnings = Vec::new();
    if use_fallback {
        warnings.push(format!(
            "Detected existing 'ci-gate' job in another workflow; aggregator in '{}' was named 'quality-gate'. \
             Add 'quality-gate' alongside 'ci-gate' in Branch Protection / Required Checks.",
            ci_workflow_rel_path(forge)
        ));
    }
    Ok((rendered, warnings))
}

fn verify_regular_not_hardlinked(meta: &fs::Metadata, rel_path: &str) -> Result<(), String> {
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "'{rel_path}' must be a regular file, not a symlink or special file (fail-closed)"
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.nlink() != 1 {
            return Err(format!(
                "target '{rel_path}' must not be a hardlink (nlink={}) (fail-closed)",
                meta.nlink()
            ));
        }
    }
    Ok(())
}
