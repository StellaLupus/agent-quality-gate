//! CI workflow security (`gitleaks`, `zizmor`, `actionlint`, `ci-gate`) and governance evaluation.

use std::collections::BTreeSet;
use std::path::Path;

use crate::onboarding::inspect::{
    ConfigRead, ExistingConfig, Grade, LayerAssessment, has_ext, read_optional_config,
    shell_has_token,
};
use crate::onboarding::workspace::{self, WalkResult, YamlNode};

const CI_WORKFLOW_PREFIXES: [&str; 3] = [
    ".github/workflows/",
    ".forgejo/workflows/",
    ".gitverse/workflows/",
];

pub(crate) fn collect_ci_run_commands(repo_root: &Path, files: &[String]) -> Vec<String> {
    let mut cmds = Vec::new();
    for wf in files.iter().filter(|f| {
        CI_WORKFLOW_PREFIXES.iter().any(|p| f.starts_with(p))
            && (has_ext(f, "yml") || has_ext(f, "yaml"))
    }) {
        let ConfigRead::Ok(raw) = read_optional_config(repo_root, wf) else {
            continue;
        };
        let Ok(doc) = workspace::parse_yaml_bounded(&raw) else {
            continue;
        };
        let Some(jobs) = doc.get("jobs").and_then(YamlNode::as_map) else {
            continue;
        };
        for (_, job_val) in jobs {
            let Some(steps) = job_val.get("steps").and_then(YamlNode::as_seq) else {
                continue;
            };
            for step in steps {
                if let Some(run_text) = step.get("run").and_then(YamlNode::as_str) {
                    cmds.push(run_text.to_owned());
                }
            }
        }
    }
    cmds
}

pub(crate) fn evaluate_ci_and_governance(
    repo_root: &Path,
    walk: &WalkResult,
    existing: &ExistingConfig,
    layers: &mut Vec<LayerAssessment>,
) {
    evaluate_ci_security(repo_root, &walk.files, layers);
    evaluate_governance(walk.truncated, existing, layers);
}

fn evaluate_ci_security(repo_root: &Path, files: &[String], layers: &mut Vec<LayerAssessment>) {
    let workflows: Vec<&String> = files
        .iter()
        .filter(|f| {
            CI_WORKFLOW_PREFIXES.iter().any(|p| f.starts_with(p))
                && (has_ext(f, "yml") || has_ext(f, "yaml"))
        })
        .collect();

    if workflows.is_empty() {
        layers.push(LayerAssessment {
            layer: "ci_security".to_owned(),
            scope: "repo".to_owned(),
            grade: Grade::Missing,
            tools: Vec::new(),
            reasons: vec![
                "no CI workflow files found under .github/.forgejo/.gitverse/workflows".to_owned(),
            ],
        });
        return;
    }

    let mut found_tools = BTreeSet::new();
    let mut has_ci_gate = false;
    let mut errors = Vec::new();

    for wf in workflows {
        match read_optional_config(repo_root, wf) {
            ConfigRead::Ok(raw) => match workspace::parse_yaml_bounded(&raw) {
                Ok(doc) => inspect_workflow_yaml(&doc, &mut found_tools, &mut has_ci_gate),
                Err(err) => errors.push(format!("{wf}: {err}")),
            },
            ConfigRead::Error(err) => errors.push(format!("{wf}: {err}")),
            ConfigRead::Missing => {}
        }
    }

    let mut reasons = errors;
    if !has_ci_gate {
        reasons.push("missing aggregator job 'ci-gate' in CI workflows".to_owned());
    }
    for req in ["gitleaks", "zizmor", "actionlint"] {
        if !found_tools.contains(req) {
            reasons.push(format!(
                "missing '{req}' check in CI workflows (uses: or run:)"
            ));
        }
    }

    let mut tools: Vec<String> = found_tools.into_iter().collect();
    if has_ci_gate {
        tools.push("ci-gate".to_owned());
    }
    let grade = if reasons.is_empty() {
        Grade::Strong
    } else {
        Grade::Weak
    };

    layers.push(LayerAssessment {
        layer: "ci_security".to_owned(),
        scope: "repo".to_owned(),
        grade,
        tools,
        reasons,
    });
}

fn inspect_workflow_yaml(
    doc: &YamlNode,
    found_tools: &mut BTreeSet<String>,
    has_ci_gate: &mut bool,
) {
    let Some(jobs) = doc.get("jobs").and_then(YamlNode::as_map) else {
        return;
    };
    for (job_key, job_val) in jobs {
        if job_key.as_str() == Some("ci-gate")
            || job_val.get("name").and_then(YamlNode::as_str) == Some("ci-gate")
        {
            *has_ci_gate = true;
        }
        let Some(steps) = job_val.get("steps").and_then(YamlNode::as_seq) else {
            continue;
        };
        for step in steps {
            if let Some(uses_text) = step.get("uses").and_then(YamlNode::as_str) {
                let lower = uses_text.to_ascii_lowercase();
                for tool in ["gitleaks", "zizmor", "actionlint"] {
                    if lower.contains(tool) {
                        found_tools.insert(tool.to_owned());
                    }
                }
            }
            if let Some(run_text) = step.get("run").and_then(YamlNode::as_str) {
                let lower = run_text.to_ascii_lowercase();
                for tool in ["gitleaks", "zizmor", "actionlint"] {
                    if shell_has_token(&lower, tool) {
                        found_tools.insert(tool.to_owned());
                    }
                }
            }
        }
    }
}

fn evaluate_governance(
    truncated: bool,
    existing: &ExistingConfig,
    layers: &mut Vec<LayerAssessment>,
) {
    let mut tools = Vec::new();
    let mut missing = Vec::new();

    let checks: [(&str, bool); 6] = [
        ("CODEOWNERS", existing.governance.codeowners),
        ("REVIEW.md", existing.governance.review_md),
        ("AGENTS.md", existing.governance.agents_md),
        (".quality-gate.json", existing.core.quality_gate_json),
        (".quality-gate/run-hook.sh", existing.core.run_hook_sh),
        ("scripts/check.sh", existing.core.check_sh),
    ];

    for (name, present) in checks {
        if present {
            tools.push(name.to_owned());
        } else {
            missing.push(format!("missing {name}"));
        }
    }
    if existing.client_hooks.agy {
        tools.push("agy-hooks".to_owned());
    }
    if existing.client_hooks.claude {
        tools.push("claude-hooks".to_owned());
    }
    if existing.client_hooks.opencode {
        tools.push("opencode-hooks".to_owned());
    }

    let mut reasons = Vec::new();
    if truncated {
        reasons.push(
            "repository tree walk was truncated by depth or entry limits; audit may be incomplete"
                .to_owned(),
        );
    }
    reasons.extend(missing);

    let grade = if truncated {
        Grade::Weak
    } else if reasons.is_empty() {
        Grade::Strong
    } else if tools.is_empty() {
        Grade::Missing
    } else {
        Grade::Weak
    };

    layers.push(LayerAssessment {
        layer: "governance".to_owned(),
        scope: "repo".to_owned(),
        grade,
        tools,
        reasons,
    });
}
