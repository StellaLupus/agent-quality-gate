//! Python stack evaluator (ruff, mypy/pyright/ty, vulture+deptry, import-linter vs tach).

use crate::onboarding::inspect::{
    ConfigRead, Grade, LayerAssessment, RepoContext, join_stack_path, read_optional_config,
    shell_has_token, stack_scope,
};
use crate::onboarding::workspace;
use crate::policy::StackEntry;

pub(crate) fn evaluate(
    ctx: &RepoContext<'_>,
    stack: &StackEntry,
    layers: &mut Vec<LayerAssessment>,
) {
    let scope = stack_scope(stack);
    let pyproj_path = join_stack_path(&stack.root, "pyproject.toml");
    let (pyproj_doc, pyproj_err) = load_toml_doc(ctx, &pyproj_path);

    eval_linting(
        ctx,
        stack,
        &scope,
        pyproj_doc.as_ref(),
        pyproj_err.as_deref(),
        layers,
    );
    eval_typing(
        ctx,
        stack,
        &scope,
        pyproj_doc.as_ref(),
        pyproj_err.as_deref(),
        layers,
    );
    eval_dead_code(
        ctx,
        &scope,
        pyproj_doc.as_ref(),
        pyproj_err.as_deref(),
        layers,
    );
    eval_boundaries(
        ctx,
        stack,
        &scope,
        pyproj_doc.as_ref(),
        pyproj_err.as_deref(),
        layers,
    );
}

fn load_toml_doc(
    ctx: &RepoContext<'_>,
    rel: &str,
) -> (Option<toml_edit::DocumentMut>, Option<String>) {
    match read_optional_config(ctx.repo_root, rel) {
        ConfigRead::Missing => (None, None),
        ConfigRead::Error(err) => (None, Some(format!("{rel}: {err}"))),
        ConfigRead::Ok(raw) => match raw.parse::<toml_edit::DocumentMut>() {
            Ok(doc) => (Some(doc), None),
            Err(err) => (None, Some(format!("{rel}: invalid TOML: {err}"))),
        },
    }
}

fn eval_linting(
    ctx: &RepoContext<'_>,
    stack: &StackEntry,
    scope: &str,
    pyproj: Option<&toml_edit::DocumentMut>,
    pyproj_err: Option<&str>,
    layers: &mut Vec<LayerAssessment>,
) {
    let mut selected = Vec::new();
    let mut ignored = Vec::new();
    let mut has_ruff = false;
    let mut errors = Vec::new();

    if let Some(err) = pyproj_err {
        errors.push(err.to_owned());
    }
    if let Some(doc) = pyproj
        && let Some(tool) = doc.get("tool").and_then(toml_edit::Item::as_table_like)
        && let Some(ruff) = tool.get("ruff").and_then(toml_edit::Item::as_table_like)
    {
        has_ruff = true;
        collect_ruff_rules(ruff, &mut selected, &mut ignored);
    }

    for name in ["ruff.toml", ".ruff.toml"] {
        let path = join_stack_path(&stack.root, name);
        let (doc, err) = load_toml_doc(ctx, &path);
        if let Some(e) = err {
            errors.push(e);
        }
        if let Some(d) = doc {
            has_ruff = true;
            collect_ruff_rules(d.as_table(), &mut selected, &mut ignored);
        }
    }

    if !errors.is_empty() {
        layers.push(LayerAssessment {
            layer: "linting".to_owned(),
            scope: scope.to_owned(),
            grade: Grade::Weak,
            tools: if has_ruff {
                vec!["ruff".to_owned()]
            } else {
                Vec::new()
            },
            reasons: errors,
        });
        return;
    }

    if !has_ruff {
        layers.push(LayerAssessment {
            layer: "linting".to_owned(),
            scope: scope.to_owned(),
            grade: Grade::Missing,
            tools: Vec::new(),
            reasons: vec!["no ruff configuration found in pyproject.toml or ruff.toml".to_owned()],
        });
        return;
    }

    let (grade, reasons) = grade_ruff_rules(ctx, &selected, &ignored, pyproj);
    layers.push(LayerAssessment {
        layer: "linting".to_owned(),
        scope: scope.to_owned(),
        grade,
        tools: vec!["ruff".to_owned()],
        reasons,
    });
}

fn grade_ruff_rules(
    ctx: &RepoContext<'_>,
    selected: &[String],
    ignored: &[String],
    pyproj: Option<&toml_edit::DocumentMut>,
) -> (Grade, Vec<String>) {
    let has_all = selected.iter().any(|r| r == "ALL");
    let group_active = |prefix: &str| {
        let is_sel = has_all || selected.iter().any(|r| matches_ruff_group(r, prefix));
        let is_ign = ignored.iter().any(|r| ignore_disables_group(r, prefix));
        is_sel && !is_ign
    };
    let anti_ai_hits = ["BLE", "S", "B", "RET", "PGH"]
        .iter()
        .filter(|prefix| group_active(prefix))
        .count();
    let has_complexity = group_active("C90") || has_python_tool(ctx, pyproj, "complexipy");

    let mut reasons = Vec::new();
    if anti_ai_hits < 3 {
        reasons.push(
            "ruff lint selection lacks active anti-AI rule groups (BLE, S, B, RET, PGH004)"
                .to_owned(),
        );
    }
    if !has_complexity {
        reasons.push("missing complexity check (ruff C90/C901 or complexipy)".to_owned());
    }
    let grade = if reasons.is_empty() {
        Grade::Strong
    } else {
        Grade::Weak
    };
    (grade, reasons)
}

fn matches_ruff_group(rule: &str, group: &str) -> bool {
    let Some(rest) = rule.strip_prefix(group) else {
        return false;
    };
    rest.is_empty() || rest.bytes().all(|b| b.is_ascii_digit())
}

fn ignore_disables_group(rule: &str, group: &str) -> bool {
    rule == "ALL"
        || rule == group
        || (group == "PGH" && rule == "PGH004")
        || (group == "BLE" && rule == "BLE001")
        || (group == "C90" && rule == "C901")
}

fn collect_ruff_rules(
    table: &dyn toml_edit::TableLike,
    selected: &mut Vec<String>,
    ignored: &mut Vec<String>,
) {
    for key in ["select", "extend-select"] {
        extract_str_list(table.get(key), selected);
    }
    for key in ["ignore", "extend-ignore"] {
        extract_str_list(table.get(key), ignored);
    }
    if let Some(lint) = table.get("lint").and_then(toml_edit::Item::as_table_like) {
        for key in ["select", "extend-select"] {
            extract_str_list(lint.get(key), selected);
        }
        for key in ["ignore", "extend-ignore"] {
            extract_str_list(lint.get(key), ignored);
        }
    }
}

fn extract_str_list(item: Option<&toml_edit::Item>, out: &mut Vec<String>) {
    let Some(arr) = item.and_then(toml_edit::Item::as_array) else {
        return;
    };
    for v in arr {
        if let Some(s) = v.as_str() {
            out.push(s.to_owned());
        }
    }
}

fn eval_typing(
    ctx: &RepoContext<'_>,
    stack: &StackEntry,
    scope: &str,
    pyproj: Option<&toml_edit::DocumentMut>,
    pyproj_err: Option<&str>,
    layers: &mut Vec<LayerAssessment>,
) {
    let mut tools = Vec::new();
    let mut strong = false;
    let mut reasons = Vec::new();

    if let Some(err) = pyproj_err {
        reasons.push(err.to_owned());
    }
    if let Some(tool) = pyproj
        .and_then(|d| d.get("tool"))
        .and_then(toml_edit::Item::as_table_like)
    {
        check_mypy_table(tool.get("mypy"), &mut tools, &mut strong, &mut reasons);
        check_pyright_table(
            tool.get("pyright"),
            "pyright",
            &mut tools,
            &mut strong,
            &mut reasons,
        );
        check_pyright_table(
            tool.get("basedpyright"),
            "basedpyright",
            &mut tools,
            &mut strong,
            &mut reasons,
        );
        if let Some(ty_tbl) = tool.get("ty").and_then(toml_edit::Item::as_table_like) {
            push_unique_tool(&mut tools, "ty");
            if ty_tbl.is_empty() {
                reasons.push("[tool.ty] table is empty".to_owned());
            } else {
                strong = true;
            }
        }
    }

    check_external_typecheckers(ctx, stack, &mut tools, &mut strong, &mut reasons);

    let grade = if strong && reasons.is_empty() {
        Grade::Strong
    } else if !tools.is_empty() || !reasons.is_empty() {
        Grade::Weak
    } else {
        reasons.push(
            "no Python typechecker configured (mypy, pyright/basedpyright, or ty)".to_owned(),
        );
        Grade::Missing
    };
    layers.push(LayerAssessment {
        layer: "typing".to_owned(),
        scope: scope.to_owned(),
        grade,
        tools,
        reasons,
    });
}

fn push_unique_tool(tools: &mut Vec<String>, name: &str) {
    if !tools.iter().any(|existing| existing == name) {
        tools.push(name.to_owned());
    }
}

fn check_mypy_table(
    item: Option<&toml_edit::Item>,
    tools: &mut Vec<String>,
    strong: &mut bool,
    reasons: &mut Vec<String>,
) {
    let Some(tbl) = item.and_then(toml_edit::Item::as_table_like) else {
        return;
    };
    push_unique_tool(tools, "mypy");
    let strict = tbl.get("strict").and_then(toml_edit::Item::as_bool) == Some(true);
    let disallow = tbl
        .get("disallow_untyped_defs")
        .and_then(toml_edit::Item::as_bool)
        == Some(true);
    if strict || disallow {
        *strong = true;
    } else {
        reasons.push(
            "mypy is configured without strict = true or disallow_untyped_defs = true".to_owned(),
        );
    }
}

fn check_pyright_table(
    item: Option<&toml_edit::Item>,
    name: &str,
    tools: &mut Vec<String>,
    strong: &mut bool,
    reasons: &mut Vec<String>,
) {
    let Some(tbl) = item.and_then(toml_edit::Item::as_table_like) else {
        return;
    };
    push_unique_tool(tools, name);
    let mode = tbl
        .get("typeCheckingMode")
        .and_then(toml_edit::Item::as_str);
    if matches!(mode, Some("strict" | "standard")) {
        *strong = true;
    } else {
        reasons.push(format!(
            "{name} typeCheckingMode is not 'strict' or 'standard'"
        ));
    }
}

fn check_external_typecheckers(
    ctx: &RepoContext<'_>,
    stack: &StackEntry,
    tools: &mut Vec<String>,
    strong: &mut bool,
    reasons: &mut Vec<String>,
) {
    for name in ["mypy.ini", ".mypy.ini"] {
        let path = join_stack_path(&stack.root, name);
        match read_optional_config(ctx.repo_root, &path) {
            ConfigRead::Ok(raw) => {
                push_unique_tool(tools, "mypy");
                if ini_has_strict_mypy(&raw) {
                    *strong = true;
                } else {
                    reasons.push(format!(
                        "{path} lacks strict = true or disallow_untyped_defs = true"
                    ));
                }
            }
            ConfigRead::Error(err) => reasons.push(format!("{path}: {err}")),
            ConfigRead::Missing => {}
        }
    }

    let pr_path = join_stack_path(&stack.root, "pyrightconfig.json");
    match read_optional_config(ctx.repo_root, &pr_path) {
        ConfigRead::Ok(raw) => match workspace::parse_jsonc_value(&raw) {
            Ok(val) => {
                push_unique_tool(tools, "pyright");
                let mode = val
                    .get("typeCheckingMode")
                    .and_then(serde_json::Value::as_str);
                if matches!(mode, Some("strict" | "standard")) {
                    *strong = true;
                } else {
                    reasons.push(
                        "pyrightconfig.json typeCheckingMode is not 'strict' or 'standard'"
                            .to_owned(),
                    );
                }
            }
            Err(err) => reasons.push(format!("{pr_path}: {err}")),
        },
        ConfigRead::Error(err) => reasons.push(format!("{pr_path}: {err}")),
        ConfigRead::Missing => {}
    }

    let ty_path = join_stack_path(&stack.root, "ty.toml");
    let (ty_doc, ty_err) = load_toml_doc(ctx, &ty_path);
    if let Some(err) = ty_err {
        push_unique_tool(tools, "ty");
        reasons.push(err);
    } else if let Some(doc) = ty_doc {
        push_unique_tool(tools, "ty");
        if doc.as_table().is_empty() {
            reasons.push(format!("{ty_path} is empty"));
        } else {
            *strong = true;
        }
    }
}

fn ini_has_strict_mypy(raw: &str) -> bool {
    let mut in_global_mypy = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let no_comment = trimmed
            .split('#')
            .next()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if no_comment.starts_with('[') && no_comment.ends_with(']') {
            let section = no_comment[1..no_comment.len() - 1].trim();
            in_global_mypy = section.eq_ignore_ascii_case("mypy");
            continue;
        }
        if !in_global_mypy {
            continue;
        }
        if let Some((k, v)) = no_comment.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_ascii_lowercase();
            if (key == "strict" || key == "disallow_untyped_defs") && val == "true" {
                return true;
            }
        }
    }
    false
}

fn eval_dead_code(
    ctx: &RepoContext<'_>,
    scope: &str,
    pyproj: Option<&toml_edit::DocumentMut>,
    pyproj_err: Option<&str>,
    layers: &mut Vec<LayerAssessment>,
) {
    let has_vulture = has_python_tool(ctx, pyproj, "vulture");
    let has_deptry = has_python_tool(ctx, pyproj, "deptry");

    let mut tools = Vec::new();
    let mut reasons = Vec::new();
    if let Some(err) = pyproj_err {
        reasons.push(err.to_owned());
    }
    if has_vulture {
        tools.push("vulture".to_owned());
    } else {
        reasons.push("missing vulture for dead-code detection".to_owned());
    }
    if has_deptry {
        tools.push("deptry".to_owned());
    } else {
        reasons.push("missing deptry for unused dependency detection".to_owned());
    }

    let grade = if pyproj_err.is_some() {
        Grade::Weak
    } else {
        match (has_vulture, has_deptry) {
            (true, true) => Grade::Strong,
            (false, false) => Grade::Missing,
            _ => Grade::Weak,
        }
    };
    layers.push(LayerAssessment {
        layer: "dead_code".to_owned(),
        scope: scope.to_owned(),
        grade,
        tools,
        reasons,
    });
}

fn has_python_tool(
    ctx: &RepoContext<'_>,
    pyproj: Option<&toml_edit::DocumentMut>,
    tool_name: &str,
) -> bool {
    if pyproj.is_some_and(|doc| pyproject_declares_tool(doc, tool_name)) {
        return true;
    }
    if ctx
        .check_sh_content
        .as_deref()
        .is_some_and(|s| shell_has_token(s, tool_name))
    {
        return true;
    }
    ctx.ci_run_lines
        .iter()
        .any(|run| shell_has_token(run, tool_name))
}

fn pyproject_declares_tool(doc: &toml_edit::DocumentMut, tool_name: &str) -> bool {
    if doc
        .get("tool")
        .and_then(toml_edit::Item::as_table_like)
        .is_some_and(|t| t.get(tool_name).is_some())
    {
        return true;
    }
    if let Some(proj) = doc.get("project").and_then(toml_edit::Item::as_table_like) {
        if dep_array_has_pkg(proj.get("dependencies"), tool_name) {
            return true;
        }
        if let Some(opt) = proj
            .get("optional-dependencies")
            .and_then(toml_edit::Item::as_table_like)
            && opt
                .iter()
                .any(|(_, v)| dep_array_has_pkg(Some(v), tool_name))
        {
            return true;
        }
    }
    if let Some(groups) = doc
        .get("dependency-groups")
        .and_then(toml_edit::Item::as_table_like)
        && groups
            .iter()
            .any(|(_, v)| dep_array_has_pkg(Some(v), tool_name))
    {
        return true;
    }
    false
}

fn dep_array_has_pkg(item: Option<&toml_edit::Item>, pkg_name: &str) -> bool {
    let Some(arr) = item.and_then(toml_edit::Item::as_array) else {
        return false;
    };
    arr.iter().filter_map(toml_edit::Value::as_str).any(|spec| {
        let name = spec
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
            .next()
            .unwrap_or("");
        name.eq_ignore_ascii_case(pkg_name)
    })
}

fn eval_boundaries(
    ctx: &RepoContext<'_>,
    stack: &StackEntry,
    scope: &str,
    pyproj: Option<&toml_edit::DocumentMut>,
    pyproj_err: Option<&str>,
    layers: &mut Vec<LayerAssessment>,
) {
    if let Some(assessment) = eval_importlinter_boundary(ctx, stack, scope, pyproj) {
        layers.push(assessment);
        return;
    }

    let tach_path = join_stack_path(&stack.root, "tach.toml");
    let has_tach_toml = pyproj
        .and_then(|d| d.get("tool"))
        .and_then(toml_edit::Item::as_table_like)
        .and_then(|t| t.get("tach"))
        .is_some();
    let has_tach_file = !matches!(
        read_optional_config(ctx.repo_root, &tach_path),
        ConfigRead::Missing
    );

    if has_tach_file || has_tach_toml {
        layers.push(LayerAssessment {
            layer: "boundaries".to_owned(),
            scope: scope.to_owned(),
            grade: Grade::Weak,
            tools: vec!["tach".to_owned()],
            reasons: vec![
                "tach is deprecated; migrate module boundaries to import-linter".to_owned(),
            ],
        });
        return;
    }

    if let Some(err) = pyproj_err {
        layers.push(LayerAssessment {
            layer: "boundaries".to_owned(),
            scope: scope.to_owned(),
            grade: Grade::Weak,
            tools: Vec::new(),
            reasons: vec![err.to_owned()],
        });
        return;
    }

    layers.push(LayerAssessment {
        layer: "boundaries".to_owned(),
        scope: scope.to_owned(),
        grade: Grade::Missing,
        tools: Vec::new(),
        reasons: vec!["no Python module boundary checker configured (import-linter)".to_owned()],
    });
}

fn eval_importlinter_boundary(
    ctx: &RepoContext<'_>,
    stack: &StackEntry,
    scope: &str,
    pyproj: Option<&toml_edit::DocumentMut>,
) -> Option<LayerAssessment> {
    let il_path = join_stack_path(&stack.root, ".importlinter");
    match read_optional_config(ctx.repo_root, &il_path) {
        ConfigRead::Ok(raw) => {
            let has_contract = raw
                .lines()
                .map(str::trim)
                .any(|l| l.starts_with("[importlinter:contract:"));
            let (grade, reasons) = if has_contract {
                (Grade::Strong, Vec::new())
            } else {
                (
                    Grade::Weak,
                    vec![format!(
                        "{il_path} has no [importlinter:contract:*] sections"
                    )],
                )
            };
            return Some(LayerAssessment {
                layer: "boundaries".to_owned(),
                scope: scope.to_owned(),
                grade,
                tools: vec!["import-linter".to_owned()],
                reasons,
            });
        }
        ConfigRead::Error(err) => {
            return Some(LayerAssessment {
                layer: "boundaries".to_owned(),
                scope: scope.to_owned(),
                grade: Grade::Weak,
                tools: vec!["import-linter".to_owned()],
                reasons: vec![format!("{il_path}: {err}")],
            });
        }
        ConfigRead::Missing => {}
    }

    let il_tbl = pyproj
        .and_then(|d| d.get("tool"))
        .and_then(toml_edit::Item::as_table_like)
        .and_then(|t| t.get("importlinter"))
        .and_then(toml_edit::Item::as_table_like)?;
    let has_contracts = il_tbl.get("contracts").and_then(|c| {
        c.as_array_of_tables()
            .map(|a| !a.is_empty())
            .or_else(|| c.as_array().map(|a| !a.is_empty()))
    }) == Some(true);
    let (grade, reasons) = if has_contracts {
        (Grade::Strong, Vec::new())
    } else {
        (
            Grade::Weak,
            vec!["[tool.importlinter] has no contracts defined".to_owned()],
        )
    };
    Some(LayerAssessment {
        layer: "boundaries".to_owned(),
        scope: scope.to_owned(),
        grade,
        tools: vec!["import-linter".to_owned()],
        reasons,
    })
}
