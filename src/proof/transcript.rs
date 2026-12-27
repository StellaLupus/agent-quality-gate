//! Antigravity `transcriptPath` tail verifier for `Stop` Proof-of-Done.

use std::fs::{self, File};
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::Path;

use serde_json::{Map, Value};

use crate::clients::mcp::{is_builtin_read_only, is_read_only_mcp_tool};
use crate::guards::paths::{PathContext, resolve_path};
use crate::policy::{PolicyEngine, parse_json_value_no_duplicates};

use super::check_cmd::{is_readonly_shell_command, matches_check_cmd};
use super::stop::{extract_structured_exit_code, has_response_error_indicator};

const MAX_TAIL_BYTES: u64 = 8 * 1024 * 1024;
const EXIT_CODE_PREFIX: &str = "Command exited with code ";

const DELEGATING_TOOLS: &[&str] = &[
    "invoke_subagent",
    "send_message",
    "define_subagent",
    "manage_subagents",
    "schedule",
    "swarm",
];

struct CheckRun {
    launch_idx: usize,
    tool_call_id: Option<String>,
    task_id: Option<String>,
    completed_ok: bool,
    failed: bool,
}

struct VerifyCtx<'a> {
    repo_root: &'a Path,
    repo_canonical: &'a Path,
    effective_cwd: &'a Path,
    effective_cwd_is_repo_root: bool,
    patterns: &'a [String],
    engine: &'a PolicyEngine,
}

struct TranscriptState {
    step_idx: usize,
    check_runs: Vec<CheckRun>,
    last_mutation_idx: Option<usize>,
    last_untagged_run_idx: Option<usize>,
}

impl TranscriptState {
    const fn new() -> Self {
        Self {
            step_idx: 0,
            check_runs: Vec::new(),
            last_mutation_idx: None,
            last_untagged_run_idx: None,
        }
    }
}

/// Verifies that the active tail (after the last `USER_INPUT`) of `transcript_path`
/// contains a successful (`exit 0`) check command matching `check_cmd_patterns` run from
/// `repo_root`, with no non-read-only tool calls after its launch step index.
///
/// # Errors
///
/// Returns an error if `transcript_path` is missing, a symlink/FIFO/special file,
/// contains malformed JSONL in the active tail, or lacks a valid un-invalidated check run.
pub fn verify_agy_transcript(
    transcript_path: &Path,
    repo_root: &Path,
    effective_cwd: &Path,
    engine: &PolicyEngine,
) -> Result<(), String> {
    let tail_text = read_transcript_tail(transcript_path)?;
    let non_empty: Vec<&str> = tail_text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let active_start = find_active_tail_start(&non_empty);
    let active_lines = &non_empty[active_start..];

    let repo_canonical = resolve_path(repo_root, PathContext::new(repo_root, None))
        .map_err(|err| err.to_string())?
        .canonical;
    let effective_cwd_is_repo_root = resolve_path(effective_cwd, PathContext::new(repo_root, None))
        .is_ok_and(|res| res.canonical == repo_canonical);
    let patterns = engine
        .project()
        .map_or(&[][..], |p| p.proof_of_done.check_cmd_patterns.as_slice());
    let vctx = VerifyCtx {
        repo_root,
        repo_canonical: &repo_canonical,
        effective_cwd,
        effective_cwd_is_repo_root,
        patterns,
        engine,
    };

    let mut state = TranscriptState::new();
    for line in active_lines {
        let val = parse_json_value_no_duplicates(line).map_err(|err| {
            format!("malformed JSONL line in active transcript tail (fail-closed): {err}")
        })?;
        let Some(obj) = val.as_object() else {
            return Err(
                "non-object JSONL record in active transcript tail (fail-closed)".to_owned(),
            );
        };
        process_record(obj, &vctx, &mut state)?;
    }

    let Some(latest) = state.check_runs.last() else {
        return Err(
            "no successful fresh check command found in transcript; run the repository check command before stopping"
                .to_owned(),
        );
    };
    if !latest.completed_ok || latest.failed {
        return Err(
            "latest check command in transcript did not exit with code 0; re-run the repository check command before stopping"
                .to_owned(),
        );
    }
    if state
        .last_mutation_idx
        .is_some_and(|mut_idx| mut_idx > latest.launch_idx)
    {
        return Err(
            "repository was modified after the check command was launched; re-run the repository check command before stopping"
                .to_owned(),
        );
    }
    Ok(())
}

fn read_transcript_tail(path: &Path) -> Result<String, String> {
    let link_meta = fs::symlink_metadata(path).map_err(|err| {
        format!(
            "cannot inspect transcriptPath '{}' (fail-closed): {err}",
            path.display()
        )
    })?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return Err(format!(
            "transcriptPath '{}' must be a regular file, not a symlink or FIFO (fail-closed)",
            path.display()
        ));
    }

    let mut file = File::open(path).map_err(|err| {
        format!(
            "failed to open transcriptPath '{}' (fail-closed): {err}",
            path.display()
        )
    })?;
    let fd_meta = file.metadata().map_err(|err| {
        format!(
            "failed to stat open transcriptPath '{}' (fail-closed): {err}",
            path.display()
        )
    })?;
    if !fd_meta.file_type().is_file() {
        return Err(format!(
            "open transcriptPath '{}' is not a regular file (fail-closed)",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if fd_meta.dev() != link_meta.dev() || fd_meta.ino() != link_meta.ino() {
            return Err(format!(
                "transcriptPath '{}' changed identity between stat and open (fail-closed)",
                path.display()
            ));
        }
    }

    let file_len = fd_meta.len();
    let truncated = file_len > MAX_TAIL_BYTES;
    if truncated {
        file.seek(SeekFrom::Start(file_len - MAX_TAIL_BYTES))
            .map_err(|err| format!("failed to seek transcriptPath: {err}"))?;
    }
    let mut buf = Vec::new();
    file.take(MAX_TAIL_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed to read transcriptPath: {err}"))?;

    let slice = if truncated {
        match buf.iter().position(|&b| b == b'\n') {
            Some(pos) => &buf[pos + 1..],
            None => &buf[..0],
        }
    } else {
        &buf[..]
    };
    String::from_utf8(slice.to_vec())
        .map_err(|err| format!("transcriptPath tail is not valid UTF-8 (fail-closed): {err}"))
}

fn find_active_tail_start(lines: &[&str]) -> usize {
    for (idx, line) in lines.iter().enumerate().rev() {
        if let Ok(Value::Object(map)) = parse_json_value_no_duplicates(line)
            && record_type(&map) == Some("USER_INPUT")
        {
            return idx + 1;
        }
    }
    0
}

fn record_type(obj: &Map<String, Value>) -> Option<&str> {
    obj.get("type")
        .or_else(|| obj.get("stepType"))
        .and_then(Value::as_str)
}

fn process_record(
    obj: &Map<String, Value>,
    vctx: &VerifyCtx<'_>,
    state: &mut TranscriptState,
) -> Result<(), String> {
    match record_type(obj) {
        Some("PLANNER_RESPONSE") => process_planner_response(obj, vctx, state),
        Some("GENERIC") => {
            process_result_record(obj, state, true);
            Ok(())
        }
        Some("SYSTEM_MESSAGE") => {
            process_result_record(obj, state, false);
            Ok(())
        }
        _ => Ok(()),
    }
}

fn process_planner_response(
    obj: &Map<String, Value>,
    vctx: &VerifyCtx<'_>,
    state: &mut TranscriptState,
) -> Result<(), String> {
    let Some(raw_calls) = obj.get("tool_calls").or_else(|| obj.get("toolCalls")) else {
        return Ok(());
    };
    if raw_calls.is_null() {
        return Ok(());
    }
    let Some(calls) = raw_calls.as_array() else {
        return Err("PLANNER_RESPONSE.tool_calls must be an array (fail-closed)".to_owned());
    };
    for call_val in calls {
        let Some(call) = call_val.as_object() else {
            return Err("non-object entry in PLANNER_RESPONSE.tool_calls (fail-closed)".to_owned());
        };
        process_tool_call(call, vctx, state);
    }
    Ok(())
}

fn process_tool_call(call: &Map<String, Value>, vctx: &VerifyCtx<'_>, state: &mut TranscriptState) {
    state.last_untagged_run_idx = None;
    let step_idx = state.step_idx;
    state.step_idx = state.step_idx.saturating_add(1);

    let name = call
        .get("name")
        .or_else(|| call.get("tool_name"))
        .or_else(|| {
            call.get("function")
                .and_then(Value::as_object)
                .and_then(|f| f.get("name"))
        })
        .and_then(Value::as_str)
        .unwrap_or("");

    let call_id = call
        .get("id")
        .or_else(|| call.get("tool_call_id"))
        .or_else(|| call.get("toolCallId"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let raw_args = call
        .get("args")
        .or_else(|| call.get("arguments"))
        .or_else(|| {
            call.get("function")
                .and_then(Value::as_object)
                .and_then(|f| f.get("arguments"))
        });
    let args_obj = raw_args.and_then(unwrap_json_object_up_to_2_levels);

    if is_builtin_read_only(name) && !DELEGATING_TOOLS.contains(&name) {
        return;
    }

    match name {
        "run_command" => {
            handle_run_command_call(step_idx, call_id, args_obj.as_ref(), vctx, state);
        }
        "manage_task" => {
            let action = args_obj
                .as_ref()
                .and_then(|a| a.get("Action"))
                .and_then(Value::as_str);
            if !matches!(action, Some("list" | "status" | "kill")) {
                state.last_mutation_idx = Some(step_idx);
            }
        }
        "call_mcp_tool" => {
            let is_ro = args_obj.as_ref().is_some_and(|a| {
                let tool = a.get("ToolName").and_then(Value::as_str).unwrap_or("");
                let server = a.get("ServerName").and_then(Value::as_str);
                !tool.is_empty() && is_read_only_mcp_tool(tool, server)
            });
            if !is_ro {
                state.last_mutation_idx = Some(step_idx);
            }
        }
        _ => {
            state.last_mutation_idx = Some(step_idx);
        }
    }
}

fn handle_run_command_call(
    step_idx: usize,
    call_id: Option<String>,
    args_obj: Option<&Map<String, Value>>,
    vctx: &VerifyCtx<'_>,
    state: &mut TranscriptState,
) {
    let Some(args) = args_obj else {
        state.last_mutation_idx = Some(step_idx);
        return;
    };
    let Some(cmd) = args.get("CommandLine").and_then(Value::as_str) else {
        state.last_mutation_idx = Some(step_idx);
        return;
    };
    let cwd_ok = verify_run_command_cwd(args, vctx);
    let ctx = PathContext::new(vctx.repo_root, None);
    if cwd_ok && matches_check_cmd(cmd, vctx.patterns, ctx, vctx.engine) {
        let run_pos = state.check_runs.len();
        let is_untagged = call_id.is_none();
        state.check_runs.push(CheckRun {
            launch_idx: step_idx,
            tool_call_id: call_id,
            task_id: None,
            completed_ok: false,
            failed: false,
        });
        if is_untagged {
            state.last_untagged_run_idx = Some(run_pos);
        }
        return;
    }

    if !(cwd_ok && is_readonly_shell_command(cmd, ctx, vctx.engine)) {
        state.last_mutation_idx = Some(step_idx);
    }
}

fn verify_run_command_cwd(args: &Map<String, Value>, vctx: &VerifyCtx<'_>) -> bool {
    let Some(cwd_val) = args.get("Cwd") else {
        return vctx.effective_cwd_is_repo_root;
    };
    let Some(raw_cwd) = cwd_val.as_str() else {
        return false;
    };
    if raw_cwd.trim().is_empty() || raw_cwd.contains('\0') {
        return false;
    }
    let ctx = PathContext::new(vctx.repo_root, Some(vctx.effective_cwd));
    let Ok(resolved) = resolve_path(Path::new(raw_cwd), ctx) else {
        return false;
    };
    resolved.canonical == vctx.repo_canonical
}

fn unwrap_json_object_up_to_2_levels(val: &Value) -> Option<Map<String, Value>> {
    let mut current = val.clone();
    for _ in 0..=2 {
        match current {
            Value::Object(map) => return Some(map),
            Value::String(s) => {
                current = parse_json_value_no_duplicates(&s).ok()?;
            }
            _ => return None,
        }
    }
    None
}

fn process_result_record(
    obj: &Map<String, Value>,
    state: &mut TranscriptState,
    allow_untagged: bool,
) {
    let call_id = obj
        .get("tool_call_id")
        .or_else(|| obj.get("toolCallId"))
        .or_else(|| obj.get("id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let task_id = obj
        .get("task_id")
        .or_else(|| obj.get("taskId"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());

    let matched_idx = find_matching_run(state, call_id, task_id, allow_untagged);
    let Some(idx) = matched_idx else {
        return;
    };
    state.last_untagged_run_idx = None;
    if let Some(tid) = task_id
        && state.check_runs[idx].task_id.is_none()
    {
        state.check_runs[idx].task_id = Some(tid.to_owned());
    }
    if let Some(code) = extract_exit_code(obj) {
        let run = &mut state.check_runs[idx];
        if code != 0 {
            run.failed = true;
            run.completed_ok = false;
        } else if !run.failed {
            run.completed_ok = true;
        }
    }
}

fn find_matching_run(
    state: &TranscriptState,
    call_id: Option<&str>,
    task_id: Option<&str>,
    allow_untagged: bool,
) -> Option<usize> {
    if let Some(cid) = call_id
        && let Some(pos) = state
            .check_runs
            .iter()
            .rposition(|r| r.tool_call_id.as_deref() == Some(cid))
    {
        return Some(pos);
    }
    if let Some(tid) = task_id
        && let Some(pos) = state
            .check_runs
            .iter()
            .rposition(|r| r.task_id.as_deref() == Some(tid))
    {
        return Some(pos);
    }
    if allow_untagged && call_id.is_none() && task_id.is_none() {
        return state.last_untagged_run_idx;
    }
    None
}

fn extract_exit_code(obj: &Map<String, Value>) -> Option<i64> {
    if has_response_error_indicator(obj) {
        return Some(1);
    }
    let mut saw_zero = match extract_structured_exit_code(obj) {
        Some(0) => true,
        Some(code) => return Some(code),
        None => false,
    };
    for key in ["output", "text", "content", "message", "result"] {
        if let Some(text) = obj.get(key).and_then(Value::as_str)
            && let Some(code) = parse_terminal_exit_code(text)
        {
            if code != 0 {
                return Some(code);
            }
            saw_zero = true;
        }
    }
    if saw_zero { Some(0) } else { None }
}

fn parse_terminal_exit_code(text: &str) -> Option<i64> {
    let mut last_non_empty: Option<&str> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(code) = parse_exact_exit_line(trimmed)
            && code != 0
        {
            return Some(code);
        }
        last_non_empty = Some(trimmed);
    }
    match last_non_empty.and_then(parse_exact_exit_line) {
        Some(0) => Some(0),
        _ => None,
    }
}

fn parse_exact_exit_line(trimmed: &str) -> Option<i64> {
    let rest = trimmed.strip_prefix(EXIT_CODE_PREFIX)?;
    let digits = rest.strip_suffix('.')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<i64>().ok()
}
