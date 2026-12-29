//! Targeted top-level JSON string patcher for `.quality-gate.json`'s `min_engine_version`.
//!
//! Preserves original key order, whitespace, and nested strings while strictly re-validating
//! the patched document against [`ProjectConfig`] and [`EmbeddedPolicies`].

use crate::policy::config::validate_project_config;
use crate::policy::{EmbeddedPolicies, ProjectConfig, parse_json_no_duplicates};

/// Replaces only the top-level (`depth == 1`) `"min_engine_version"` string scalar in `raw`
/// with `target_version`, then re-validates the resulting JSON fail-closed.
///
/// # Errors
///
/// Returns an error if the top-level `"min_engine_version"` string scalar cannot be located
/// unambiguously, or if the patched document fails strict JSON/policy validation or alters
/// any field other than `min_engine_version`.
pub(super) fn patch_top_level_min_engine_version(
    raw: &str,
    original_cfg: &ProjectConfig,
    embedded: &EmbeddedPolicies,
    target_version: &str,
) -> Result<String, String> {
    let (val_start, val_end) = find_top_level_min_engine_version_span(raw)?;
    let encoded_ver = serde_json::to_string(target_version)
        .map_err(|err| format!("failed to encode target version '{target_version}': {err}"))?;

    let mut patched = String::with_capacity(raw.len() + encoded_ver.len());
    patched.push_str(&raw[..val_start]);
    patched.push_str(&encoded_ver);
    patched.push_str(&raw[val_end..]);

    let updated_cfg: ProjectConfig = parse_json_no_duplicates(&patched)
        .map_err(|err| format!("patched .quality-gate.json is invalid (fail-closed): {err}"))?;
    validate_project_config(&updated_cfg, embedded, target_version)
        .map_err(|err| format!("patched .quality-gate.json failed validation: {err}"))?;

    if updated_cfg.min_engine_version != target_version {
        return Err(format!(
            "patched .quality-gate.json has min_engine_version '{}', expected '{target_version}' (fail-closed)",
            updated_cfg.min_engine_version
        ));
    }

    let mut expected_cfg = original_cfg.clone();
    target_version.clone_into(&mut expected_cfg.min_engine_version);
    if updated_cfg != expected_cfg {
        return Err(
            "patched .quality-gate.json altered fields other than min_engine_version (fail-closed)"
                .to_owned(),
        );
    }

    Ok(patched)
}

fn find_top_level_min_engine_version_span(raw: &str) -> Result<(usize, usize), String> {
    let bytes = raw.as_bytes();
    let mut i = 0;
    skip_ws(bytes, &mut i);
    if bytes.get(i) != Some(&b'{') {
        return Err(
            "expected top-level JSON object in .quality-gate.json (fail-closed)".to_owned(),
        );
    }
    i += 1;

    let mut found: Option<(usize, usize)> = None;
    loop {
        skip_ws(bytes, &mut i);
        if bytes.get(i) == Some(&b'}') {
            break;
        }
        let (k_start, k_end) = scan_json_string(bytes, &mut i)?;
        let decoded_key: String = serde_json::from_str(&raw[k_start..k_end]).map_err(|err| {
            format!("failed to decode top-level JSON key in .quality-gate.json: {err}")
        })?;

        skip_ws(bytes, &mut i);
        if bytes.get(i) != Some(&b':') {
            return Err("expected ':' after key in .quality-gate.json (fail-closed)".to_owned());
        }
        i += 1;
        skip_ws(bytes, &mut i);

        if decoded_key == "min_engine_version" {
            if found.is_some() {
                return Err(
                    "duplicate top-level 'min_engine_version' in .quality-gate.json (fail-closed)"
                        .to_owned(),
                );
            }
            found = Some(scan_json_string(bytes, &mut i)?);
        } else {
            skip_json_value(bytes, &mut i)?;
        }

        skip_ws(bytes, &mut i);
        match bytes.get(i) {
            Some(&b',') => i += 1,
            Some(&b'}') => break,
            _ => {
                return Err(
                    "unexpected token in top-level .quality-gate.json object (fail-closed)"
                        .to_owned(),
                );
            }
        }
    }

    found.ok_or_else(|| {
        "top-level 'min_engine_version' key not found in .quality-gate.json (fail-closed)"
            .to_owned()
    })
}

fn skip_ws(bytes: &[u8], i: &mut usize) {
    while matches!(bytes.get(*i), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        *i += 1;
    }
}

fn scan_json_string(bytes: &[u8], i: &mut usize) -> Result<(usize, usize), String> {
    if bytes.get(*i) != Some(&b'"') {
        return Err("expected JSON string literal in .quality-gate.json (fail-closed)".to_owned());
    }
    let start = *i;
    *i += 1;
    while let Some(&b) = bytes.get(*i) {
        match b {
            b'\\' => {
                *i += 1;
                if *i >= bytes.len() {
                    return Err(
                        "unterminated escape in .quality-gate.json string (fail-closed)".to_owned(),
                    );
                }
                *i += 1;
            }
            b'"' => {
                *i += 1;
                return Ok((start, *i));
            }
            _ => *i += 1,
        }
    }
    Err("unterminated JSON string in .quality-gate.json (fail-closed)".to_owned())
}

fn skip_json_value(bytes: &[u8], i: &mut usize) -> Result<(), String> {
    match bytes.get(*i) {
        Some(&b'"') => {
            let _ = scan_json_string(bytes, i)?;
            Ok(())
        }
        Some(&(b'{' | b'[')) => skip_nested_container(bytes, i),
        Some(_) => {
            while let Some(&b) = bytes.get(*i) {
                if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b']') {
                    break;
                }
                *i += 1;
            }
            Ok(())
        }
        None => Err("unexpected EOF while scanning .quality-gate.json (fail-closed)".to_owned()),
    }
}

fn skip_nested_container(bytes: &[u8], i: &mut usize) -> Result<(), String> {
    let mut depth: usize = 0;
    while let Some(&b) = bytes.get(*i) {
        match b {
            b'"' => {
                let _ = scan_json_string(bytes, i)?;
            }
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                *i += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                *i += 1;
                if depth == 0 {
                    return Ok(());
                }
            }
            _ => *i += 1,
        }
    }
    Err("unterminated nested container in .quality-gate.json (fail-closed)".to_owned())
}
