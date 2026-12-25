//! Substantive justification validation for Level 1 security suppressions.

use crate::policy::SuppressionRules;

/// Returns `true` when `comment_text` contains a `justification:` or `reason:` clause
/// meeting the minimum non-whitespace length and non-placeholder rules.
pub(super) fn has_substantive_justification(comment_text: &str, rules: &SuppressionRules) -> bool {
    let lower = comment_text.to_ascii_lowercase();
    for keyword in &rules.justification_keywords {
        let kw_lower = keyword.to_ascii_lowercase();
        let mut search_from = 0;
        while let Some(rel_idx) = lower[search_from..].find(&kw_lower) {
            let idx = search_from + rel_idx;
            let after_idx = idx + kw_lower.len();
            if has_keyword_boundary(comment_text, idx)
                && is_valid_justification_body(&comment_text[after_idx..], rules)
            {
                return true;
            }
            search_from = after_idx;
        }
    }
    false
}

fn has_keyword_boundary(text: &str, idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    text[..idx]
        .chars()
        .next_back()
        .is_none_or(|ch| !ch.is_alphanumeric() && ch != '_')
}

fn is_valid_justification_body(raw: &str, rules: &SuppressionRules) -> bool {
    let trimmed = strip_comment_closers(raw).trim();
    let non_ws_count = trimmed.chars().filter(|ch| !ch.is_whitespace()).count();
    if non_ws_count < rules.min_justification_non_ws_chars {
        return false;
    }
    if !trimmed.chars().any(char::is_alphanumeric) {
        return false;
    }

    let trimmed_lower = trimmed.to_ascii_lowercase();
    if is_stop_word(&trimmed_lower, &rules.placeholder_stop_words) {
        return false;
    }

    let mut has_substantive_word = false;
    for token in trimmed.split_whitespace() {
        let cleaned = token
            .trim_matches(|ch: char| !ch.is_alphanumeric() && ch != '/')
            .to_ascii_lowercase();
        if !cleaned.is_empty() && !is_stop_word(&cleaned, &rules.placeholder_stop_words) {
            has_substantive_word = true;
            break;
        }
    }
    has_substantive_word
}

fn strip_comment_closers(raw: &str) -> &str {
    let mut text = raw.trim();
    loop {
        if let Some(stripped) = text.strip_suffix("*/") {
            text = stripped.trim();
        } else if let Some(stripped) = text.strip_suffix("-->") {
            text = stripped.trim();
        } else {
            break;
        }
    }
    text
}

fn is_stop_word(word_lower: &str, stop_words: &[String]) -> bool {
    stop_words
        .iter()
        .any(|stop| stop.eq_ignore_ascii_case(word_lower))
}
