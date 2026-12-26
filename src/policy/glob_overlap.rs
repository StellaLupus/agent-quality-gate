//! Pure syntactic glob-pattern overlap analysis shared by `policy::config` and `guards::shell::globs`.

use globset::GlobMatcher;

const MAX_GLOB_DP_CELLS: usize = 16_384;

/// Controls how glob overlap treats leading dots, policy ancestor paths, and cross-slash wildcards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GlobOverlapOpts {
    /// When `true`, matching a strict prefix (ancestor directory) of a policy pattern counts as overlap
    /// (used for destructive/move shell operations).
    pub match_policy_ancestors: bool,
    /// When `true`, `*`, `?`, and `[...]` in a single segment may match a leading `.`
    /// (`globset`, Git `:(glob)`, and default Git pathspecs); when `false`, follows POSIX shell rules.
    pub wildcard_matches_leading_dot: bool,
    /// When `true`, single-segment wildcards (`*`, `?`, `[...]`) may also cross `/` into non-dot
    /// segments, modeling Git default pathspec `wildmatch` without `WM_PATHNAME`.
    pub cross_slash_wildcards: bool,
}

#[derive(Debug, Clone)]
pub(crate) enum GlobAtom {
    Star,
    NonDotStar,
    AnyChar,
    Literal(char),
    CharClass {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

/// Conservatively checks whether a candidate glob overlaps with a policy glob pattern.
#[must_use]
pub(crate) fn glob_overlaps_policy_pattern(
    shell_matcher: &GlobMatcher,
    shell_norm: &str,
    policy_pat: &str,
    opts: GlobOverlapOpts,
) -> bool {
    let policy_any_depth = policy_pat.starts_with("**/");
    let stripped = policy_pat.strip_prefix("**/").unwrap_or(policy_pat);
    if shell_matcher.is_match(stripped) {
        return true;
    }

    let is_subtree = stripped.ends_with("/**");
    let policy_core = stripped.strip_suffix("/**").unwrap_or(stripped);
    let sample = policy_core.replace(['*', '?'], "x");
    if shell_matcher.is_match(&sample) || shell_matcher.is_match(format!("sub/{sample}")) {
        return true;
    }

    let shell_segs: Vec<&str> = shell_norm.split('/').filter(|s| !s.is_empty()).collect();
    let policy_segs: Vec<&str> = policy_core.split('/').filter(|s| !s.is_empty()).collect();
    segments_overlap(
        &shell_segs,
        &policy_segs,
        policy_any_depth,
        is_subtree,
        opts,
    )
}

fn segments_overlap(
    shell_segs: &[&str],
    policy_segs: &[&str],
    policy_any_depth: bool,
    policy_is_subtree: bool,
    opts: GlobOverlapOpts,
) -> bool {
    if shell_segs.is_empty() || policy_segs.is_empty() {
        return false;
    }
    if opts.cross_slash_wildcards || shell_segs.contains(&"**") {
        return segments_overlap_with_globstar(
            shell_segs,
            policy_segs,
            policy_any_depth,
            policy_is_subtree,
            opts,
        );
    }
    let dot = opts.wildcard_matches_leading_dot;
    if opts.match_policy_ancestors && shell_segs.len() < policy_segs.len() {
        if !policy_any_depth {
            return slice_segments_overlap(shell_segs, &policy_segs[..shell_segs.len()], dot);
        }
        for k in 1..=shell_segs.len() {
            if slice_segments_overlap(&shell_segs[shell_segs.len() - k..], &policy_segs[..k], dot) {
                return true;
            }
        }
        return false;
    }
    if shell_segs.len() < policy_segs.len() {
        return false;
    }
    if policy_is_subtree {
        if policy_any_depth {
            for start in 0..=shell_segs.len() - policy_segs.len() {
                if slice_segments_overlap(
                    &shell_segs[start..start + policy_segs.len()],
                    policy_segs,
                    dot,
                ) {
                    return true;
                }
            }
            if opts.match_policy_ancestors && policy_segs.len() > 1 {
                for k in 1..policy_segs.len().min(shell_segs.len() + 1) {
                    if slice_segments_overlap(
                        &shell_segs[shell_segs.len() - k..],
                        &policy_segs[..k],
                        dot,
                    ) {
                        return true;
                    }
                }
            }
            return false;
        }
        return slice_segments_overlap(&shell_segs[..policy_segs.len()], policy_segs, dot);
    }
    if policy_any_depth && shell_segs.len() > policy_segs.len() {
        let tail = &shell_segs[shell_segs.len() - policy_segs.len()..];
        if slice_segments_overlap(tail, policy_segs, dot) {
            return true;
        }
        if opts.match_policy_ancestors && policy_segs.len() > 1 {
            for k in 1..policy_segs.len() {
                if slice_segments_overlap(
                    &shell_segs[shell_segs.len() - k..],
                    &policy_segs[..k],
                    dot,
                ) {
                    return true;
                }
            }
        }
        return false;
    }
    shell_segs.len() == policy_segs.len() && slice_segments_overlap(shell_segs, policy_segs, dot)
}

/// Segment-level DP supporting `**` (0 or more segments) and optional cross-slash Git wildcards.
fn segments_overlap_with_globstar(
    shell_segs: &[&str],
    policy_segs: &[&str],
    policy_any_depth: bool,
    policy_is_subtree: bool,
    opts: GlobOverlapOpts,
) -> bool {
    let mut pol: Vec<&str> = Vec::with_capacity(policy_segs.len() + 2);
    if policy_any_depth {
        pol.push("**");
    }
    pol.extend_from_slice(policy_segs);
    if policy_is_subtree {
        pol.push("**");
    }
    let m = shell_segs.len();
    let n = pol.len();
    if m.saturating_mul(n) > MAX_GLOB_DP_CELLS {
        return true;
    }
    let stride = n + 1;
    let mut dp = vec![false; (m + 1) * stride];
    dp[m * stride + n] = true;
    if opts.match_policy_ancestors {
        let first_real = usize::from(policy_any_depth);
        for j in (first_real + 1)..=n {
            dp[m * stride + j] = true;
        }
    }
    for i in (0..m).rev() {
        dp[i * stride + n] = shell_segs[i] == "**" && dp[(i + 1) * stride + n];
    }
    for j in (0..n).rev() {
        if pol[j] == "**" && dp[m * stride + j + 1] {
            dp[m * stride + j] = true;
        }
    }
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i * stride + j] = if shell_segs[i] == "**" {
                dp[(i + 1) * stride + j] || (!pol[j].starts_with('.') && dp[i * stride + j + 1])
            } else if pol[j] == "**" {
                dp[i * stride + j + 1] || dp[(i + 1) * stride + j]
            } else {
                let direct =
                    single_seg_overlaps(shell_segs[i], pol[j], opts.wildcard_matches_leading_dot)
                        && dp[(i + 1) * stride + j + 1];
                let cross = opts.cross_slash_wildcards
                    && seg_has_basic_wildcard(shell_segs[i])
                    && !pol[j].starts_with('.')
                    && dp[i * stride + j + 1];
                direct || cross
            };
        }
    }
    dp[0]
}

fn seg_has_basic_wildcard(seg: &str) -> bool {
    seg.contains(['*', '?', '['])
}

fn slice_segments_overlap(
    shell_segs: &[&str],
    policy_segs: &[&str],
    wildcard_matches_leading_dot: bool,
) -> bool {
    shell_segs
        .iter()
        .zip(policy_segs.iter())
        .all(|(s, p)| single_seg_overlaps(s, p, wildcard_matches_leading_dot))
}

/// Exact DP intersection of two single-segment glob patterns (`*`, `?`, `[...]`, case-insensitive).
pub(crate) fn single_seg_overlaps(
    shell_seg: &str,
    policy_seg: &str,
    wildcard_matches_leading_dot: bool,
) -> bool {
    if !wildcard_matches_leading_dot
        && policy_seg.starts_with('.')
        && !shell_seg.starts_with('.')
        && !shell_seg.starts_with('[')
    {
        return false;
    }

    let use_non_dot_star = is_pure_ext_filter(shell_seg);
    let atoms_a = parse_glob_segment(shell_seg, false);
    let atoms_b = parse_glob_segment(policy_seg, use_non_dot_star);
    atoms_overlap(&atoms_a, &atoms_b)
}

pub(crate) fn glob_seg_matches_literal_name(
    seg: &str,
    seg_atoms: &[GlobAtom],
    name: &str,
    wildcard_matches_leading_dot: bool,
) -> bool {
    if !wildcard_matches_leading_dot
        && name.starts_with('.')
        && !seg.starts_with('.')
        && !seg.starts_with('[')
    {
        return false;
    }
    let lit_atoms: Vec<GlobAtom> = name
        .chars()
        .map(|c| GlobAtom::Literal(c.to_ascii_lowercase()))
        .collect();
    atoms_overlap(seg_atoms, &lit_atoms)
}

pub(crate) fn atoms_overlap(atoms_a: &[GlobAtom], atoms_b: &[GlobAtom]) -> bool {
    let m = atoms_a.len();
    let n = atoms_b.len();
    if m.saturating_mul(n) > MAX_GLOB_DP_CELLS {
        return true;
    }

    let stride = n + 1;
    let mut dp = vec![false; (m + 1) * stride];
    dp[m * stride + n] = true;

    for i in (0..m).rev() {
        dp[i * stride + n] = matches!(atoms_a[i], GlobAtom::Star) && dp[(i + 1) * stride + n];
    }
    for j in (0..n).rev() {
        dp[m * stride + j] =
            matches!(atoms_b[j], GlobAtom::Star | GlobAtom::NonDotStar) && dp[m * stride + j + 1];
    }

    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i * stride + j] = match (&atoms_a[i], &atoms_b[j]) {
                (GlobAtom::Star, b) => {
                    dp[(i + 1) * stride + j] || (atom_satisfiable(b) && dp[i * stride + j + 1])
                }
                (a, GlobAtom::Star) => {
                    dp[i * stride + j + 1] || (atom_satisfiable(a) && dp[(i + 1) * stride + j])
                }
                (a, GlobAtom::NonDotStar) => {
                    dp[i * stride + j + 1] || (atom_allows_non_dot(a) && dp[(i + 1) * stride + j])
                }
                (GlobAtom::NonDotStar, b) => {
                    dp[(i + 1) * stride + j] || (atom_allows_non_dot(b) && dp[i * stride + j + 1])
                }
                (a, b) => atoms_intersect(a, b) && dp[(i + 1) * stride + j + 1],
            };
        }
    }
    dp[0]
}

pub(crate) fn parse_glob_segment(seg: &str, is_policy: bool) -> Vec<GlobAtom> {
    let chars: Vec<char> = seg.chars().collect();
    let mut atoms = Vec::with_capacity(chars.len());
    let mut i = 0;

    while i < chars.len() {
        match chars[i] {
            '*' => {
                if !matches!(atoms.last(), Some(GlobAtom::Star)) {
                    atoms.push(GlobAtom::Star);
                }
                i += 1;
            }
            '?' => {
                atoms.push(GlobAtom::AnyChar);
                i += 1;
            }
            '\\' => {
                if let Some(&next) = chars.get(i + 1) {
                    atoms.push(GlobAtom::Literal(next.to_ascii_lowercase()));
                    i += 2;
                } else {
                    atoms.push(GlobAtom::Literal('\\'));
                    i += 1;
                }
            }
            '[' => {
                if let Some((atom, next_i)) = parse_char_class(&chars, i) {
                    atoms.push(atom);
                    i = next_i;
                } else {
                    atoms.push(GlobAtom::Literal('['));
                    i += 1;
                }
            }
            ch => {
                atoms.push(GlobAtom::Literal(ch.to_ascii_lowercase()));
                i += 1;
            }
        }
    }
    if is_policy
        && policy_trailing_star_is_ext_suffix(seg)
        && let Some(last) = atoms.last_mut()
    {
        *last = GlobAtom::NonDotStar;
    }
    atoms
}

fn is_pure_ext_filter(shell_seg: &str) -> bool {
    shell_seg.strip_prefix("*.").is_some_and(|ext| {
        !ext.is_empty()
            && !ext.starts_with('.')
            && !ext.ends_with('.')
            && !seg_has_basic_wildcard(ext)
    })
}

fn policy_trailing_star_is_ext_suffix(seg: &str) -> bool {
    let Some(prefix) = seg.strip_suffix('*') else {
        return false;
    };
    if let Some(dot_idx) = prefix.rfind('.') {
        dot_idx > 0 && dot_idx + 1 < prefix.len()
    } else {
        false
    }
}

fn parse_char_class(chars: &[char], open_idx: usize) -> Option<(GlobAtom, usize)> {
    let mut i = open_idx + 1;
    if i >= chars.len() {
        return None;
    }
    let negated = matches!(chars[i], '!' | '^');
    if negated {
        i += 1;
    }
    let mut ranges = Vec::new();
    let mut first = true;
    while i < chars.len() {
        if chars[i] == ']' && !first {
            return Some((GlobAtom::CharClass { negated, ranges }, i + 1));
        }
        first = false;
        if chars[i] == '['
            && let Some(next_i) = try_parse_posix_bracket_elem(chars, i, negated, &mut ranges)
        {
            i = next_i;
            continue;
        }
        let (ch, next_i) = read_class_char(chars, i);
        if chars.get(next_i) == Some(&'-') && next_i + 1 < chars.len() && chars[next_i + 1] != ']' {
            let (hi_raw, after_hi) = read_class_char(chars, next_i + 1);
            if ch <= hi_raw {
                if negated {
                    push_negated_case_folded_range(&mut ranges, ch, hi_raw);
                } else {
                    push_case_folded_range(&mut ranges, ch, hi_raw);
                }
            }
            i = after_hi;
            continue;
        }
        if !negated || !ch.is_ascii_alphabetic() {
            let low = ch.to_ascii_lowercase();
            ranges.push((low, low));
        }
        i = next_i;
    }
    None
}

fn try_parse_posix_bracket_elem(
    chars: &[char],
    start: usize,
    negated: bool,
    ranges: &mut Vec<(char, char)>,
) -> Option<usize> {
    let kind = *chars.get(start + 1)?;
    if !matches!(kind, ':' | '=' | '.') {
        return None;
    }
    let mut j = start + 2;
    while j + 1 < chars.len() {
        if chars[j] == kind && chars[j + 1] == ']' {
            let name: String = chars[start + 2..j].iter().collect();
            if kind == ':' {
                push_posix_class_ranges(&name, negated, ranges);
            } else if !negated {
                ranges.push(('\0', char::MAX));
            }
            return Some(j + 2);
        }
        j += 1;
    }
    None
}

fn push_posix_class_ranges(name: &str, negated: bool, ranges: &mut Vec<(char, char)>) {
    match name {
        "lower" | "upper" => {
            if !negated {
                ranges.push(('a', 'z'));
            }
        }
        "alpha" => ranges.push(('a', 'z')),
        "digit" => ranges.push(('0', '9')),
        "alnum" => {
            ranges.push(('0', '9'));
            ranges.push(('a', 'z'));
        }
        "xdigit" => {
            ranges.push(('0', '9'));
            ranges.push(('a', 'f'));
        }
        "word" => {
            ranges.push(('0', '9'));
            ranges.push(('a', 'z'));
            ranges.push(('_', '_'));
        }
        "blank" => {
            ranges.push((' ', ' '));
            ranges.push(('\t', '\t'));
        }
        "space" => {
            ranges.push(('\t', '\r'));
            ranges.push((' ', ' '));
        }
        "cntrl" => {
            ranges.push(('\0', '\x1f'));
            ranges.push(('\x7f', '\x7f'));
        }
        "punct" => {
            ranges.push(('!', '/'));
            ranges.push((':', '@'));
            ranges.push(('[', '`'));
            ranges.push(('{', '~'));
        }
        "graph" => ranges.push(('!', '~')),
        "print" => ranges.push((' ', '~')),
        "ascii" => ranges.push(('\0', '\x7f')),
        _ => {
            if !negated {
                ranges.push(('\0', char::MAX));
            }
        }
    }
}

fn read_class_char(chars: &[char], idx: usize) -> (char, usize) {
    if chars[idx] == '\\'
        && let Some(&escaped) = chars.get(idx + 1)
    {
        (escaped, idx + 2)
    } else {
        (chars[idx], idx + 1)
    }
}

fn push_case_folded_range(ranges: &mut Vec<(char, char)>, start: char, end: char) {
    if start < 'A' {
        ranges.push((start, end.min('@')));
    }
    if start <= 'Z' && end >= 'A' {
        let lo = start.max('A').to_ascii_lowercase();
        let hi = end.min('Z').to_ascii_lowercase();
        ranges.push((lo, hi));
    }
    if end > 'Z' {
        ranges.push((start.max('['), end));
    }
}

fn push_negated_case_folded_range(ranges: &mut Vec<(char, char)>, start: char, end: char) {
    if start < 'A' {
        ranges.push((start, end.min('@')));
    }
    if start <= '`' && end >= '[' {
        ranges.push((start.max('['), end.min('`')));
    }
    if end > 'z' {
        ranges.push((start.max('{'), end));
    }
    if start <= 'Z' && end >= 'A' && start <= 'z' && end >= 'a' {
        let upper_lo = start.max('A').to_ascii_lowercase();
        let upper_hi = end.min('Z').to_ascii_lowercase();
        let both_lo = upper_lo.max(start.max('a'));
        let both_hi = upper_hi.min(end.min('z'));
        if both_lo <= both_hi {
            ranges.push((both_lo, both_hi));
        }
    }
}

fn atom_satisfiable(atom: &GlobAtom) -> bool {
    match atom {
        GlobAtom::Star | GlobAtom::NonDotStar | GlobAtom::AnyChar | GlobAtom::Literal(_) => true,
        GlobAtom::CharClass { negated, ranges } => *negated || !ranges.is_empty(),
    }
}

fn atom_allows_non_dot(atom: &GlobAtom) -> bool {
    match atom {
        GlobAtom::Star | GlobAtom::NonDotStar | GlobAtom::AnyChar => true,
        GlobAtom::Literal(c) => *c != '.',
        GlobAtom::CharClass { negated, ranges } => {
            char_classes_intersect(*negated, ranges, true, &[('.', '.')])
        }
    }
}

fn atoms_intersect(a: &GlobAtom, b: &GlobAtom) -> bool {
    match (a, b) {
        (GlobAtom::AnyChar, other) | (other, GlobAtom::AnyChar) => atom_satisfiable(other),
        (GlobAtom::Literal(x), GlobAtom::Literal(y)) => x == y,
        (GlobAtom::Literal(c), GlobAtom::CharClass { negated, ranges })
        | (GlobAtom::CharClass { negated, ranges }, GlobAtom::Literal(c)) => {
            class_contains(*negated, ranges, *c)
        }
        (
            GlobAtom::CharClass {
                negated: neg_a,
                ranges: r_a,
            },
            GlobAtom::CharClass {
                negated: neg_b,
                ranges: r_b,
            },
        ) => char_classes_intersect(*neg_a, r_a, *neg_b, r_b),
        (GlobAtom::Star | GlobAtom::NonDotStar, _) | (_, GlobAtom::Star | GlobAtom::NonDotStar) => {
            true
        }
    }
}

fn class_contains(negated: bool, ranges: &[(char, char)], ch: char) -> bool {
    let in_ranges = ranges.iter().any(|&(lo, hi)| lo <= ch && ch <= hi);
    if negated { !in_ranges } else { in_ranges }
}

fn char_classes_intersect(
    neg_a: bool,
    r_a: &[(char, char)],
    neg_b: bool,
    r_b: &[(char, char)],
) -> bool {
    match (neg_a, neg_b) {
        (true, true) => true,
        (false, false) => r_a
            .iter()
            .any(|&(a1, b1)| r_b.iter().any(|&(a2, b2)| a1 <= b2 && a2 <= b1)),
        (false, true) => positive_has_uncovered_char(r_a, r_b),
        (true, false) => positive_has_uncovered_char(r_b, r_a),
    }
}

fn positive_has_uncovered_char(pos: &[(char, char)], neg: &[(char, char)]) -> bool {
    if pos.is_empty() {
        return false;
    }
    if neg.is_empty() {
        return true;
    }
    let mut sorted_neg = neg.to_vec();
    sorted_neg.sort_unstable();

    for &(lo, hi) in pos {
        let mut cursor = u32::from(lo);
        let end = u32::from(hi);
        for &(n_lo, n_hi) in &sorted_neg {
            let nl = u32::from(n_lo);
            let nh = u32::from(n_hi);
            if nh < cursor {
                continue;
            }
            if nl > cursor {
                return true;
            }
            if nh >= end {
                cursor = end.saturating_add(1);
                break;
            }
            cursor = nh.saturating_add(1);
        }
        if cursor <= end {
            return true;
        }
    }
    false
}
