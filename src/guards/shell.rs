//! POSIX/Bash AST shell command guard (`brush-parser` + `word::parse`).

mod env_vars;
mod git;
mod globs;
mod indirect;
mod interpreters;
mod js_scan;
mod mutators;
mod preparse;
mod self_exec;
mod shim_audit;
mod words;
mod wrappers;

use std::cell::Cell;
use std::io::Cursor;
use std::path::PathBuf;
use std::rc::Rc;

use brush_parser::ast::{
    self, AndOr, AssignmentName, AssignmentValue, Command, CommandPrefixOrSuffixItem,
    CompoundCommand, CompoundList, ExtendedTestExpr, IoFileRedirectKind, IoFileRedirectTarget,
    IoRedirect, Pipeline, SimpleCommand,
};
use brush_parser::{Parser, ParserOptions};

use crate::guards::paths::{PathContext, PathOp, strictest};
use crate::policy::PolicyEngine;
use crate::{Decision, DecisionKind};

pub use preparse::{MAX_AST_DEPTH, MAX_SHELL_CMD_BYTES, MAX_SHELL_NESTING};
pub use shim_audit::{audit_posix_shell_script, audit_posix_shim_script};

use env_vars::{
    check_env_var_name, is_monotonic_env_var, is_static_truthy_value, mark_path_env_var,
};
use globs::{check_shell_path_target, contains_glob_meta};
use mutators::check_command_invocation;
use preparse::check_preparse_limits;
use words::{
    EvaluatedWord, check_arithmetic_expr, evaluate_heredoc, evaluate_word, evaluate_word_with_args,
};

use crate::audit::state_dir::verify_no_symlink_ancestors;

/// Upstream pipeline context passed into each command in a pipeline.
#[derive(Debug, Clone, Default)]
struct PipeInput {
    pub has_stdin: bool,
    pub prev_words: Vec<EvaluatedWord>,
}

/// Evaluated heredoc or here-string payload.
#[derive(Debug, Clone)]
pub(super) struct HeredocInput {
    pub literal: String,
    pub has_dynamic: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FunctionScope {
    TopLevel,
    InsideFunction,
}

/// Mutable traversal state carried across a shell AST evaluation.
#[derive(Clone)]
pub(super) struct EvalState<'a> {
    pub ctx: PathContext<'a>,
    pub cwd: PathBuf,
    pub dir_stack: Vec<(PathBuf, bool)>,
    pub cwd_unknown: bool,
    pub inherited_heredocs: Vec<HeredocInput>,
    inherited_pipe: PipeInput,
    positional_args: Vec<EvaluatedWord>,
    pub ast_depth: usize,
    pub shell_nesting: usize,
    pub path_mutated: bool,
    function_scope: FunctionScope,
    func_calls_run_check: Rc<Cell<bool>>,
    func_mutated_path: Rc<Cell<bool>>,
    pub options: ParserOptions,
}

impl<'a> EvalState<'a> {
    fn new(ctx: PathContext<'a>) -> Self {
        Self {
            ctx,
            cwd: ctx.effective_cwd().to_path_buf(),
            dir_stack: Vec::new(),
            cwd_unknown: false,
            inherited_heredocs: Vec::new(),
            inherited_pipe: PipeInput::default(),
            positional_args: Vec::new(),
            ast_depth: 0,
            shell_nesting: 0,
            path_mutated: false,
            function_scope: FunctionScope::TopLevel,
            func_calls_run_check: Rc::new(Cell::new(false)),
            func_mutated_path: Rc::new(Cell::new(false)),
            options: ParserOptions::default(),
        }
    }

    fn enter_ast(&mut self) -> Result<(), Decision> {
        self.ast_depth = self.ast_depth.saturating_add(1);
        if self.ast_depth > MAX_AST_DEPTH {
            Err(Decision::deny(format!(
                "shell AST depth exceeds maximum limit of {MAX_AST_DEPTH} (fail-closed)"
            )))
        } else {
            Ok(())
        }
    }

    fn exit_ast(&mut self) {
        self.ast_depth = self.ast_depth.saturating_sub(1);
    }

    pub(super) fn mark_path_sensitive_qg_in_function(&self) {
        if self.function_scope == FunctionScope::InsideFunction {
            self.func_calls_run_check.set(true);
        }
    }

    fn calls_run_check(&self) -> bool {
        self.func_calls_run_check.get()
    }

    fn check_deferred_run_check(&self) -> Decision {
        if self.path_mutated && self.function_scope == FunctionScope::InsideFunction {
            self.func_mutated_path.set(true);
        }
        if self.calls_run_check() && (self.path_mutated || self.func_mutated_path.get()) {
            Decision::deny(
                "quality-guard run-check/upgrade in shell function after PATH mutation is denied (Level 1)",
            )
        } else {
            Decision::allow()
        }
    }
}

/// Evaluates a shell command string using a deterministic POSIX/Bash AST + `word::parse`.
///
/// Any parse error, size/depth limit violation, or Level 1 invariant breach returns
/// an unconditional fail-closed [`DecisionKind::Deny`].
#[must_use]
pub fn check_shell_command(command: &str, ctx: PathContext<'_>, engine: &PolicyEngine) -> Decision {
    let mut state = EvalState::new(ctx);
    eval_shell_program(command, &mut state, engine)
}

/// Evaluates a nested shell command in an isolated child state (`sh -c`, `$(...)`, backticks, `env -S`).
pub(super) fn eval_nested_shell(
    command: &str,
    parent_state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    eval_nested_shell_with_args(command, Vec::new(), parent_state, engine)
}

/// Evaluates a nested shell command with explicit positional parameters (`sh -c '...' $0 $1 ...`).
fn eval_nested_shell_with_args(
    command: &str,
    positional_args: Vec<EvaluatedWord>,
    parent_state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut child = parent_state.clone();
    child.inherited_heredocs.clear();
    child.inherited_pipe = PipeInput::default();
    child.positional_args = positional_args;
    eval_nested_shell_mut(command, &mut child, engine)
}

/// Evaluates a nested shell command with an opaque upstream stdin pipe (e.g. `awk` `| "cmd"`).
pub(super) fn eval_nested_shell_with_opaque_pipe(
    command: &str,
    parent_state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut child = parent_state.clone();
    child.inherited_heredocs.clear();
    child.inherited_pipe = PipeInput {
        has_stdin: true,
        prev_words: Vec::new(),
    };
    eval_nested_shell_mut(command, &mut child, engine)
}

/// Evaluates a nested shell command that may mutate parent `cwd` (`eval`).
pub(super) fn eval_nested_shell_mut(
    command: &str,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let next_nesting = state.shell_nesting.saturating_add(1);
    if next_nesting > MAX_SHELL_NESTING {
        return Decision::deny(format!(
            "nested shell evaluation depth exceeds maximum limit of {MAX_SHELL_NESTING} (fail-closed)"
        ));
    }
    let prev_nesting = state.shell_nesting;
    state.shell_nesting = next_nesting;
    let verdict = eval_shell_program(command, state, engine);
    state.shell_nesting = prev_nesting;
    verdict
}

fn eval_shell_program(command: &str, state: &mut EvalState<'_>, engine: &PolicyEngine) -> Decision {
    if let Err(limit_decision) = check_preparse_limits(command) {
        return limit_decision;
    }

    let mut parser = Parser::new(Cursor::new(command.as_bytes()), &state.options);
    let program = match parser.parse_program() {
        Ok(prog) => prog,
        Err(err) => {
            return Decision::deny(format!(
                "failed to parse shell command (fail-closed): {err}"
            ));
        }
    };

    let mut verdict = Decision::allow();
    for complete in &program.complete_commands {
        let d = visit_compound_list(complete, state, engine);
        verdict = strictest(verdict, d);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    strictest(verdict, state.check_deferred_run_check())
}

fn visit_compound_list(
    list: &CompoundList,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if let Err(d) = state.enter_ast() {
        return d;
    }
    let mut verdict = Decision::allow();
    for item in &list.0 {
        let d = if matches!(item.1, ast::SeparatorOperator::Async) {
            let mut async_state = state.clone();
            let d = visit_and_or_list(&item.0, &mut async_state, engine);
            strictest(d, async_state.check_deferred_run_check())
        } else {
            visit_and_or_list(&item.0, state, engine)
        };
        verdict = strictest(verdict, d);
        if verdict.kind() == DecisionKind::Deny {
            state.exit_ast();
            return verdict;
        }
    }
    state.exit_ast();
    verdict
}

fn visit_and_or_list(
    and_or: &ast::AndOrList,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = visit_pipeline(&and_or.first, state, engine);
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }
    for next in &and_or.additional {
        let pipe = match next {
            AndOr::And(p) | AndOr::Or(p) => p,
        };
        let mut branch_state = state.clone();
        verdict = strictest(verdict, visit_pipeline(pipe, &mut branch_state, engine));
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
        let base_state = state.clone();
        merge_branch_cwd(&[base_state, branch_state], state);
    }
    verdict
}

fn visit_pipeline(
    pipeline: &Pipeline,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();
    let mut pipe_input = state.inherited_pipe.clone();
    let in_pipeline = pipeline.seq.len() > 1;

    for (idx, cmd) in pipeline.seq.iter().enumerate() {
        if idx > 0 {
            pipe_input.has_stdin = true;
        }
        let (d, words) = if in_pipeline {
            let mut cmd_state = state.clone();
            cmd_state.inherited_pipe = PipeInput::default();
            let (cmd_decision, words) = visit_command(cmd, &pipe_input, &mut cmd_state, engine);
            (
                strictest(cmd_decision, cmd_state.check_deferred_run_check()),
                words,
            )
        } else {
            visit_command(cmd, &pipe_input, state, engine)
        };
        verdict = strictest(verdict, d);
        pipe_input.prev_words = words;
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    verdict
}

fn visit_command(
    cmd: &Command,
    pipe: &PipeInput,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> (Decision, Vec<EvaluatedWord>) {
    if let Err(d) = state.enter_ast() {
        return (d, Vec::new());
    }
    let result = match cmd {
        Command::Simple(simple) => visit_simple_command(simple, pipe, state, engine),
        Command::Compound(compound, redirects) => {
            let verdict = visit_compound_with_redirects(
                compound,
                redirects.as_ref(),
                pipe,
                false,
                state,
                engine,
            );
            (verdict, Vec::new())
        }
        Command::Function(func_def) => {
            let no_pipe = PipeInput::default();
            let verdict = visit_compound_with_redirects(
                &func_def.body.0,
                func_def.body.1.as_ref(),
                &no_pipe,
                true,
                state,
                engine,
            );
            (verdict, Vec::new())
        }
    };
    state.exit_ast();
    result
}

fn visit_compound_with_redirects(
    compound: &CompoundCommand,
    redirects: Option<&ast::RedirectList>,
    pipe: &PipeInput,
    isolate_state: bool,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut collected_heredocs = Vec::new();
    if isolate_state {
        let mut isolated = state.clone();
        isolated.function_scope = FunctionScope::InsideFunction;
        let redir_verdict =
            visit_redirect_list(redirects, &mut collected_heredocs, &mut isolated, engine);
        if redir_verdict.kind() == DecisionKind::Deny {
            state.path_mutated |= isolated.path_mutated;
            return redir_verdict;
        }
        isolated.inherited_heredocs.extend(collected_heredocs);
        isolated.inherited_pipe = pipe.clone();
        let body_verdict = visit_compound_command(compound, &mut isolated, engine);
        state.path_mutated |= isolated.path_mutated;
        return strictest(redir_verdict, body_verdict);
    }

    let redir_verdict = visit_redirect_list(redirects, &mut collected_heredocs, state, engine);
    if redir_verdict.kind() == DecisionKind::Deny {
        return redir_verdict;
    }
    let prev_len = state.inherited_heredocs.len();
    let prev_pipe = std::mem::replace(&mut state.inherited_pipe, pipe.clone());
    state.inherited_heredocs.extend(collected_heredocs);
    let body_verdict = visit_compound_command(compound, state, engine);
    state.inherited_heredocs.truncate(prev_len);
    state.inherited_pipe = prev_pipe;
    strictest(redir_verdict, body_verdict)
}

fn visit_redirect_list(
    redirects: Option<&ast::RedirectList>,
    heredocs: &mut Vec<HeredocInput>,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();
    if let Some(redir_list) = redirects {
        for redir in &redir_list.0 {
            let d = visit_redirect(redir, heredocs, state, engine);
            verdict = strictest(verdict, d);
            if verdict.kind() == DecisionKind::Deny {
                return verdict;
            }
        }
    }
    verdict
}

fn visit_compound_command(
    compound: &CompoundCommand,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    match compound {
        CompoundCommand::BraceGroup(bg) => visit_compound_list(&bg.list, state, engine),
        CompoundCommand::Subshell(sub) => {
            let mut sub_state = state.clone();
            let d = visit_compound_list(&sub.list, &mut sub_state, engine);
            strictest(d, sub_state.check_deferred_run_check())
        }
        CompoundCommand::IfClause(if_clause) => visit_if_clause(if_clause, state, engine),
        CompoundCommand::WhileClause(clause) | CompoundCommand::UntilClause(clause) => {
            let verdict = visit_compound_list(&clause.0, state, engine);
            let mut body_state = state.clone();
            let body_verdict = visit_compound_list(&clause.1.list, &mut body_state, engine);
            let base_state = state.clone();
            merge_branch_cwd(&[base_state, body_state], state);
            strictest(verdict, body_verdict)
        }
        CompoundCommand::ForClause(for_clause) => visit_for_clause(for_clause, state, engine),
        CompoundCommand::ArithmeticForClause(for_clause) => {
            visit_arith_for_clause(for_clause, state, engine)
        }
        CompoundCommand::CaseClause(case_clause) => visit_case_clause(case_clause, state, engine),
        CompoundCommand::Coprocess(coproc) => visit_coprocess(coproc, state, engine),
        CompoundCommand::Arithmetic(arith) => eval_arith_raw_word(&arith.expr.value, state, engine),
        CompoundCommand::ExtendedTest(test_cmd) => {
            visit_extended_test(&test_cmd.expr, state, engine)
        }
    }
}

fn visit_if_clause(
    if_clause: &ast::IfClauseCommand,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = visit_compound_list(&if_clause.condition, state, engine);
    let base_state = state.clone();
    let mut branch_states = Vec::new();

    let mut then_state = base_state.clone();
    verdict = strictest(
        verdict,
        visit_compound_list(&if_clause.then, &mut then_state, engine),
    );
    branch_states.push(then_state);

    let mut has_unconditional_else = false;
    if let Some(elses) = &if_clause.elses {
        for else_clause in elses {
            let mut branch = base_state.clone();
            if let Some(cond) = &else_clause.condition {
                verdict = strictest(verdict, visit_compound_list(cond, &mut branch, engine));
            } else {
                has_unconditional_else = true;
            }
            verdict = strictest(
                verdict,
                visit_compound_list(&else_clause.body, &mut branch, engine),
            );
            branch_states.push(branch);
        }
    }
    if !has_unconditional_else {
        branch_states.push(base_state);
    }
    merge_branch_cwd(&branch_states, state);
    verdict
}

fn visit_coprocess(
    coproc: &ast::CoprocessCommand,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();
    if let Some(name_word) = &coproc.name {
        match evaluate_and_run_embedded(name_word, state, engine) {
            Ok((eval_w, d)) => {
                verdict = strictest(verdict, d);
                mark_path_env_var(&eval_w.literal, state);
                verdict = strictest(verdict, check_env_var_name(&eval_w.literal, engine));
            }
            Err(d) => return d,
        }
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    let mut sub_state = state.clone();
    let no_pipe = PipeInput::default();
    let body_decision = visit_command(&coproc.body, &no_pipe, &mut sub_state, engine).0;
    strictest(
        verdict,
        strictest(body_decision, sub_state.check_deferred_run_check()),
    )
}

fn visit_for_clause(
    for_clause: &ast::ForClauseCommand,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    mark_path_env_var(&for_clause.variable_name, state);
    let mut verdict = check_env_var_name(&for_clause.variable_name, engine);
    if let Some(values) = &for_clause.values {
        for val in values {
            verdict = strictest(verdict, eval_word_for_embedded(val, state, engine));
        }
    }
    let mut body_state = state.clone();
    let body_verdict = visit_compound_list(&for_clause.body.list, &mut body_state, engine);
    let base_state = state.clone();
    merge_branch_cwd(&[base_state, body_state], state);
    strictest(verdict, body_verdict)
}

fn visit_arith_for_clause(
    for_clause: &ast::ArithmeticForClauseCommand,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();
    for expr in [
        for_clause.initializer.as_ref(),
        for_clause.condition.as_ref(),
        for_clause.updater.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        verdict = strictest(verdict, eval_arith_raw_word(&expr.value, state, engine));
    }
    let mut body_state = state.clone();
    let body_verdict = visit_compound_list(&for_clause.body.list, &mut body_state, engine);
    let base_state = state.clone();
    merge_branch_cwd(&[base_state, body_state], state);
    strictest(verdict, body_verdict)
}

fn visit_case_clause(
    case_clause: &ast::CaseClauseCommand,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = eval_word_for_embedded(&case_clause.value, state, engine);
    let base_state = state.clone();
    let mut branch_states = vec![base_state.clone()];

    for item in &case_clause.cases {
        for pat in &item.patterns {
            verdict = strictest(verdict, eval_word_for_embedded(pat, state, engine));
        }
        if let Some(cmd_list) = &item.cmd {
            let mut branch = base_state.clone();
            verdict = strictest(verdict, visit_compound_list(cmd_list, &mut branch, engine));
            branch_states.push(branch);
        }
    }
    merge_branch_cwd(&branch_states, state);
    verdict
}

fn merge_branch_cwd(branches: &[EvalState<'_>], target: &mut EvalState<'_>) {
    let Some(first) = branches.first() else {
        return;
    };
    target.path_mutated |= branches.iter().any(|b| b.path_mutated);
    if branches.iter().any(|b| b.cwd_unknown) {
        target.cwd_unknown = true;
        target.dir_stack.clear();
        return;
    }
    if !branches.iter().all(|b| b.dir_stack == first.dir_stack) {
        target.cwd_unknown = true;
        target.dir_stack.clear();
        return;
    }
    if branches.iter().all(|b| b.cwd == first.cwd) {
        target.cwd.clone_from(&first.cwd);
        target.dir_stack.clone_from(&first.dir_stack);
    } else {
        target.cwd_unknown = true;
        target.dir_stack.clear();
    }
}

fn visit_extended_test(
    expr: &ExtendedTestExpr,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if let Err(d) = state.enter_ast() {
        return d;
    }
    let verdict = match expr {
        ExtendedTestExpr::And(lhs, rhs) | ExtendedTestExpr::Or(lhs, rhs) => strictest(
            visit_extended_test(lhs, state, engine),
            visit_extended_test(rhs, state, engine),
        ),
        ExtendedTestExpr::Not(inner) | ExtendedTestExpr::Parenthesized(inner) => {
            visit_extended_test(inner, state, engine)
        }
        ExtendedTestExpr::UnaryTest(pred, word) => {
            if matches!(
                pred,
                ast::UnaryPredicate::ShellVariableIsSetAndAssigned
                    | ast::UnaryPredicate::ShellVariableIsSetAndNameRef
            ) {
                let (eval_w, mut d) = match evaluate_and_run_embedded(word, state, engine) {
                    Ok(pair) => pair,
                    Err(d) => {
                        state.exit_ast();
                        return d;
                    }
                };
                d = strictest(
                    d,
                    check_bracket_subscript_arith(&word.value, engine, &mut state.path_mutated),
                );
                if eval_w.literal != word.value {
                    d = strictest(
                        d,
                        check_bracket_subscript_arith(
                            &eval_w.literal,
                            engine,
                            &mut state.path_mutated,
                        ),
                    );
                }
                d
            } else {
                eval_word_for_embedded(word, state, engine)
            }
        }
        ExtendedTestExpr::BinaryTest(pred, lhs, rhs) => {
            let (eval_lhs, d_lhs) = match evaluate_and_run_embedded(lhs, state, engine) {
                Ok(pair) => pair,
                Err(d) => {
                    state.exit_ast();
                    return d;
                }
            };
            let (eval_rhs, d_rhs) = match evaluate_and_run_embedded(rhs, state, engine) {
                Ok(pair) => pair,
                Err(d) => {
                    state.exit_ast();
                    return d;
                }
            };
            let mut d = strictest(d_lhs, d_rhs);
            if is_arith_binary_predicate(pred) {
                d = strictest(
                    d,
                    check_arithmetic_expr(&eval_lhs.literal, engine, &mut state.path_mutated),
                );
                d = strictest(
                    d,
                    check_arithmetic_expr(&eval_rhs.literal, engine, &mut state.path_mutated),
                );
            }
            d
        }
    };
    state.exit_ast();
    verdict
}

fn is_arith_binary_predicate(pred: &ast::BinaryPredicate) -> bool {
    matches!(
        pred,
        ast::BinaryPredicate::ArithmeticEqualTo
            | ast::BinaryPredicate::ArithmeticNotEqualTo
            | ast::BinaryPredicate::ArithmeticLessThan
            | ast::BinaryPredicate::ArithmeticLessThanOrEqualTo
            | ast::BinaryPredicate::ArithmeticGreaterThan
            | ast::BinaryPredicate::ArithmeticGreaterThanOrEqualTo
    )
}

fn visit_simple_command(
    simple: &SimpleCommand,
    pipe: &PipeInput,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> (Decision, Vec<EvaluatedWord>) {
    let mut verdict = Decision::allow();
    let mut words = Vec::new();
    let mut heredocs = state.inherited_heredocs.clone();

    let has_command_word = simple.word_or_name.is_some();
    if let Some(prefix) = &simple.prefix {
        let d = visit_prefix_or_suffix_list(
            &prefix.0,
            true,
            has_command_word,
            &mut words,
            &mut heredocs,
            state,
            engine,
        );
        verdict = strictest(verdict, d);
        if verdict.kind() == DecisionKind::Deny {
            return (verdict, words);
        }
    }

    if let Some(cmd_word) = &simple.word_or_name {
        match evaluate_and_run_embedded(cmd_word, state, engine) {
            Ok((eval_w, d)) => {
                verdict = strictest(verdict, d);
                words.push(eval_w);
            }
            Err(d) => return (d, words),
        }
        if verdict.kind() == DecisionKind::Deny {
            return (verdict, words);
        }
    }

    if let Some(suffix) = &simple.suffix {
        let d = visit_prefix_or_suffix_list(
            &suffix.0,
            false,
            has_command_word,
            &mut words,
            &mut heredocs,
            state,
            engine,
        );
        verdict = strictest(verdict, d);
        if verdict.kind() == DecisionKind::Deny {
            return (verdict, words);
        }
    }

    if !words.is_empty() {
        let inv_decision = check_command_invocation(&words, &heredocs, pipe, state, engine);
        verdict = strictest(verdict, inv_decision);
    }

    (verdict, words)
}

fn visit_prefix_or_suffix_list(
    items: &[CommandPrefixOrSuffixItem],
    is_prefix: bool,
    has_command_word: bool,
    words: &mut Vec<EvaluatedWord>,
    heredocs: &mut Vec<HeredocInput>,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();
    for (idx, item) in items.iter().enumerate() {
        if let CommandPrefixOrSuffixItem::Word(word) = item
            && matches!(
                items.get(idx + 1),
                Some(CommandPrefixOrSuffixItem::IoRedirect(_))
            )
        {
            let fd_d = check_named_fd_allocation(&word.value, state, engine);
            verdict = strictest(verdict, fd_d);
            if verdict.kind() == DecisionKind::Deny {
                return verdict;
            }
        }
        let d = visit_prefix_or_suffix(
            item,
            is_prefix,
            has_command_word,
            words,
            heredocs,
            state,
            engine,
        );
        verdict = strictest(verdict, d);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    verdict
}

fn check_named_fd_allocation(
    raw: &str,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let Some(inner) = raw.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return Decision::allow();
    };
    if inner.is_empty() {
        return Decision::allow();
    }
    let (name, subscript) = match inner.split_once('[') {
        Some((n, rest)) => (n, rest.strip_suffix(']')),
        None => (inner, None),
    };
    let valid_ident = name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid_ident {
        return Decision::allow();
    }
    mark_path_env_var(name, state);
    let mut verdict = check_env_var_name(name, engine);
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }
    if let Some(sub) = subscript {
        verdict = strictest(verdict, eval_arith_raw_word(sub, state, engine));
    }
    verdict
}

fn visit_prefix_or_suffix(
    item: &CommandPrefixOrSuffixItem,
    is_prefix: bool,
    has_command_word: bool,
    words: &mut Vec<EvaluatedWord>,
    heredocs: &mut Vec<HeredocInput>,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    match item {
        CommandPrefixOrSuffixItem::Word(word) => {
            if matches!(word.value.as_str(), "\"$@\"" | "$@" | "\"${@}\"" | "${@}")
                && state.positional_args.len() > 1
            {
                words.extend(state.positional_args[1..].iter().cloned());
                return Decision::allow();
            }
            match evaluate_and_run_embedded(word, state, engine) {
                Ok((eval_w, d)) => {
                    words.push(eval_w);
                    d
                }
                Err(d) => d,
            }
        }
        CommandPrefixOrSuffixItem::IoRedirect(redir) => {
            visit_redirect(redir, heredocs, state, engine)
        }
        CommandPrefixOrSuffixItem::AssignmentWord(assign, raw_word) => {
            if is_prefix {
                let mut verdict = match &assign.name {
                    AssignmentName::VariableName(n) => {
                        mark_path_env_var(n, state);
                        check_prefix_assignment_name(
                            n,
                            assign,
                            is_prefix && has_command_word,
                            state,
                            engine,
                        )
                    }
                    AssignmentName::ArrayElementName(n, subscript) => {
                        mark_path_env_var(n, state);
                        let d = check_env_var_name(n, engine);
                        if d.kind() == DecisionKind::Deny {
                            return d;
                        }
                        strictest(d, eval_arith_raw_word(subscript, state, engine))
                    }
                };
                if verdict.kind() == DecisionKind::Deny {
                    return verdict;
                }
                verdict = strictest(verdict, eval_assignment_value(&assign.value, state, engine));
                strictest(verdict, eval_word_for_embedded(raw_word, state, engine))
            } else {
                match evaluate_and_run_embedded(raw_word, state, engine) {
                    Ok((eval_w, d)) => {
                        words.push(eval_w);
                        d
                    }
                    Err(d) => d,
                }
            }
        }
        CommandPrefixOrSuffixItem::ProcessSubstitution(_, sub) => {
            let mut sub_state = state.clone();
            let d = visit_compound_list(&sub.list, &mut sub_state, engine);
            words.push(EvaluatedWord::dynamic_procsub());
            strictest(d, sub_state.check_deferred_run_check())
        }
    }
}

fn check_prefix_assignment_name(
    name: &str,
    assign: &ast::Assignment,
    is_prefix_command_assignment: bool,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if is_monotonic_env_var(name) {
        let static_truthy = static_assignment_scalar(assign, state, engine)
            .is_some_and(|value| is_static_truthy_value(&value));
        return if !assign.append && static_truthy {
            Decision::allow()
        } else {
            check_env_var_name(name, engine)
        };
    }
    if name == "PYTHONPATH" {
        return check_pythonpath_assignment(assign, is_prefix_command_assignment, state, engine);
    }
    check_env_var_name(name, engine)
}

fn static_assignment_scalar(
    assign: &ast::Assignment,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Option<String> {
    let AssignmentValue::Scalar(word) = &assign.value else {
        return None;
    };
    let eval = evaluate_word(&word.value, &state.options, engine).ok()?;
    if eval.has_dynamic || !eval.embedded_commands.is_empty() {
        return None;
    }
    Some(eval.literal)
}

fn check_pythonpath_assignment(
    assign: &ast::Assignment,
    has_command_word: bool,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if !has_command_word {
        return Decision::deny("standalone PYTHONPATH assignment is denied (Level 1)");
    }
    let Some(value) = static_assignment_scalar(assign, state, engine) else {
        return Decision::deny("dynamic/array/append PYTHONPATH assignment is denied (Level 1)");
    };
    if assign.append {
        return Decision::deny("dynamic/array/append PYTHONPATH assignment is denied (Level 1)");
    }
    check_pythonpath_value(&value, state)
}

fn check_pythonpath_value(value: &str, state: &EvalState<'_>) -> Decision {
    if state.cwd_unknown {
        return Decision::deny("PYTHONPATH after dynamic directory change is denied (fail-closed)");
    }
    if value.is_empty() {
        return Decision::deny("empty PYTHONPATH assignment is denied (Level 1)");
    }
    for segment in value.split(':') {
        if let Err(reason) = validate_pythonpath_segment(segment, state) {
            return Decision::deny(reason);
        }
    }
    Decision::allow()
}

fn validate_pythonpath_segment(segment: &str, state: &EvalState<'_>) -> Result<(), String> {
    if segment.is_empty() {
        return Err("empty PYTHONPATH segment is denied (Level 1)".to_owned());
    }
    if segment.starts_with('/') || segment.starts_with('~') {
        return Err(format!(
            "absolute or tilde PYTHONPATH segment '{segment}' is denied (Level 1)"
        ));
    }
    for part in segment.split(['/', '\\']) {
        if part == ".." {
            return Err(format!(
                "parent-traversal PYTHONPATH segment '{segment}' is denied (Level 1)"
            ));
        }
        if is_protected_pythonpath_component(part) {
            return Err(format!(
                "protected PYTHONPATH segment '{segment}' is denied (Level 1)"
            ));
        }
    }
    let repo_canon = std::fs::canonicalize(state.ctx.repo_root)
        .unwrap_or_else(|_| state.ctx.repo_root.to_path_buf());
    let cwd_resolved = crate::guards::paths::resolve_path(&state.cwd, state.ctx)
        .map_err(|err| format!("failed to resolve cwd for PYTHONPATH (fail-closed): {err}"))?;
    let target = cwd_resolved.canonical.join(segment);
    verify_no_symlink_ancestors(&repo_canon, &target)?;
    let rel = target.strip_prefix(&repo_canon).map_err(|_| {
        format!("PYTHONPATH segment '{segment}' escapes repository root (fail-closed)")
    })?;
    for comp in rel.components() {
        if let std::path::Component::Normal(part) = comp {
            let name = part.to_string_lossy();
            if is_protected_pythonpath_component(&name) {
                return Err(format!(
                    "protected PYTHONPATH target '{segment}' is denied (Level 1)"
                ));
            }
        }
    }
    Ok(())
}

fn is_protected_pythonpath_component(name: &str) -> bool {
    name.eq_ignore_ascii_case(".git")
        || name
            .get(..".quality-gate".len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(".quality-gate"))
}

fn eval_assignment_value(
    value: &AssignmentValue,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    match value {
        AssignmentValue::Scalar(w) => eval_word_for_embedded(w, state, engine),
        AssignmentValue::Array(items) => {
            let mut verdict = Decision::allow();
            for (k, v) in items {
                if let Some(key) = k {
                    verdict = strictest(verdict, eval_arith_raw_word(&key.value, state, engine));
                    if verdict.kind() == DecisionKind::Deny {
                        return verdict;
                    }
                }
                verdict = strictest(verdict, eval_word_for_embedded(v, state, engine));
                if verdict.kind() == DecisionKind::Deny {
                    return verdict;
                }
            }
            verdict
        }
    }
}

fn visit_redirect(
    redir: &IoRedirect,
    heredocs: &mut Vec<HeredocInput>,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    match redir {
        IoRedirect::File(_, kind, target) => visit_file_redirect(kind, target, state, engine),
        IoRedirect::OutputAndError(word, _) => {
            let (eval_w, verdict) = match evaluate_and_run_embedded(word, state, engine) {
                Ok(pair) => pair,
                Err(d) => return d,
            };
            let path_d = check_shell_path_target(
                &eval_w.literal,
                PathOp::Write,
                false,
                &state.cwd,
                state.cwd_unknown,
                state.ctx,
                engine,
            );
            strictest(verdict, path_d)
        }
        IoRedirect::HereDocument(_, doc) => {
            let eval_doc = match evaluate_heredoc(
                &doc.doc.value,
                doc.requires_expansion,
                &state.options,
                engine,
            ) {
                Ok(w) => w,
                Err(d) => return d,
            };
            apply_word_path_mutation(&eval_doc, state);
            let verdict = run_embedded_commands(&eval_doc.embedded_commands, state, engine);
            heredocs.push(HeredocInput {
                literal: eval_doc.literal,
                has_dynamic: eval_doc.has_dynamic,
            });
            verdict
        }
        IoRedirect::HereString(_, word) => {
            let (eval_w, verdict) = match evaluate_and_run_embedded(word, state, engine) {
                Ok(pair) => pair,
                Err(d) => return d,
            };
            heredocs.push(HeredocInput {
                literal: eval_w.literal,
                has_dynamic: eval_w.has_dynamic,
            });
            verdict
        }
    }
}

fn visit_file_redirect(
    kind: &IoFileRedirectKind,
    target: &IoFileRedirectTarget,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let is_write = matches!(
        kind,
        IoFileRedirectKind::Write
            | IoFileRedirectKind::Append
            | IoFileRedirectKind::ReadAndWrite
            | IoFileRedirectKind::Clobber
    );
    match target {
        IoFileRedirectTarget::Filename(word) => {
            let (eval_w, mut verdict) = match evaluate_and_run_embedded(word, state, engine) {
                Ok(pair) => pair,
                Err(d) => return d,
            };
            if is_write {
                let path_d = check_shell_path_target(
                    &eval_w.literal,
                    PathOp::Write,
                    false,
                    &state.cwd,
                    state.cwd_unknown,
                    state.ctx,
                    engine,
                );
                verdict = strictest(verdict, path_d);
            }
            verdict
        }
        IoFileRedirectTarget::ProcessSubstitution(_, sub) => {
            let mut sub_state = state.clone();
            let d = visit_compound_list(&sub.list, &mut sub_state, engine);
            strictest(d, sub_state.check_deferred_run_check())
        }
        IoFileRedirectTarget::Fd(_) => Decision::allow(),
        IoFileRedirectTarget::Duplicate(word) => {
            if matches!(kind, IoFileRedirectKind::DuplicateOutput) {
                let (eval_w, verdict) = match evaluate_and_run_embedded(word, state, engine) {
                    Ok(pair) => pair,
                    Err(d) => return d,
                };
                if !is_fd_spec(&eval_w.literal) {
                    let path_d = check_shell_path_target(
                        &eval_w.literal,
                        PathOp::Write,
                        false,
                        &state.cwd,
                        state.cwd_unknown,
                        state.ctx,
                        engine,
                    );
                    return strictest(verdict, path_d);
                }
                verdict
            } else {
                eval_word_for_embedded(word, state, engine)
            }
        }
    }
}

fn is_fd_spec(s: &str) -> bool {
    if s == "-" {
        return true;
    }
    let digits = s.strip_suffix('-').unwrap_or(s);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn update_directory_state(
    cmd_name: &str,
    args: &[EvaluatedWord],
    state: &mut EvalState<'_>,
) -> bool {
    match cmd_name {
        "cd" => {
            let target = args
                .iter()
                .find(|a| !a.literal.starts_with('-') || a.literal == "-");
            match target {
                None => state.cwd_unknown = true,
                Some(arg)
                    if arg.has_dynamic
                        || arg.literal == "-"
                        || contains_glob_meta(&arg.literal)
                        || arg.literal.contains('{') =>
                {
                    state.cwd_unknown = true;
                }
                Some(arg) => {
                    let next = PathBuf::from(&arg.literal);
                    if next.is_absolute() {
                        state.cwd = next;
                        state.cwd_unknown = false;
                    } else if !state.cwd_unknown {
                        state.cwd = state.cwd.join(next);
                    }
                }
            }
            true
        }
        "pushd" => {
            update_pushd_state(args, state);
            true
        }
        "popd" => {
            update_popd_state(args, state);
            true
        }
        _ => false,
    }
}

fn update_pushd_state(args: &[EvaluatedWord], state: &mut EvalState<'_>) {
    let mut no_cd = false;
    let mut end_of_flags = false;
    let mut target: Option<&EvaluatedWord> = None;

    for arg in args {
        let s = arg.literal.as_str();
        if !end_of_flags && s == "--" {
            end_of_flags = true;
            continue;
        }
        if !end_of_flags && s == "-n" {
            no_cd = true;
            continue;
        }
        if !end_of_flags && is_dir_stack_offset(s) {
            state.cwd_unknown = true;
            state.dir_stack.clear();
            return;
        }
        if target.is_none() {
            target = Some(arg);
        }
    }

    if no_cd {
        state.cwd_unknown = true;
        state.dir_stack.clear();
        return;
    }

    match target {
        Some(arg)
            if !arg.has_dynamic
                && !contains_glob_meta(&arg.literal)
                && !arg.literal.contains('{') =>
        {
            state.dir_stack.push((state.cwd.clone(), state.cwd_unknown));
            let next = PathBuf::from(&arg.literal);
            if next.is_absolute() {
                state.cwd = next;
                state.cwd_unknown = false;
            } else if !state.cwd_unknown {
                state.cwd = state.cwd.join(next);
            }
        }
        _ => {
            state.cwd_unknown = true;
            state.dir_stack.clear();
        }
    }
}

fn update_popd_state(args: &[EvaluatedWord], state: &mut EvalState<'_>) {
    for arg in args {
        let s = arg.literal.as_str();
        if arg.has_dynamic || s == "-n" || is_dir_stack_offset(s) {
            state.cwd_unknown = true;
            state.dir_stack.clear();
            return;
        }
    }
    if let Some((prev_cwd, prev_unknown)) = state.dir_stack.pop() {
        state.cwd = prev_cwd;
        state.cwd_unknown = prev_unknown;
    } else {
        state.cwd_unknown = true;
    }
}

fn is_dir_stack_offset(s: &str) -> bool {
    (s.starts_with('+') || s.starts_with('-'))
        && s.len() > 1
        && s[1..].bytes().all(|b| b.is_ascii_digit())
}

fn apply_word_path_mutation(word: &EvaluatedWord, state: &mut EvalState<'_>) {
    if word.path_mutated {
        state.path_mutated = true;
    }
}

fn evaluate_and_run_embedded(
    word: &ast::Word,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Result<(EvaluatedWord, Decision), Decision> {
    let eval_w =
        evaluate_word_with_args(&word.value, &state.positional_args, &state.options, engine)?;
    apply_word_path_mutation(&eval_w, state);
    let d = run_embedded_commands(&eval_w.embedded_commands, state, engine);
    Ok((eval_w, d))
}

fn eval_word_for_embedded(
    word: &ast::Word,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    eval_raw_word_for_embedded(&word.value, state, engine)
}

fn eval_raw_word_for_embedded(
    raw: &str,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    match evaluate_word(raw, &state.options, engine) {
        Ok(eval_w) => {
            apply_word_path_mutation(&eval_w, state);
            run_embedded_commands(&eval_w.embedded_commands, state, engine)
        }
        Err(d) => d,
    }
}

fn eval_arith_raw_word(raw: &str, state: &mut EvalState<'_>, engine: &PolicyEngine) -> Decision {
    let mut verdict = check_arithmetic_expr(raw, engine, &mut state.path_mutated);
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }
    match evaluate_word(raw, &state.options, engine) {
        Ok(eval_w) => {
            if eval_w.literal != raw {
                verdict = strictest(
                    verdict,
                    check_arithmetic_expr(&eval_w.literal, engine, &mut state.path_mutated),
                );
                if verdict.kind() == DecisionKind::Deny {
                    return verdict;
                }
            }
            apply_word_path_mutation(&eval_w, state);
            strictest(
                verdict,
                run_embedded_commands(&eval_w.embedded_commands, state, engine),
            )
        }
        Err(d) => d,
    }
}

fn check_bracket_subscript_arith(
    raw: &str,
    engine: &PolicyEngine,
    path_mutated: &mut bool,
) -> Decision {
    let Some((_, rest)) = raw.split_once('[') else {
        return Decision::allow();
    };
    let idx = rest.strip_suffix(']').unwrap_or(rest);
    check_arithmetic_expr(idx, engine, path_mutated)
}

fn run_embedded_commands(
    commands: &[String],
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();
    for cmd in commands {
        let d = eval_nested_shell(cmd, state, engine);
        verdict = strictest(verdict, d);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    verdict
}
