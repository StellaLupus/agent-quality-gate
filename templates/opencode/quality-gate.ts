/**
 * Thin offline OpenCode plugin for agent-quality-gate.
 * Invokes the repository-local `.quality-gate/run-hook.sh --client opencode --scope repo`
 * synchronously on `tool.execute.before` and fails closed by throwing an `Error`.
 *
 * Valid ESM with JSDoc types so it runs without transpilation in OpenCode, Bun, and Node.js.
 */

import { spawnSync } from "node:child_process";
import { lstatSync } from "node:fs";
import path from "node:path";

const SHIM_TIMEOUT_MS = 15_000;
const READ_ONLY_TOOLS = new Set([
  "read",
  "glob",
  "grep",
  "list",
  "webfetch",
  "websearch",
  "todoread",
]);

/**
 * Check whether `filePath` exists and is a regular file (never following symlinks).
 *
 * @param {string} filePath
 * @returns {boolean}
 */
function isRegularFile(filePath) {
  try {
    return lstatSync(filePath).isFile();
  } catch {
    return false;
  }
}

/**
 * Check whether `dirPath` exists and is a real directory (never following symlinks).
 *
 * @param {string} dirPath
 * @returns {boolean}
 */
function isNonSymlinkDir(dirPath) {
  try {
    return lstatSync(dirPath).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Check whether `entryPath` exists as any directory entry (including dangling symlinks).
 *
 * @param {string} entryPath
 * @returns {boolean}
 */
function hasEntry(entryPath) {
  try {
    lstatSync(entryPath);
    return true;
  } catch {
    return false;
  }
}

/**
 * Walk upward from `startDir` up to the repository root (`.git`) to locate
 * `.quality-gate/run-hook.sh`. Never escapes above `.git`, and if no `.git`
 * ancestor exists, checks only `startDir`.
 *
 * @param {string} startDir
 * @returns {string | null}
 */
function findLocalShim(startDir) {
  const resolvedStart = path.resolve(startDir);
  let current = resolvedStart;
  while (true) {
    if (hasEntry(path.join(current, ".git"))) {
      let cursor = resolvedStart;
      while (true) {
        const dir = path.join(cursor, ".quality-gate");
        const candidate = path.join(dir, "run-hook.sh");
        if (isNonSymlinkDir(dir) && isRegularFile(candidate)) {
          return candidate;
        }
        if (cursor === current) {
          return null;
        }
        cursor = path.dirname(cursor);
      }
    }
    const parent = path.dirname(current);
    if (parent === current) {
      const dir = path.join(resolvedStart, ".quality-gate");
      const direct = path.join(dir, "run-hook.sh");
      return isNonSymlinkDir(dir) && isRegularFile(direct) ? direct : null;
    }
    current = parent;
  }
}

/**
 * OpenCode plugin factory.
 *
 * @param {{ directory?: string, worktree?: string } | undefined} ctx
 * @returns {Promise<{ "tool.execute.before": (input: Record<string, unknown>, output: Record<string, unknown>) => Promise<void> }>}
 */
export const QualityGatePlugin = async (ctx) => {
  const rawCwd =
    (ctx && typeof ctx.directory === "string" && ctx.directory) ||
    (ctx && typeof ctx.worktree === "string" && ctx.worktree) ||
    process.cwd();
  const cwd = path.resolve(rawCwd);

  return {
    /**
     * @param {Record<string, unknown>} input
     * @param {Record<string, unknown>} output
     */
    "tool.execute.before": async (input, output) => {
      const tool =
        input && typeof input.tool === "string" ? input.tool : "";
      if (READ_ONLY_TOOLS.has(tool)) {
        return;
      }

      const shimPath = findLocalShim(cwd);
      if (!shimPath) {
        throw new Error(
          `quality-guard fail-closed: .quality-gate/run-hook.sh not found from ${cwd}`,
        );
      }

      let args;
      if (output && output.args !== undefined) {
        args = output.args;
      } else if (input && input.args !== undefined) {
        args = input.args;
      } else if (input && input.input !== undefined) {
        args = input.input;
      } else {
        args = {};
      }

      const payload = JSON.stringify({
        hook_event_name: "tool.execute.before",
        tool,
        args,
        cwd,
      });

      const res = spawnSync(
        "sh",
        [shimPath, "--client", "opencode", "--scope", "repo"],
        {
          cwd,
          input: payload,
          encoding: "utf8",
          timeout: SHIM_TIMEOUT_MS,
        },
      );

      if (res.error) {
        throw new Error(
          `quality-guard fail-closed: failed to run ${shimPath}: ${res.error.message}`,
        );
      }
      if (res.signal) {
        throw new Error(
          `quality-guard fail-closed: ${shimPath} terminated by signal ${res.signal}`,
        );
      }
      if (res.status !== 0) {
        const stderrText =
          typeof res.stderr === "string" ? res.stderr.trim() : "";
        const reason =
          stderrText ||
          `quality-guard fail-closed: ${shimPath} exited with status ${String(res.status)}`;
        throw new Error(reason);
      }
    },
  };
};

export default QualityGatePlugin;
