export const MAX_DIFF_BYTES = 256 * 1024; // 256 KiB per side
export const MAX_DIFF_LINES = 2000; // per side
export const MAX_DIFF_CELLS = 2_000_000; // linesA * linesB cap

export interface DiffRow {
  type: "equal" | "added" | "removed" | "changed";
  leftLineNo?: number;
  rightLineNo?: number;
  leftText: string;
  rightText: string;
}

export interface LineDiffResult {
  tooLarge: boolean;
  reason?: string;
  rows: DiffRow[];
}

export interface HeaderDiffItem {
  name: string;
  status: "equal" | "added" | "removed" | "changed";
  leftValue: string;
  rightValue: string;
}

export function prettyPrintIfJSON(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export function computeHeaderDiff(
  left?: Record<string, string[]>,
  right?: Record<string, string[]>
): HeaderDiffItem[] {
  const leftMap = new Map<string, { display: string; val: string }>();
  const rightMap = new Map<string, { display: string; val: string }>();

  for (const [k, vals] of Object.entries(left ?? {})) {
    leftMap.set(k.toLowerCase(), { display: k, val: vals.join(", ") });
  }
  for (const [k, vals] of Object.entries(right ?? {})) {
    rightMap.set(k.toLowerCase(), { display: k, val: vals.join(", ") });
  }

  const allKeys = Array.from(new Set([...leftMap.keys(), ...rightMap.keys()])).sort();
  return allKeys.map((lower) => {
    const l = leftMap.get(lower);
    const r = rightMap.get(lower);
    const name = r?.display ?? l?.display ?? lower;
    if (l && !r) {
      return { name, status: "removed", leftValue: l.val, rightValue: "" };
    }
    if (!l && r) {
      return { name, status: "added", leftValue: "", rightValue: r.val };
    }
    if (l && r && l.val !== r.val) {
      return { name, status: "changed", leftValue: l.val, rightValue: r.val };
    }
    return { name, status: "equal", leftValue: l?.val ?? "", rightValue: r?.val ?? "" };
  });
}

/**
 * Computes a bounded side-by-side line diff using LCS.
 * Falls back cleanly with tooLarge=true if byte size, line count, or DP cell caps are exceeded.
 */
export function computeLineDiff(leftText: string, rightText: string): LineDiffResult {
  if (leftText.length > MAX_DIFF_BYTES || rightText.length > MAX_DIFF_BYTES) {
    return {
      tooLarge: true,
      reason: `Payload exceeds ${MAX_DIFF_BYTES / 1024} KiB diff cap — showing side-by-side raw view.`,
      rows: [],
    };
  }

  const leftLines = leftText === "" ? [] : leftText.split("\n");
  const rightLines = rightText === "" ? [] : rightText.split("\n");

  if (
    leftLines.length > MAX_DIFF_LINES ||
    rightLines.length > MAX_DIFF_LINES ||
    leftLines.length * rightLines.length > MAX_DIFF_CELLS
  ) {
    return {
      tooLarge: true,
      reason: `Payload exceeds line diff cap (${MAX_DIFF_LINES} lines / ${MAX_DIFF_CELLS.toLocaleString()} comparisons) — showing side-by-side raw view.`,
      rows: [],
    };
  }

  const m = leftLines.length;
  const n = rightLines.length;
  const stride = n + 1;
  const dp = new Int32Array((m + 1) * stride);

  for (let i = m - 1; i >= 0; i--) {
    const rowOff = i * stride;
    const nextRowOff = (i + 1) * stride;
    for (let j = n - 1; j >= 0; j--) {
      if (leftLines[i] === rightLines[j]) {
        dp[rowOff + j] = dp[nextRowOff + j + 1] + 1;
      } else {
        const down = dp[nextRowOff + j];
        const right = dp[rowOff + j + 1];
        dp[rowOff + j] = down >= right ? down : right;
      }
    }
  }

  const rawOps: Array<{ kind: "equal" | "removed" | "added"; left?: number; right?: number }> = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (leftLines[i] === rightLines[j]) {
      rawOps.push({ kind: "equal", left: i, right: j });
      i++;
      j++;
    } else if (dp[(i + 1) * stride + j] >= dp[i * stride + j + 1]) {
      rawOps.push({ kind: "removed", left: i });
      i++;
    } else {
      rawOps.push({ kind: "added", right: j });
      j++;
    }
  }
  while (i < m) {
    rawOps.push({ kind: "removed", left: i++ });
  }
  while (j < n) {
    rawOps.push({ kind: "added", right: j++ });
  }

  // Pair adjacent removed + added blocks side-by-side for clean visual diffing.
  const rows: DiffRow[] = [];
  let idx = 0;
  while (idx < rawOps.length) {
    const op = rawOps[idx];
    if (op.kind === "equal") {
      rows.push({
        type: "equal",
        leftLineNo: (op.left ?? 0) + 1,
        rightLineNo: (op.right ?? 0) + 1,
        leftText: leftLines[op.left ?? 0],
        rightText: rightLines[op.right ?? 0],
      });
      idx++;
      continue;
    }

    const removed: number[] = [];
    const added: number[] = [];
    while (idx < rawOps.length && rawOps[idx].kind !== "equal") {
      if (rawOps[idx].kind === "removed") removed.push(rawOps[idx].left!);
      else added.push(rawOps[idx].right!);
      idx++;
    }

    const pairs = Math.max(removed.length, added.length);
    for (let k = 0; k < pairs; k++) {
      const lIdx = removed[k];
      const rIdx = added[k];
      if (lIdx !== undefined && rIdx !== undefined) {
        rows.push({
          type: "changed",
          leftLineNo: lIdx + 1,
          rightLineNo: rIdx + 1,
          leftText: leftLines[lIdx],
          rightText: rightLines[rIdx],
        });
      } else if (lIdx !== undefined) {
        rows.push({
          type: "removed",
          leftLineNo: lIdx + 1,
          leftText: leftLines[lIdx],
          rightText: "",
        });
      } else if (rIdx !== undefined) {
        rows.push({
          type: "added",
          rightLineNo: rIdx + 1,
          leftText: "",
          rightText: rightLines[rIdx],
        });
      }
    }
  }

  return { tooLarge: false, rows };
}
