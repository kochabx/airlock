// Line diffs for tool descriptors and Dry-Run output.

export type DiffOp = " " | "+" | "-";
export type DiffLine = [DiffOp, string];

// maxDiffCells bounds the LCS table (n × m). Larger inputs would block the
// main thread for seconds, so they fall back to a block summary.
export const maxDiffCells = 4_000_000;

// diffLines is a longest-common-subsequence line diff. Past maxDiffCells it
// trims the common prefix and suffix and reports the middle as one removed
// block and one added block.
export function diffLines(a: string[], b: string[]): DiffLine[] {
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start++;
  let endA = a.length;
  let endB = b.length;
  while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) {
    endA--;
    endB--;
  }
  const head: DiffLine[] = a.slice(0, start).map((l) => [" ", l]);
  const tail: DiffLine[] = a.slice(endA).map((l) => [" ", l]);
  const x = a.slice(start, endA);
  const y = b.slice(start, endB);
  if (x.length * y.length > maxDiffCells) {
    return [...head, ...x.map((l): DiffLine => ["-", l]), ...y.map((l): DiffLine => ["+", l]), ...tail];
  }
  const n = x.length;
  const m = y.length;
  const dp = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      dp[i][j] = x[i] === y[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }
  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (x[i] === y[j]) {
      out.push([" ", x[i]]);
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) out.push(["-", x[i++]]);
    else out.push(["+", y[j++]]);
  }
  while (i < n) out.push(["-", x[i++]]);
  while (j < m) out.push(["+", y[j++]]);
  return [...head, ...out, ...tail];
}

// maxRenderedLines caps what a diff view puts in the DOM.
export const maxRenderedLines = 2000;

// summarize keeps changed lines with up to context unchanged lines around
// them and replaces longer unchanged runs with a marker, then caps the
// result at maxRenderedLines.
export function summarize(lines: DiffLine[], context = 3): (DiffLine | { skipped: number })[] {
  const keep = new Uint8Array(lines.length);
  lines.forEach(([op], i) => {
    if (op === " ") return;
    for (let k = Math.max(0, i - context); k <= Math.min(lines.length - 1, i + context); k++) keep[k] = 1;
  });
  const anyChange = keep.some((v) => v === 1);
  const out: (DiffLine | { skipped: number })[] = [];
  let skipped = 0;
  lines.forEach((line, i) => {
    if (!anyChange || keep[i]) {
      if (skipped) out.push({ skipped });
      skipped = 0;
      out.push(line);
    } else skipped++;
  });
  if (skipped) out.push({ skipped });
  if (out.length > maxRenderedLines) {
    const rest = out.length - maxRenderedLines;
    return [...out.slice(0, maxRenderedLines), { skipped: rest }];
  }
  return out;
}

// pretty renders a descriptor without its fingerprint, keys sorted, so two
// versions line up.
export function pretty(d: Record<string, unknown> | undefined): string[] {
  const sort = (v: unknown): unknown =>
    Array.isArray(v)
      ? v.map(sort)
      : v && typeof v === "object"
        ? Object.fromEntries(
            Object.keys(v as object)
              .sort()
              .map((k) => [k, sort((v as Record<string, unknown>)[k])]),
          )
        : v;
  const rest = { ...(d ?? {}) };
  delete rest.sha256;
  return JSON.stringify(sort(rest), null, 2).split("\n");
}

// dryRunClass styles one line of unified diff output.
export function dryRunClass(line: string): string {
  if (/^\+(?!\+\+)/.test(line)) return "add";
  if (/^-(?!--)/.test(line)) return "del";
  if (/^(@@|\+\+\+|---)/.test(line)) return "hunk";
  return "";
}
