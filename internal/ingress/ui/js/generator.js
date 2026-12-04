import { $, list } from "./core.js";

// YAML generator: local only.
export function yamlScalar(value) {
  const s = String(value);
  if (s === "" || /^[\s]|[\s]$|[:#{}\[\],&*!|>'"%@`]|^(true|false|null|yes|no|on|off|~)$/i.test(s) || !isNaN(Number(s))) {
    return JSON.stringify(s);
  }
  return s;
}

export function yamlList(values) {
  return "[" + values.map(yamlScalar).join(", ") + "]";
}

export function lockValue(raw) {
  if (/^-?\d+(\.\d+)?$/.test(raw)) return raw;
  if (raw === "true" || raw === "false") return raw;
  return yamlScalar(raw);
}

export function generate() {
  const name = $("gen-up-name").value.trim() || "upstream";
  const transport = $("gen-up-transport").value;
  const target = $("gen-up-target").value.trim();
  const lines = ["upstreams:", "  " + yamlScalar(name) + ":", "    transport: " + transport];
  if (transport === "http") {
    lines.push("    endpoint: " + yamlScalar(target));
    const timeout = $("gen-up-timeout").value.trim();
    if (timeout) lines.push("    timeoutSeconds: " + Number(timeout));
  } else {
    lines.push("    command: " + yamlScalar(target));
  }
  const secret = $("gen-up-secret").value.trim();
  if (secret) lines.push("    secretRef: " + yamlScalar(secret));
  $("gen-upstreams").textContent = lines.join("\n") + "\n";

  const rule = ["rules:", "  - name: " + yamlScalar($("gen-rule-name").value.trim() || name + "-rule")];
  const prefix = $("gen-rule-prefix").value.trim();
  if (prefix) rule.push("    prefix: " + yamlScalar(prefix));
  rule.push("    upstream: " + yamlScalar(name));
  rule.push("    match: " + yamlList(list($("gen-rule-match").value)));
  rule.push("    access: " + $("gen-rule-access").value);
  rule.push("    scope: " + $("gen-rule-scope").value);
  const locks = list($("gen-rule-locks").value).map((pair) => pair.split("=")).filter((kv) => kv.length === 2 && kv[0].trim());
  if (locks.length) {
    rule.push("    paramLockMode: " + $("gen-rule-lockmode").value);
    rule.push("    paramLocks:");
    for (const [k, v] of locks) rule.push("      " + yamlScalar(k.trim()) + ": " + lockValue(v.trim()));
  }
  const roles = list($("gen-rule-roles").value);
  if (roles.length) rule.push("    roles: " + yamlList(roles));
  if ($("gen-rule-access").value === "write") rule.push("    approval: true");
  $("gen-exports").textContent = rule.join("\n") + "\n";
}

export function download(id, filename) {
  const blob = new Blob([$(id).textContent], { type: "application/yaml" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
