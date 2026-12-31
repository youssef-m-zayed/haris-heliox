/**
 * Haris ONE v6.0 — TypeScript / Node.js SDK
 *
 * Uses zero-dict Buffer FFI into the compiled Rust `haris-napi` module when installed,
 * with a clean pure-JS fallback (explicitly flagging posture mode).
 */

export interface PolicyRule {
  id?: string;
  effect: "permit" | "forbid";
  action: string;
  resource: string;
}

export interface PolicyRequest {
  id?: string;
  action: string;
  resource: string;
}

export interface PolicyDecision {
  request_id: string;
  decision: "allow" | "deny";
  matched_rule: string | null;
  backend: "rust-core" | "ts-fallback";
}

let nativeBinding: any = null;
try {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  nativeBinding = require("./haris-napi.node");
} catch {
  nativeBinding = null;
}

function matchPattern(pattern: string, value: string): boolean {
  if (pattern === "*") return true;
  if (pattern.endsWith("*")) return value.startsWith(pattern.slice(0, -1));
  return pattern === value;
}

export function getRuntimeCapabilities(): Record<string, unknown> {
  if (nativeBinding) {
    return JSON.parse(nativeBinding.runtimeCapabilitiesJson());
  }
  return {
    version: "6.0.0",
    backend: "ts-fallback",
    constant_time_ed25519: false,
    os_isolation: false,
  };
}

export function evalPolicyBatch(
  rules: PolicyRule[],
  requests: PolicyRequest[]
): PolicyDecision[] {
  if (nativeBinding) {
    const buf = Buffer.from(JSON.stringify({ rules, requests }), "utf8");
    const out: Buffer = nativeBinding.evalPolicyBatchBytes(buf);
    return JSON.parse(out.toString("utf8")).results;
  }

  return requests.map((req) => {
    let forbidHit: string | null = null;
    let permitHit: string | null = null;
    for (const rule of rules) {
      if (matchPattern(rule.action, req.action) && matchPattern(rule.resource, req.resource)) {
        if (rule.effect === "forbid") {
          forbidHit = rule.id ?? "forbid_rule";
          break;
        }
        if (rule.effect === "permit" && permitHit === null) {
          permitHit = rule.id ?? "permit_rule";
        }
      }
    }
    if (forbidHit) {
      return { request_id: req.id ?? "", decision: "deny", matched_rule: forbidHit, backend: "ts-fallback" };
    }
    if (permitHit) {
      return { request_id: req.id ?? "", decision: "allow", matched_rule: permitHit, backend: "ts-fallback" };
    }
    return { request_id: req.id ?? "", decision: "deny", matched_rule: null, backend: "ts-fallback" };
  });
}
