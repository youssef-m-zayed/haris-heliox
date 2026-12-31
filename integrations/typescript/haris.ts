// SPDX-License-Identifier: MIT
/**
 * Haris ONE TypeScript client — zero dependencies, Node 18+ / browsers.
 * v6 audit pillar 2 (hybrid core): TS surface over the local daemon.
 * Fail-closed: any network/parse error returns verdict "blocked".
 * Loopback only: refuses non-loopback daemon URLs, like the Python CLI.
 */
export type Verdict = "allowed" | "needs_approval" | "blocked";

export interface HarisAction {
  type: string;
  text?: string;
  command?: string;
  target?: string;
  url?: string;
  [key: string]: unknown;
}

export interface HarisDecision {
  verdict: Verdict;
  risk?: number;
  reasons?: string[];
  intent?: string;
  approval_token?: string;
  pack?: { pack: string | null; effect: string; matched: string[] };
  [key: string]: unknown;
}

const LOOPBACK = new Set(["127.0.0.1", "localhost", "::1"]);

export class HarisClient {
  readonly #base: string;
  readonly #actor: string;

  constructor(baseUrl = "http://127.0.0.1:8765", actor = "ts_agent") {
    const u = new URL(baseUrl);
    if (!LOOPBACK.has(u.hostname)) {
      throw new Error(`Refusing non-loopback Haris daemon URL: ${baseUrl}`);
    }
    this.#base = baseUrl.replace(/\/$/, "");
    this.#actor = actor;
  }

  /** Ask Haris before your agent acts. Never throws: errors block. */
  async check(action: HarisAction): Promise<HarisDecision> {
    try {
      const res = await fetch(`${this.#base}/api/action`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Haris-Actor": this.#actor,
        },
        body: JSON.stringify(action),
      });
      const body = (await res.json()) as HarisDecision;
      if (!body || typeof body.verdict !== "string") {
        return { verdict: "blocked", reasons: ["daemon_malformed_response_fail_closed"] };
      }
      return body;
    } catch (err) {
      return { verdict: "blocked", reasons: [`daemon_unreachable_fail_closed:${String(err)}`] };
    }
  }

  /** Run `fn` only if Haris allows; needs_approval/blocked never run it. */
  async guard<T>(action: HarisAction, fn: () => Promise<T> | T):
    Promise<{ decision: HarisDecision; result?: T }> {
    const decision = await this.check(action);
    if (decision.verdict !== "allowed") return { decision };
    return { decision, result: await fn() };
  }
}
