// SPDX-License-Identifier: MIT
// Run: node --experimental-strip-types integrations/typescript/haris.test.mjs
import assert from "node:assert";
import { HarisClient } from "./haris.ts";

// Non-loopback refused.
assert.throws(() => new HarisClient("https://evil.example.com"), /non-loopback/);

// Unreachable daemon fails closed, guard never runs fn.
const dead = new HarisClient("http://127.0.0.1:9");
const d = await dead.check({ type: "delete", target: "x" });
assert.equal(d.verdict, "blocked");
let ran = false;
const g = await dead.guard({ type: "read" }, () => { ran = true; });
assert.equal(g.decision.verdict, "blocked");
assert.equal(ran, false);
console.log("haris.ts tests: 4/4 OK (loopback, fail-closed x2, guard)");
