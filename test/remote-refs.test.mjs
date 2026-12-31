import { describe, expect, it } from "vitest";
import { MUTANTS, analyze, assertReadOnly, burst, runCases } from "../collector/remote-refs.mjs";

describe("remote-refs", () => {
  it("passes every case with the real comparison", () => expect(runCases()).toEqual([]));
  for (const [name, m] of Object.entries(MUTANTS)) {
    it(`catches the mutant: ${name}`, () => expect(runCases(m).length).toBeGreaterThan(0));
  }
  it("only ever issues GETs on listed paths", () => {
    expect(assertReadOnly("repos/o/r")).toEqual(["api", "--method", "GET", "repos/o/r"]);
    for (const p of ["graphql", "repos/o/r/pulls/1/merge", "repos/o/r/git/refs/heads/x", "repos/o/r --method DELETE"]) {
      expect(() => assertReadOnly(p)).toThrow(/refused/);
    }
  });
  it("counts the busiest window", () => {
    const at = (m) => ({ timestamp: new Date(Date.UTC(2026, 0, 1, 0, m)).toISOString() });
    expect(burst([at(0), at(10), at(12), at(14)]).count).toBe(3);
  });
  it("carries a failed lookup through as INCONCLUSIVE, never as clean", () => {
    const r = analyze({ actor: "x", repos: ["o/r"], failed: [], events: [{ repo: "o/r", timestamp: "2026-01-01T00:00:00Z", type: "force_push", error: "404" }] });
    expect(r.items[0].verdict).toBe("INCONCLUSIVE");
  });
});
