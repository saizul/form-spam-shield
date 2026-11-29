import { describe, expect, it } from "vitest";
import { computeJsProof, fnv1a32 } from "../src/proof.js";

describe("proof", () => {
  it("fnv1a32 matches known vectors", () => {
    expect(fnv1a32("")).toBe("811c9dc5");
    expect(fnv1a32("a")).toBe("e40c292c");
    expect(fnv1a32("foobar")).toBe("bf9cf968");
  });
  it("computeJsProof is deterministic and token-specific", () => {
    expect(computeJsProof("abc")).toBe(computeJsProof("abc"));
    expect(computeJsProof("abc")).not.toBe(computeJsProof("abd"));
    expect(computeJsProof("abc")).toMatch(/^p1-[0-9a-f]{8}$/);
  });
});
