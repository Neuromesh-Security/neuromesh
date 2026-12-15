import { describe, expect, it } from "vitest";

import {
  sanitizeIdentifier,
  sanitizeSpiffeId,
  sanitizeTelemetryString,
} from "./sanitize";

const DANGEROUS = /[<>"'`\\]/;

const HOSTILE_INPUTS = [
  '<script>alert("x")</script>',
  '<img src=x onerror="alert(1)">',
  "javascript:alert(document.cookie)",
  "onload=alert(1)",
  "a\"b'c`d\\e<f>g",
  "<<script>script>alert(1)<</script>/script>",
  'spiffe://td/ns/a"><svg onload=alert(1)>',
];

describe("sanitizeTelemetryString", () => {
  it("returns an empty string for non-string input", () => {
    for (const value of [undefined, null, 42, true, {}, ["x"]]) {
      expect(sanitizeTelemetryString(value)).toBe("");
    }
  });

  it("strips tags, script URIs, inline handlers and quote or angle characters", () => {
    expect(sanitizeTelemetryString('<img src=x onerror="alert(1)">bash')).toBe("bash");
    expect(sanitizeTelemetryString("javascript:alert(1)")).toBe("alert(1)");
    expect(sanitizeTelemetryString("onclick=alert(1)")).toBe("alert(1)");
    expect(sanitizeTelemetryString("a\"b'c`d\\e<f>g")).toBe("abcdeg");
  });

  it("never returns a quote, angle bracket, backtick or backslash", () => {
    for (const input of HOSTILE_INPUTS) {
      expect(sanitizeTelemetryString(input)).not.toMatch(DANGEROUS);
    }
  });

  it("trims and caps the length", () => {
    expect(sanitizeTelemetryString("  execve  ")).toBe("execve");
    expect(sanitizeTelemetryString("x".repeat(300))).toHaveLength(256);
    expect(sanitizeTelemetryString("x".repeat(300), 10)).toHaveLength(10);
  });
});

describe("sanitizeSpiffeId", () => {
  it("keeps a SPIFFE ID", () => {
    const id = "spiffe://neuromesh.security/ns/default/sa/agent";
    expect(sanitizeSpiffeId(id)).toBe(id);
  });

  it("rejects anything that is not a spiffe:// URI", () => {
    for (const value of ["https://neuromesh.security", "", 7, null]) {
      expect(sanitizeSpiffeId(value)).toBeNull();
    }
  });

  it("never returns dangerous characters", () => {
    for (const input of HOSTILE_INPUTS) {
      const out = sanitizeSpiffeId(input);
      if (out !== null) {
        expect(out).not.toMatch(DANGEROUS);
      }
    }
  });
});

describe("sanitizeIdentifier", () => {
  it("keeps identifiers made of the allowed characters", () => {
    expect(sanitizeIdentifier("evt-123:abc/def.ghi_1")).toBe("evt-123:abc/def.ghi_1");
  });

  it("rejects empty values and values with other characters", () => {
    for (const value of ["", "bad id", "<x>", "a;b", "a$b", undefined]) {
      expect(sanitizeIdentifier(value)).toBeNull();
    }
  });

  it("caps the length before validating", () => {
    expect(sanitizeIdentifier("a".repeat(200))).toBe("a".repeat(128));
  });
});
