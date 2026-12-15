import { describe, expect, it } from "vitest";

import { CommandParser } from "./CommandParser";

const parser = new CommandParser();

describe("CommandParser", () => {
  it("parses filters and applies the default limit and lookback", () => {
    expect(
      parser.parse(
        "find process where identity=spiffe://neuromesh/agent and syscall=execve",
      ),
    ).toEqual({
      ok: true,
      query: {
        resource: "process",
        filters: [
          { field: "identity", operator: "eq", value: "spiffe://neuromesh/agent" },
          { field: "syscall", operator: "eq", value: "execve" },
        ],
        limit: 250,
        lookbackMinutes: 60,
      },
    });
  });

  it("accepts quoted values, an explicit limit and lookback, in any case", () => {
    expect(
      parser.parse(
        '  FIND   network WHERE binary="/usr/bin/curl" LIMIT 10 LOOKBACK 15m ',
      ),
    ).toEqual({
      ok: true,
      query: {
        resource: "network",
        filters: [{ field: "binary", operator: "eq", value: "/usr/bin/curl" }],
        limit: 10,
        lookbackMinutes: 15,
      },
    });
  });

  it("rejects empty input and returns the help sentinel", () => {
    expect(parser.parse("   ")).toEqual({
      ok: false,
      error: { message: "Query cannot be empty." },
    });
    expect(parser.parse("help")).toEqual({ ok: false, error: { message: "HELP" } });
  });

  it("rejects anything that is not a find query", () => {
    const result = parser.parse("select * from process");
    expect(result.ok).toBe(false);
    expect(!result.ok && result.error.message).toMatch(/^Invalid syntax/);
  });

  it("bounds limit to 1..5000 and lookback to 1..1440 minutes", () => {
    expect(parser.parse("find process limit 0").ok).toBe(false);
    expect(parser.parse("find process limit 5001").ok).toBe(false);
    expect(parser.parse("find process limit 5000").ok).toBe(true);
    expect(parser.parse("find process lookback 0m").ok).toBe(false);
    expect(parser.parse("find process lookback 1441m").ok).toBe(false);
    expect(parser.parse("find process lookback 1440m").ok).toBe(true);
  });

  it("rejects unknown fields and identities that are not SPIFFE URIs", () => {
    expect(parser.parse("find process where user=root")).toEqual({
      ok: false,
      error: { message: 'Invalid condition: "user=root". Expected field=value.' },
    });
    expect(parser.parse("find identity where identity=https://evil.example")).toEqual({
      ok: false,
      error: { message: "identity must be a SPIFFE URI (spiffe://...)." },
    });
  });
});
