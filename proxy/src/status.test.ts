import { describe, expect, it } from "bun:test";
import { allowLabels, badgeText, createStatusBook } from "./status.ts";

const none = { masked: 0, files: 0, lines: 0, images: 0 };

describe("badge text", () => {
  it("says what was done in words, and leaves out zeros", () => {
    expect(badgeText(none, 0)).toBe("ITHILDIN ON · nothing masked");
    expect(badgeText(none, 0, 3)).toBe("ITHILDIN ON · nothing masked · 3 req");
    // Withheld files, lines and images read as one count; the new ones once.
    expect(badgeText({ masked: 12, files: 1, lines: 3, images: 2 }, 2, 40)).toBe(
      "ITHILDIN ON · 12 masked (+2) · 6 withheld",
    );
    expect(badgeText({ ...none, files: 1 }, 1, 4)).toBe("ITHILDIN ON · 1 withheld (+1)");
    expect(badgeText({ ...none, masked: 2 }, 0, 4)).toBe("ITHILDIN ON · 2 masked");
  });

  it("flags what blocks or is unguarded, and only shaping that is off", () => {
    const trust = { untrusted: true, private: true, unguarded: 2 };
    expect(badgeText({ ...none, masked: 41 }, 6, 73, ["pii"], trust, false)).toBe(
      "ITHILDIN ON · 41 masked (+6) · \u26a0 untrusted · \u26a0 private · " +
        "\u26a0 2 unguarded tools · +pii · shaping off",
    );
    expect(badgeText({ ...none, hidden: 2 }, 0, 0, [], { untrusted: true })).toBe(
      "ITHILDIN ON · nothing masked · \u26a0 untrusted · \u26a0 2 hidden",
    );
    expect(badgeText({ ...none, masked: 1 }, 0, 1, [], { unguarded: 1 }, true)).toBe(
      "ITHILDIN ON · 1 masked · \u26a0 1 unguarded tool",
    );
  });
});

describe("allow tags", () => {
  it("names what the user typed, [allow-all] as all", () => {
    expect(allowLabels(new Set())).toEqual([]);
    expect(allowLabels(new Set(["secret"]))).toEqual(["secrets"]);
    expect(allowLabels(new Set(["protected", "pii"]))).toEqual(["pii", "protected"]);
    expect(allowLabels(new Set(["all", "secret", "pii"]))).toEqual(["all"]);
    expect(allowLabels(new Set(["all", "secret", "pii", "protected"]))).toEqual(["all"]);
  });

  it("go last in the badge", () => {
    expect(badgeText(none, 0, 2, ["pii", "protected"])).toBe(
      "ITHILDIN ON · nothing masked · 2 req · +pii +protected",
    );
  });

  it("follow the latest prompt: a prompt without one clears it", () => {
    const book = createStatusBook();
    book.record("s", "anthropic", none, 1, new Set(["protected"]));
    expect(book.lookup("s", undefined)?.badge).toBe(
      "ITHILDIN ON · nothing masked · 1 req · +protected",
    );
    book.record("s", "anthropic", none, 2);
    expect(book.lookup("s", undefined)?.allowed).toEqual([]);
  });
});

describe("status book", () => {
  it("falls back to the route's latest conversation only when no session is named", () => {
    const book = createStatusBook();
    book.record(undefined, "anthropic", { ...none, masked: 1 }, 1);
    expect(book.lookup(undefined, "anthropic")?.badge).toBe("ITHILDIN ON · 1 masked (+1)");
    expect(book.lookup(undefined, "opencode-go")).toBeUndefined();
  });

  // A new Pi session showed the previous conversation's badge, its
  // ⚠ private and +send included, before sending anything itself.
  it("gives a session it has not seen no status, not another session's", () => {
    const book = createStatusBook();
    book.record("old", "anthropic", { ...none, masked: 27 }, 1, new Set(["send:session"]), {
      untrusted: true,
      private: true,
    });
    expect(book.lookup("old", "anthropic")?.private).toBe(true);
    expect(book.lookup("new", "anthropic")).toBeUndefined();
  });

  it("does not count a shrunken conversation as negative", () => {
    const book = createStatusBook();
    book.record("s", "anthropic", { ...none, masked: 5 }, 1);
    book.record("s", "anthropic", { ...none, masked: 1 }, 2);
    expect(book.lookup("s", undefined)?.turn).toBe(0);
  });

  // A sub agent's request replaced the conversation's counts, and the next one
  // of its own then showed all of them as new.
  it("keeps sub agents beside the conversation's own counts, each value once", () => {
    const book = createStatusBook();
    const send = (standIns: string[], prompts: number, agent?: string, more = {}, trust = {}) => {
      const counts = { ...none, masked: standIns.length, ...more };
      const from = { standIns, agent };
      book.record("s", "anthropic", counts, prompts, new Set(), trust, undefined, from);
      return book.lookup("s", undefined)!.badge;
    };
    send(["a", "b"], 1);
    expect(send(["a", "b", "c"], 2)).toBe("ITHILDIN ON · 3 masked (+1)");
    expect(send(["a"], 1, "x")).toBe("ITHILDIN ON · 3 masked (+1) · 1 sub agent");
    expect(send(["a", "d"], 1, "x")).toBe(
      "ITHILDIN ON · 3 masked (+1) · 1 sub agent: 1 more masked",
    );
    expect(send(["d", "e"], 1, "y", { files: 1, hidden: 1 }, { untrusted: true })).toBe(
      "ITHILDIN ON · 3 masked (+1) · 2 sub agents: 2 more masked, 1 withheld · " +
        "\u26a0 untrusted · \u26a0 1 hidden",
    );
    // The report brings a value into the conversation, and it is no longer more.
    expect(send(["a", "b", "c", "d"], 2, undefined, {}, { untrusted: true })).toBe(
      "ITHILDIN ON · 4 masked (+2) · 2 sub agents: 1 more masked, 1 withheld · " +
        "\u26a0 untrusted · \u26a0 1 hidden",
    );
    expect(send(["a", "b", "c", "d"], 3)).toBe("ITHILDIN ON · 4 masked");
  });

  it("shows a sub agent also when the proxy has not seen its conversation yet", () => {
    const book = createStatusBook();
    const from = { standIns: ["a"], agent: "x" };
    book.record("s", "anthropic", { ...none, masked: 1 }, 1, new Set(), {}, undefined, from);
    expect(book.lookup("s", undefined)?.badge).toBe(
      "ITHILDIN ON · nothing masked · 1 req · 1 sub agent: 1 more masked",
    );
    book.record("s", "anthropic", { ...none, masked: 2 }, 1);
    expect(book.lookup("s", undefined)?.badge).toBe("ITHILDIN ON · 2 masked (+2)");
  });

  it("counts requests per conversation, so a quiet session still ticks", () => {
    const book = createStatusBook();
    for (let i = 0; i < 3; i++) book.record("a", "anthropic", none, 1);
    book.record("b", "anthropic", none, 1);
    expect(book.lookup("a", undefined)?.badge).toBe("ITHILDIN ON · nothing masked · 3 req");
    expect(book.lookup("b", undefined)?.requests).toBe(1);
  });
});
