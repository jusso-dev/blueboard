/**
 * This oracle owns `@mention` trigger detection, participant scoring and
 * ranking, mention insertion, mention parsing, and toolbar `@` insertion in
 * `src/lib/mentions.ts`.
 *
 * ```ts
 * detectTrigger("@analyst", 0)                                     // → null (caret is before '@')
 * detectTrigger("ask @en", 7)                                      // → { start: 4, query: "en" }
 * insertMention("ask @en please", { start: 4, query: "en" }, 7, "enrichment-agent")
 *                                                                  // → { text: "ask @enrichment-agent please", caret: 22 }
 * parseMentions(result.text)                                       // → includes "enrichment-agent"
 * rankParticipants(people, "an", now)                              // → active/best matches first; no system or disabled
 * ```
 *
 * Why does pressing Home at the start of `"@analyst"` pop open the mention
 * menu? JavaScript's `String.prototype.lastIndexOf("@", caret - 1)` clamps a
 * negative index (`-1`) to `0`, matching the leading `"@"` at index `0` and
 * producing an empty slice `text.slice(1, 0)` even though the caret sits before
 * the `"@"`.
 *
 * Three moving parts govern the contract: the **trigger scan** (finding an
 * active `@query` ending at `caret` outside inline/fenced code and valid
 * preceding boundaries), the **ranking order** (filtering system/disabled
 * principals and ordering by match quality, 5-minute activity, recency, and
 * display name), and the **insertion/parse round-trip** (replacing the open
 * token with `@handle ` so `parseMentions` extracts `handle`).
 *
 * Five laws govern this contract:
 * 1. **Trigger boundary & code-block suppression (`detectTrigger`):** For every
 *    string `text` and integer `caret`, `detectTrigger(text, caret)` returns
 *    `null` when `caret <= 0`, `caret > text.length`, no valid `@query`
 *    (`/^[\w.-]{0,40}$/`) ends at `caret`, `@` is preceded by a character
 *    outside `[\s([{]`, or `@` lies inside an unclosed inline backtick span on
 *    the same line or an unclosed column-0 ` ``` ` code fence; otherwise it
 *    returns `{ start, query }` where `text[start] === "@"` and
 *    `text.slice(start + 1, caret) === query` (`mentions.ts:14-39`,
 *    `mentions.test.ts:17-43`).
 * 2. **Match scoring, activity & ranking (`matchScore`, `isActive`,
 *    `rankParticipants`):** For every participant list, query, and timestamp
 *    `now`, `rankParticipants` excludes `kind === "system"`,
 *    `enabled === false`, and non-matching participants, and orders the rest by
 *    ascending `matchScore` (0 handle prefix < 1 name/word prefix < 2
 *    substring, case-insensitive, empty query = 0), then active
 *    (`last_seen_at` finite and `now - t <= ACTIVE_MS`) before inactive, then
 *    most recent `last_seen_at`, then `display_name` (`mentions.ts:22, 41-82`,
 *    `mentions.test.ts:45-84, 101-105`).
 * 3. **Insertion & parse round-trip (`insertMention`, `parseMentions`):** For
 *    every text, valid trigger `{ start, query }` at `caret` outside code
 *    blocks, and valid lowercase handle (`[a-z0-9][a-z0-9-]{0,40}`),
 *    `insertMention` replaces `[start, caret)` with `@handle` plus one trailing
 *    space (reusing an existing space at `caret`), sets `caret` right after
 *    that space, preserves surrounding text, and yields text whose
 *    `parseMentions` includes `handle`; `parseMentions` extracts unique
 *    lowercase handles in first-appearance order while blocking `.@handle` and
 *    email-like `a@b` (`mentions.ts:84-98`, `mentions.test.ts:86-98, 106-108`;
 *    Decision by Justin Middler (GitHub jusso-dev), 2026-12-05: `parseMentions`
 *    blocks `.` immediately before `@` to match `markdown.tsx`).
 * 4. **Toolbar `@` insertion (`atInsertion`):** For every text and valid
 *    `0 <= caret <= text.length` outside unclosed code spans, inserting
 *    `atInsertion(text, caret)` at `caret` yields a text and caret where
 *    `detectTrigger` immediately opens `{ start: nextCaret - 1, query: "" }`
 *    (`mentions.ts:100-103`, `mentions.test.ts:109-113`).
 * 5. **No throws on valid inputs:** For every string, integer caret (including
 *    negative and past-end), participant list (including null/invalid
 *    timestamps), and handle, none of the functions in `mentions.ts` throw
 *    (`mentions.ts:24-103`).
 *
 * The pure reference model re-implements trigger scanning, participant scoring
 * and ranking, mention insertion, and mention parsing without importing
 * production logic. The driver executes each exported function inside
 * `try/catch` and records its return values, round-trip outputs, and any throw.
 *
 * Limits: Ties between participants with identical match score, activity,
 * timestamp, and `display_name` are accepted in any relative order. Indented
 * code fences (leading spaces before ` ``` `) are not treated as fenced blocks.
 */

import fc from "fast-check";
import {
  differs,
  oracleProperty,
  pass,
  violation,
  type Observation,
  type Verdict,
} from "@tanstack/oracles";
import {
  ACTIVE_MS,
  atInsertion,
  detectTrigger,
  insertMention,
  isActive,
  matchScore,
  parseMentions,
  rankParticipants,
  type Participant,
  type Trigger,
} from "../lib/mentions";

// ── Grammar ──────────────────────────────────────────────────────────────────

const NOW_MS = Date.parse("2026-12-05T10:00:00Z");

type ParticipantSpec = {
  handle: string;
  display_name: string;
  kind: "agent" | "human" | "system";
  /** Offset in ms before NOW_MS, or null (no last_seen_at), or "invalid". */
  seenOffset: number | null | "invalid";
  enabled: boolean | undefined;
};

type MentionsHistory = {
  text: string;
  caret: number;
  insertHandle: string;
  atText: string;
  atCaret: number;
  parseBody: string;
  participants: ReadonlyArray<ParticipantSpec>;
  query: string;
};

const TEXT_SAMPLES = [
  "@",
  "@analyst",
  "@a hello",
  "ask @en please",
  "ask @en\nplease",
  "(@en)",
  "[@en]",
  "{@en}",
  "line\n@an",
  "j.doe@contoso",
  "a@b",
  "hi)@an",
  "@ana lyst",
  "hi @an there",
  "run `whoami @lo",
  "`x` then @lo",
  "`a` `b @lo",
  "`unclosed\n@an",
  "hi\n@\n",
  "```\nssh @host",
  "```ts\n@host",
  "```\nx\n```\n@an",
  "@" + "a".repeat(40),
  "@" + "a".repeat(41),
  "@a.b_1-2",
  "hello world",
  "",
] as const;

const PARSE_SAMPLES = [
  "@analyst",
  "hi @analyst and j.doe@contoso.com, cc @enrichment-agent",
  "done.@analyst",
  "@a @b @a",
  "@a@b",
  "(@a) [@b] {@c}",
  "@Analyst @-bad word@analyst",
  "@" + "a".repeat(41),
  "@" + "a".repeat(42),
  "",
] as const;

const AT_TEXT_SAMPLES = [
  "",
  "hi",
  "hi ",
  "hi\n",
  "(",
  "[",
  "{",
  "hi there",
  "(hi",
  "`code`",
  "foo.",
] as const;

const participantSpecArb: fc.Arbitrary<ParticipantSpec> = fc.record({
  handle: fc.constantFrom(
    "analyst",
    "analyst2",
    "enrichment-agent",
    "my-agent",
    "observer-bot",
    "board",
    "gone",
    "x-foo",
    "sec_ops",
  ),
  display_name: fc.constantFrom(
    "SOC Analyst (dev)",
    "Second Analyst (dev)",
    "Enrichment Agent",
    "My Agent (template)",
    "Observer Bot",
    "Blueboard",
    "Gone Agent",
    "Alpha One",
    "Alpha Two",
  ),
  kind: fc.constantFrom<"agent" | "human" | "system">("agent", "human", "system"),
  seenOffset: fc.constantFrom<number | null | "invalid">(
    60_000,
    120_000,
    300_000,
    300_001,
    3_600_000,
    -60_000,
    null,
    "invalid",
  ),
  enabled: fc.constantFrom<boolean | undefined>(true, false, undefined),
});

const historyArb: fc.Arbitrary<MentionsHistory> = fc.record({
  text: fc.constantFrom<string>(...TEXT_SAMPLES),
  caret: fc.integer({ min: -2, max: 45 }),
  insertHandle: fc.constantFrom("analyst", "enrichment-agent", "my-agent", "a1"),
  atText: fc.constantFrom<string>(...AT_TEXT_SAMPLES),
  atCaret: fc.integer({ min: 0, max: 12 }),
  parseBody: fc.constantFrom<string>(...PARSE_SAMPLES),
  participants: fc.array(participantSpecArb, { minLength: 1, maxLength: 7 }),
  query: fc.constantFrom("", "an", "AN", "agent", "soc", "soc a", "rich", "foo", "ops", "zzz", "dev"),
});

function toParticipant(s: ParticipantSpec): Participant {
  const last_seen_at =
    s.seenOffset === null
      ? null
      : s.seenOffset === "invalid"
        ? "not-a-date"
        : new Date(NOW_MS - s.seenOffset).toISOString();
  return s.enabled === undefined
    ? { handle: s.handle, display_name: s.display_name, kind: s.kind, last_seen_at }
    : { handle: s.handle, display_name: s.display_name, kind: s.kind, last_seen_at, enabled: s.enabled };
}

// ── Independent reference model ──────────────────────────────────────────────

const REF_ACTIVE_MS = 5 * 60 * 1000;

function refDetectTrigger(text: string, caret: number): Trigger | null {
  if (caret <= 0 || caret > text.length) return null;
  // Walk backwards from caret - 1 to find the nearest '@' inside the token.
  let at = -1;
  for (let i = caret - 1; i >= 0; i--) {
    const ch = text[i]!;
    if (ch === "@") {
      at = i;
      break;
    }
    if (!/[\w.-]/.test(ch)) return null;
  }
  if (at < 0) return null;
  const query = text.slice(at + 1, caret);
  if (query.length > 40) return null;
  if (at > 0) {
    const prev = text[at - 1]!;
    if (prev !== " " && prev !== "\t" && prev !== "\n" && prev !== "\r" && prev !== "(" && prev !== "[" && prev !== "{") {
      return null;
    }
  }
  // Check inline backticks on the current line before `at`.
  const linesBefore = text.slice(0, at).split("\n");
  const curLinePrefix = linesBefore[linesBefore.length - 1]!;
  let backticks = 0;
  for (const ch of curLinePrefix) if (ch === "`") backticks++;
  if (backticks % 2 === 1) return null;
  // Check column-0 ``` fences on strictly earlier lines.
  let fenceCount = 0;
  for (let i = 0; i < linesBefore.length - 1; i++) {
    if (linesBefore[i]!.startsWith("```")) fenceCount++;
  }
  if (fenceCount % 2 === 1) return null;
  return { start: at, query };
}

function refIsActive(p: Participant, now: number): boolean {
  if (!p.last_seen_at) return false;
  const parsed = Date.parse(p.last_seen_at);
  return Number.isFinite(parsed) && now - parsed <= REF_ACTIVE_MS;
}

function refMatchScore(p: Pick<Participant, "handle" | "display_name">, query: string): number | null {
  const q = query.toLowerCase();
  if (q.length === 0) return 0;
  const h = p.handle.toLowerCase();
  const n = p.display_name.toLowerCase();
  if (h.startsWith(q)) return 0;
  if (n.startsWith(q)) return 1;
  const nameWords = n.split(/[\s()\-_.]+/).filter((w) => w.length > 0);
  const handleWords = h.split(/[-_.]/).filter((w) => w.length > 0);
  if (nameWords.some((w) => w.startsWith(q)) || handleWords.some((w) => w.startsWith(q))) return 1;
  if (h.includes(q) || n.includes(q)) return 2;
  return null;
}

type RankKey = { score: number; active: boolean; seen: number; name: string };

function rankKeyFor(p: Participant, query: string, now: number): RankKey {
  const score = refMatchScore(p, query)!;
  const active = refIsActive(p, now);
  const t = p.last_seen_at ? Date.parse(p.last_seen_at) : NaN;
  const seen = Number.isFinite(t) ? t : -Infinity;
  return { score, active, seen, name: p.display_name };
}

function compareRankKeys(a: RankKey, b: RankKey): number {
  if (a.score !== b.score) return a.score - b.score;
  if (a.active !== b.active) return a.active ? -1 : 1;
  if (a.seen !== b.seen) return b.seen - a.seen;
  return a.name.localeCompare(b.name);
}

function refInsertMention(text: string, trigger: Trigger, caret: number, handle: string): { text: string; caret: number } {
  const before = text.slice(0, trigger.start);
  const after = text.slice(caret);
  const token = `@${handle}`;
  const needsSpace = !after.startsWith(" ");
  const nextText = before + token + (needsSpace ? " " : "") + after;
  return { text: nextText, caret: trigger.start + token.length + 1 };
}

function refParseMentions(body: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (let i = 0; i < body.length; i++) {
    if (body[i] !== "@") continue;
    if (i > 0 && /[\w@.]/.test(body[i - 1]!)) continue;
    const rest = body.slice(i + 1);
    const m = /^([a-z0-9][a-z0-9-]{0,40})/.exec(rest);
    if (!m) continue;
    const handle = m[1]!;
    if (!seen.has(handle)) {
      seen.add(handle);
      out.push(handle);
    }
  }
  return out;
}

function refAtInsertion(text: string, caret: number): string {
  if (caret <= 0) return "@";
  const prev = text[caret - 1];
  if (prev === undefined || /[\s([{]/.test(prev)) return "@";
  return " @";
}

type ModelExpected = {
  trigger: Trigger | null;
  insertResult: { text: string; caret: number } | null;
  parsedMentions: string[];
  atIns: string;
  atTriggerAfter: Trigger | null;
  scores: ReadonlyArray<number | null>;
  actives: ReadonlyArray<boolean>;
  eligibleHandlesSorted: ReadonlyArray<string>;
  eligibleParticipants: ReadonlyArray<Participant>;
  activeMs: number;
  reachedStates: Set<string>;
};

function runModel(h: MentionsHistory): ModelExpected {
  const trigger = refDetectTrigger(h.text, h.caret);
  const insertResult = trigger ? refInsertMention(h.text, trigger, h.caret, h.insertHandle) : null;
  const parsedMentions = refParseMentions(h.parseBody);
  const clampedAtCaret = Math.min(h.atCaret, h.atText.length);
  const atIns = refAtInsertion(h.atText, clampedAtCaret);
  const atNextText = h.atText.slice(0, clampedAtCaret) + atIns + h.atText.slice(clampedAtCaret);
  const atNextCaret = clampedAtCaret + atIns.length;
  const atTriggerAfter = refDetectTrigger(atNextText, atNextCaret);

  const people = h.participants.map(toParticipant);
  const scores = people.map((p) => refMatchScore(p, h.query));
  const actives = people.map((p) => refIsActive(p, NOW_MS));
  const eligible = people.filter((p, i) => p.kind !== "system" && p.enabled !== false && scores[i] !== null);
  const eligibleHandlesSorted = eligible.map((p) => p.handle).sort();

  const reachedStates = new Set<string>();
  for (let i = 0; i < eligible.length; i++) {
    for (let j = i + 1; j < eligible.length; j++) {
      const ki = rankKeyFor(eligible[i]!, h.query, NOW_MS);
      const kj = rankKeyFor(eligible[j]!, h.query, NOW_MS);
      if (ki.score === kj.score && ki.active === kj.active && ki.seen === kj.seen && ki.name !== kj.name) {
        reachedStates.add("rank_tiebreak_by_display_name");
      }
    }
  }
  if (h.caret === 0 && h.text.startsWith("@")) reachedStates.add("caret_zero_before_at");
  if (h.caret < 0 || h.caret > h.text.length) reachedStates.add("caret_out_of_bounds");
  if (trigger !== null) reachedStates.add("trigger_opened");
  if (trigger === null && h.text.includes("@") && h.caret > 0 && h.caret <= h.text.length) {
    const before = h.text.slice(0, h.caret);
    if (before.includes("```")) reachedStates.add("suppressed_in_fenced_code");
    else if (before.includes("`")) reachedStates.add("suppressed_in_inline_code");
    else reachedStates.add("trigger_rejected_boundary");
  }
  if (insertResult) {
    if (h.text.slice(h.caret).startsWith(" ")) reachedStates.add("insert_reuses_trailing_space");
    else reachedStates.add("insert_adds_trailing_space");
  }
  if (h.parseBody.includes(".@")) reachedStates.add("parse_blocks_dot_at");
  if (parsedMentions.length > 0) reachedStates.add("parse_extracts_handles");
  if (atIns === " @") reachedStates.add("at_inserts_leading_space");
  else reachedStates.add("at_inserts_bare");

  for (let i = 0; i < people.length; i++) {
    const p = people[i]!;
    if (p.kind === "system") reachedStates.add("excludes_system");
    if (p.enabled === false) reachedStates.add("excludes_disabled");
    const s = scores[i];
    if (s === 0 && h.query.length > 0) reachedStates.add("score_handle_prefix");
    if (s === 1) reachedStates.add("score_word_prefix");
    if (s === 2) reachedStates.add("score_substring");
    if (s === null) reachedStates.add("score_no_match");
    if (h.participants[i]!.seenOffset === 300_000) reachedStates.add("active_exact_boundary");
    if (h.participants[i]!.seenOffset === 300_001) reachedStates.add("inactive_just_past_boundary");
    if (h.participants[i]!.seenOffset === "invalid") reachedStates.add("invalid_timestamp");
  }

  return {
    trigger,
    insertResult,
    parsedMentions,
    atIns,
    atTriggerAfter,
    scores,
    actives,
    eligibleHandlesSorted,
    eligibleParticipants: eligible,
    activeMs: REF_ACTIVE_MS,
    reachedStates,
  };
}

// ── Driver against real mentions.ts ──────────────────────────────────────────

type DriverObs = {
  activeMs: unknown;
  trigger: unknown;
  insertResult: unknown;
  insertParsedContainsHandle: boolean | null;
  parsedMentions: unknown;
  atIns: unknown;
  atTriggerAfter: unknown;
  scores: unknown;
  actives: unknown;
  ranked: unknown;
  threw: string | null;
};

function safeCall<T>(fn: () => T, errors: string[]): T | undefined {
  try {
    return fn();
  } catch (err) {
    errors.push(err instanceof Error ? err.message : String(err));
    return undefined;
  }
}

function runDriver(h: MentionsHistory, observe: (checkpoint: string, value: unknown) => void): void {
  const errors: string[] = [];
  const people = h.participants.map(toParticipant);

  const trigger = safeCall(() => detectTrigger(h.text, h.caret), errors);
  const validRefTrigger = refDetectTrigger(h.text, h.caret);
  const insertResult = validRefTrigger
    ? safeCall(() => insertMention(h.text, validRefTrigger, h.caret, h.insertHandle), errors)
    : null;
  const insertParsedContainsHandle =
    insertResult && typeof insertResult.text === "string"
      ? (safeCall(() => parseMentions(insertResult.text), errors)?.includes(h.insertHandle) ?? false)
      : null;

  const parsedMentions = safeCall(() => parseMentions(h.parseBody), errors);

  const clampedAtCaret = Math.min(h.atCaret, h.atText.length);
  const atIns = safeCall(() => atInsertion(h.atText, clampedAtCaret), errors);
  const atTriggerAfter =
    typeof atIns === "string"
      ? safeCall(() => {
          const nextText = h.atText.slice(0, clampedAtCaret) + atIns + h.atText.slice(clampedAtCaret);
          return detectTrigger(nextText, clampedAtCaret + atIns.length);
        }, errors)
      : undefined;

  const scores = people.map((p) => safeCall(() => matchScore(p, h.query), errors));
  const actives = people.map((p) => safeCall(() => isActive(p, NOW_MS), errors));
  const ranked = safeCall(() => rankParticipants(people, h.query, NOW_MS), errors);

  const obs: DriverObs = {
    activeMs: ACTIVE_MS,
    trigger,
    insertResult,
    insertParsedContainsHandle,
    parsedMentions,
    atIns,
    atTriggerAfter,
    scores,
    actives,
    ranked,
    threw: errors.length > 0 ? errors[0]! : null,
  };
  observe("result", obs);
}

function readObs(observations: ReadonlyArray<Observation>): DriverObs {
  return observations.find((o) => o.checkpoint === "result")!.value as DriverObs;
}

// ── Constructed histories & state catalog ────────────────────────────────────

const ALL_STATES = [
  "caret_zero_before_at",
  "caret_out_of_bounds",
  "trigger_opened",
  "suppressed_in_fenced_code",
  "suppressed_in_inline_code",
  "trigger_rejected_boundary",
  "insert_reuses_trailing_space",
  "insert_adds_trailing_space",
  "parse_blocks_dot_at",
  "parse_extracts_handles",
  "at_inserts_leading_space",
  "at_inserts_bare",
  "excludes_system",
  "excludes_disabled",
  "score_handle_prefix",
  "score_word_prefix",
  "score_substring",
  "score_no_match",
  "active_exact_boundary",
  "inactive_just_past_boundary",
  "invalid_timestamp",
  "rank_tiebreak_by_display_name",
] as const;

function splitStates(required: ReadonlyArray<string>): {
  states: ReadonlyArray<string>;
  measured: ReadonlyArray<string>;
} {
  const req = new Set(required);
  return { states: required, measured: ALL_STATES.filter((s) => !req.has(s)) };
}

const BUILT_CARET_ZERO_AND_OOB = {
  name: "caret-zero-before-at",
  enters: ["caret_zero_before_at"],
  build: (base: MentionsHistory): MentionsHistory => ({
    ...base,
    text: "@analyst",
    caret: 0,
  }),
};

const BUILT_CARET_OOB = {
  name: "caret-out-of-bounds",
  enters: ["caret_out_of_bounds"],
  build: (base: MentionsHistory): MentionsHistory => ({
    ...base,
    text: "@analyst",
    caret: -1,
  }),
};

const BUILT_TRIGGER_OPEN = {
  name: "trigger-opened-valid",
  enters: ["trigger_opened"],
  build: (base: MentionsHistory): MentionsHistory => ({
    ...base,
    text: "`unclosed\n@an",
    caret: 13,
  }),
};

const BUILT_TRIGGER_AT_NEWLINE = {
  name: "trigger-at-before-newline",
  enters: ["trigger_opened"],
  build: (base: MentionsHistory): MentionsHistory => ({
    ...base,
    text: "hi\n@\n",
    caret: 4,
  }),
};

const BUILT_TRIGGER_FENCED = {
  name: "trigger-suppressed-in-fenced-code",
  enters: ["suppressed_in_fenced_code"],
  build: (base: MentionsHistory): MentionsHistory => ({
    ...base,
    text: "```ts\n@host",
    caret: 11,
  }),
};

const BUILT_TRIGGER_INLINE_CODE = {
  name: "trigger-suppressed-in-inline-code",
  enters: ["suppressed_in_inline_code"],
  build: (base: MentionsHistory): MentionsHistory => ({
    ...base,
    text: "run `whoami @lo",
    caret: 15,
  }),
};

const BUILT_TRIGGER_REJECTED_BOUNDARY = {
  name: "trigger-rejected-email-boundary",
  enters: ["trigger_rejected_boundary"],
  build: (base: MentionsHistory): MentionsHistory => ({
    ...base,
    text: "j.doe@contoso",
    caret: 13,
  }),
};

const BUILT_RANKING_FULL = {
  name: "ranking-all-tiers-and-boundaries",
  enters: [
    "excludes_system",
    "excludes_disabled",
    "score_handle_prefix",
    "score_word_prefix",
    "score_substring",
    "score_no_match",
    "active_exact_boundary",
    "inactive_just_past_boundary",
    "invalid_timestamp",
  ],
  build: (base: MentionsHistory): MentionsHistory => ({
    ...base,
    query: "an",
    participants: [
      { handle: "analyst", display_name: "SOC Analyst (dev)", kind: "human", seenOffset: 300_000, enabled: true },
      { handle: "analyst2", display_name: "Second Analyst (dev)", kind: "human", seenOffset: 300_001, enabled: undefined },
      { handle: "sec_ops", display_name: "SOC Analyst (dev)", kind: "human", seenOffset: 60_000, enabled: true },
      { handle: "my-agent", display_name: "Alpha One", kind: "agent", seenOffset: "invalid", enabled: true },
      { handle: "board", display_name: "Blueboard", kind: "system", seenOffset: null, enabled: true },
      { handle: "gone", display_name: "Gone Agent", kind: "agent", seenOffset: 60_000, enabled: false },
      { handle: "observer-bot", display_name: "Observer Bot", kind: "agent", seenOffset: 3_600_000, enabled: true },
    ],
  }),
};

const BUILT_RANKING_SUBSTRING_AND_WORD = {
  name: "ranking-word-and-substring",
  enters: ["score_word_prefix", "score_substring"],
  build: (base: MentionsHistory): MentionsHistory => ({
    ...base,
    query: "rich",
    participants: [
      { handle: "enrichment-agent", display_name: "Enrichment Agent", kind: "agent", seenOffset: 60_000, enabled: true },
      { handle: "x-foo", display_name: "Alpha One", kind: "human", seenOffset: null, enabled: true },
      { handle: "analyst", display_name: "SOC Analyst (dev)", kind: "human", seenOffset: 60_000, enabled: true },
    ],
  }),
};

const BUILT_RANKING_WORD_ONLY = {
  name: "ranking-word-prefix-and-handle-prefix",
  enters: ["score_handle_prefix", "score_word_prefix", "score_no_match"],
  build: (base: MentionsHistory): MentionsHistory => ({
    ...base,
    query: "foo",
    participants: [
      { handle: "x-foo", display_name: "Alpha One", kind: "agent", seenOffset: 60_000, enabled: true },
      { handle: "analyst", display_name: "SOC Analyst (dev)", kind: "human", seenOffset: 60_000, enabled: true },
    ],
  }),
};

const BUILT_INSERT_REUSE_SPACE = {
  name: "insert-reuses-space-and-blocks-dot-at",
  enters: ["insert_reuses_trailing_space", "parse_blocks_dot_at"],
  build: (base: MentionsHistory): MentionsHistory => ({
    ...base,
    text: "ask @en please",
    caret: 7,
    insertHandle: "enrichment-agent",
    parseBody: "done.@analyst",
  }),
};

const BUILT_INSERT_ADDS_SPACE = {
  name: "insert-adds-space-and-parses-handles",
  enters: ["insert_adds_trailing_space", "parse_extracts_handles"],
  build: (base: MentionsHistory): MentionsHistory => ({
    ...base,
    text: "(@en)",
    caret: 4,
    insertHandle: "enrichment-agent",
    parseBody: "hi @analyst and j.doe@contoso.com, cc @enrichment-agent",
  }),
};

const BUILT_AT_SPACE = {
  name: "at-inserts-leading-space",
  enters: ["at_inserts_leading_space"],
  build: (base: MentionsHistory): MentionsHistory => ({
    ...base,
    atText: "hi",
    atCaret: 2,
  }),
};

const BUILT_AT_BARE = {
  name: "at-inserts-bare",
  enters: ["at_inserts_bare"],
  build: (base: MentionsHistory): MentionsHistory => ({
    ...base,
    atText: "(",
    atCaret: 1,
  }),
};

// ── Law 1: Trigger boundary & code-block suppression ─────────────────────────

oracleProperty<MentionsHistory, ModelExpected>({
  id: "mentions-detect-trigger",
  owns: ["src/lib/mentions.ts"],
  law: {
    statement:
      "For every string text and integer caret, detectTrigger(text, caret) returns null when caret <= 0, caret > text.length, no valid @query (/^[\\w.-]{0,40}$/) ends at caret, @ is preceded by a character outside [\\s([{], or @ lies inside an unclosed inline backtick span on the same line or an unclosed column-0 ``` fence; otherwise it returns { start, query }.",
    authority: "web/src/lib/mentions.ts:14-39; web/src/__tests__/mentions.test.ts:17-43",
    limits: "Indented code fences (leading spaces before ```) are not treated as fenced blocks.",
  },
  histories: {
    arbitrary: historyArb,
    ...splitStates([
      "caret_zero_before_at",
      "caret_out_of_bounds",
      "trigger_opened",
      "suppressed_in_fenced_code",
      "suppressed_in_inline_code",
      "trigger_rejected_boundary",
    ]),
    runs: 100,
    bases: 3,
    fixedSeeds: [20261205],
    constructed: [
      BUILT_CARET_ZERO_AND_OOB,
      BUILT_CARET_OOB,
      BUILT_TRIGGER_OPEN,
      BUILT_TRIGGER_AT_NEWLINE,
      BUILT_TRIGGER_FENCED,
      BUILT_TRIGGER_INLINE_CODE,
      BUILT_TRIGGER_REJECTED_BOUNDARY,
    ],
  },
  model: (h) => runModel(h),
  reached: (_h, _t, exp) => exp.reachedStates,
  driver: runDriver,
  check: (_h, observations, exp): Verdict => {
    const obs = readObs(observations);
    return (
      differs("result:trigger", "detect-trigger", obs.trigger, exp.trigger, "detectTrigger output disagrees") ??
      pass
    );
  },
  calibrations: [
    {
      name: "rejects-false-trigger-at-caret-zero",
      law: "detect-trigger",
      history: { constructed: "caret-zero-before-at" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "result"
            ? { ...o, value: { ...(o.value as DriverObs), trigger: { start: 0, query: "" } } }
            : o,
        ),
    },
  ],
});

// ── Law 2: Match scoring, activity & participant ranking ─────────────────────

oracleProperty<MentionsHistory, ModelExpected>({
  id: "mentions-ranking-and-activity",
  owns: ["src/lib/mentions.ts"],
  law: {
    statement:
      "For every participant list, query, and timestamp now, rankParticipants excludes system, disabled, and non-matching participants, and orders the remainder by ascending matchScore (0 handle prefix < 1 name/word prefix < 2 substring), then isActive (last_seen_at finite and now - t <= ACTIVE_MS), then most recent last_seen_at, then display_name.",
    authority: "web/src/lib/mentions.ts:22, 41-82; web/src/__tests__/mentions.test.ts:45-84, 101-105",
    limits: "Relative order between participants tying on matchScore, activity, last_seen_at, and display_name is unconstrained.",
  },
  histories: {
    arbitrary: historyArb,
    ...splitStates([
      "excludes_system",
      "excludes_disabled",
      "score_handle_prefix",
      "score_word_prefix",
      "score_substring",
      "score_no_match",
      "active_exact_boundary",
      "inactive_just_past_boundary",
      "invalid_timestamp",
      "rank_tiebreak_by_display_name",
    ]),
    runs: 100,
    bases: 3,
    fixedSeeds: [20261205],
    constructed: [
      {
        name: "ranking-active-boundaries-and-exclusions",
        enters: [
          "excludes_system",
          "excludes_disabled",
          "score_handle_prefix",
          "score_word_prefix",
          "score_no_match",
          "active_exact_boundary",
          "inactive_just_past_boundary",
          "invalid_timestamp",
        ],
        build: BUILT_RANKING_FULL.build,
      },
      {
        name: "ranking-substring-match",
        enters: ["score_substring"],
        build: BUILT_RANKING_SUBSTRING_AND_WORD.build,
      },
      {
        name: "ranking-handle-word-prefix",
        enters: ["score_word_prefix", "score_no_match"],
        build: BUILT_RANKING_WORD_ONLY.build,
      },
      {
        name: "ranking-display-name-tiebreak",
        enters: ["rank_tiebreak_by_display_name"],
        build: (base: MentionsHistory): MentionsHistory => ({
          ...base,
          query: "",
          participants: [
            { handle: "analyst2", display_name: "Second Analyst (dev)", kind: "human", seenOffset: null, enabled: true },
            { handle: "my-agent", display_name: "Alpha One", kind: "agent", seenOffset: null, enabled: true },
          ],
        }),
      },
      {
        name: "ranking-multiword-display-name-prefix",
        enters: ["score_word_prefix"],
        build: (base: MentionsHistory): MentionsHistory => ({
          ...base,
          query: "soc a",
          participants: [
            { handle: "sec_ops", display_name: "SOC Analyst (dev)", kind: "human", seenOffset: 60_000, enabled: true },
          ],
        }),
      },
    ],
  },
  model: (h) => runModel(h),
  reached: (_h, _t, exp) => exp.reachedStates,
  driver: runDriver,
  check: (h, observations, exp): Verdict => {
    const obs = readObs(observations);
    const activeMsDiff = differs("result:activeMs", "ranking-and-activity", obs.activeMs, exp.activeMs);
    if (activeMsDiff) return activeMsDiff;
    const scoreDiff = differs("result:scores", "ranking-and-activity", obs.scores, exp.scores, "matchScore differs");
    if (scoreDiff) return scoreDiff;
    const activeDiff = differs("result:actives", "ranking-and-activity", obs.actives, exp.actives, "isActive differs");
    if (activeDiff) return activeDiff;

    if (!Array.isArray(obs.ranked)) {
      return violation("result:ranked", "rankParticipants did not return an array", "ranking-and-activity", {
        actual: obs.ranked,
        expected: "Participant[]",
      });
    }
    const ranked = obs.ranked as Participant[];
    const actualHandlesSorted = ranked.map((p) => p.handle).sort();
    const setDiff = differs(
      "result:rankedSet",
      "ranking-and-activity",
      actualHandlesSorted,
      exp.eligibleHandlesSorted,
      "rankParticipants included or excluded the wrong participants",
    );
    if (setDiff) return setDiff;

    // Verify monotone non-decreasing order under the contract's comparator.
    for (let i = 1; i < ranked.length; i++) {
      const prevKey = rankKeyFor(ranked[i - 1]!, h.query, NOW_MS);
      const curKey = rankKeyFor(ranked[i]!, h.query, NOW_MS);
      if (compareRankKeys(prevKey, curKey) > 0) {
        return violation(
          "result:rankedOrder",
          "rankParticipants placed a lower-ranked participant ahead of a higher-ranked one",
          "ranking-and-activity",
          { actual: [ranked[i - 1]!.handle, ranked[i]!.handle], expected: "non-decreasing rank key" },
        );
      }
    }
    return pass;
  },
  calibrations: [
    {
      name: "rejects-system-principal-in-ranked",
      law: "ranking-and-activity",
      history: { constructed: "ranking-active-boundaries-and-exclusions" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "result"
            ? {
                ...o,
                value: {
                  ...(o.value as DriverObs),
                  ranked: [
                    { handle: "board", display_name: "Blueboard", kind: "system", last_seen_at: null },
                  ],
                },
              }
            : o,
        ),
    },
  ],
});

// ── Law 3: Insertion & mention-parse round-trip ──────────────────────────────

oracleProperty<MentionsHistory, ModelExpected>({
  id: "mentions-insert-and-parse",
  owns: ["src/lib/mentions.ts"],
  law: {
    statement:
      "For every text, valid trigger at caret outside code blocks, and valid lowercase handle, insertMention replaces [start, caret) with @handle plus one trailing space (reusing an existing space), places caret after it, and yields text whose parseMentions includes handle; parseMentions extracts unique valid lowercase handles in first-appearance order while blocking .@handle and email-like a@b.",
    authority:
      "web/src/lib/mentions.ts:84-98; web/src/__tests__/mentions.test.ts:86-98, 106-108; Decision by Justin Middler (GitHub jusso-dev), 2026-12-05: parseMentions blocks '.' immediately before '@' to match markdown.tsx.",
    limits: "Tested with lowercase handles matching [a-z0-9][a-z0-9-]{0,40}.",
  },
  histories: {
    arbitrary: historyArb,
    ...splitStates([
      "insert_reuses_trailing_space",
      "insert_adds_trailing_space",
      "parse_blocks_dot_at",
      "parse_extracts_handles",
    ]),
    runs: 100,
    bases: 3,
    fixedSeeds: [20261205],
    constructed: [BUILT_INSERT_REUSE_SPACE, BUILT_INSERT_ADDS_SPACE],
  },
  model: (h) => runModel(h),
  reached: (_h, _t, exp) => exp.reachedStates,
  driver: runDriver,
  check: (_h, observations, exp): Verdict => {
    const obs = readObs(observations);
    const insDiff = differs(
      "result:insertMention",
      "insert-and-parse",
      obs.insertResult,
      exp.insertResult,
      "insertMention text or caret disagrees",
    );
    if (insDiff) return insDiff;
    if (exp.insertResult !== null) {
      const rtDiff = differs(
        "result:roundTrip",
        "insert-and-parse",
        obs.insertParsedContainsHandle,
        true,
        "parseMentions did not find the inserted handle",
      );
      if (rtDiff) return rtDiff;
    }
    return (
      differs(
        "result:parseMentions",
        "insert-and-parse",
        obs.parsedMentions,
        exp.parsedMentions,
        "parseMentions output disagrees",
      ) ?? pass
    );
  },
  calibrations: [
    {
      name: "rejects-wrong-insert-caret",
      law: "insert-and-parse",
      history: { constructed: "insert-adds-space-and-parses-handles" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "result"
            ? {
                ...o,
                value: {
                  ...(o.value as DriverObs),
                  insertResult: { text: "(@enrichment-agent )", caret: 0 },
                },
              }
            : o,
        ),
    },
  ],
});

// ── Law 4: Toolbar @ insertion opens a trigger ───────────────────────────────

oracleProperty<MentionsHistory, ModelExpected>({
  id: "mentions-at-insertion",
  owns: ["src/lib/mentions.ts"],
  law: {
    statement:
      "For every text and valid 0 <= caret <= text.length outside unclosed code spans, inserting atInsertion(text, caret) at caret yields a string and caret where detectTrigger immediately opens { start: nextCaret - 1, query: '' }.",
    authority: "web/src/lib/mentions.ts:100-103; web/src/__tests__/mentions.test.ts:109-113",
    limits: "Tested on text outside unclosed inline or fenced code blocks.",
  },
  histories: {
    arbitrary: historyArb,
    ...splitStates(["at_inserts_leading_space", "at_inserts_bare"]),
    runs: 100,
    bases: 3,
    fixedSeeds: [20261205],
    constructed: [BUILT_AT_SPACE, BUILT_AT_BARE],
  },
  model: (h) => runModel(h),
  reached: (_h, _t, exp) => exp.reachedStates,
  driver: runDriver,
  check: (_h, observations, exp): Verdict => {
    const obs = readObs(observations);
    return (
      differs("result:atInsertion", "at-insertion", obs.atIns, exp.atIns, "atInsertion output differs") ??
      differs(
        "result:atTriggerAfter",
        "at-insertion",
        obs.atTriggerAfter,
        exp.atTriggerAfter,
        "inserting atInsertion did not open an empty trigger",
      ) ??
      pass
    );
  },
  calibrations: [
    {
      name: "rejects-missing-space-after-word",
      law: "at-insertion",
      history: { constructed: "at-inserts-leading-space" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "result" ? { ...o, value: { ...(o.value as DriverObs), atIns: "@" } } : o,
        ),
    },
  ],
});

// ── Law 5: No throws on valid inputs ─────────────────────────────────────────

oracleProperty<MentionsHistory, ModelExpected>({
  id: "mentions-no-throws",
  owns: ["src/lib/mentions.ts"],
  law: {
    statement:
      "For every string, integer caret (including negative and past-end), participant list (including null or invalid timestamps), and handle, none of the functions in mentions.ts throw.",
    authority: "web/src/lib/mentions.ts:24-103 public function signatures",
    limits: "Does not test non-string inputs.",
  },
  histories: {
    arbitrary: historyArb,
    ...splitStates(["caret_out_of_bounds", "invalid_timestamp"]),
    runs: 100,
    bases: 3,
    fixedSeeds: [20261205],
    constructed: [
      {
        name: "oob-caret-and-invalid-timestamp",
        enters: ["caret_out_of_bounds", "invalid_timestamp"],
        build: (base: MentionsHistory): MentionsHistory => ({
          ...base,
          text: "@analyst",
          caret: -1,
          participants: [
            { handle: "my-agent", display_name: "Alpha One", kind: "agent", seenOffset: "invalid", enabled: true },
          ],
        }),
      },
    ],
  },
  model: (h) => runModel(h),
  reached: (_h, _t, exp) => exp.reachedStates,
  driver: runDriver,
  check: (_h, observations): Verdict => {
    const obs = readObs(observations);
    return differs("result:threw", "no-throws", obs.threw, null, "a mentions.ts helper threw on valid input") ?? pass;
  },
  calibrations: [
    {
      name: "rejects-unexpected-throw",
      law: "no-throws",
      history: { constructed: "oob-caret-and-invalid-timestamp" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "result" ? { ...o, value: { ...(o.value as DriverObs), threw: "RangeError" } } : o,
        ),
    },
  ],
});
