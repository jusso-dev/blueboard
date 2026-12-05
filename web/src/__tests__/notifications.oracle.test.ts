/**
 * This oracle owns the notification override and merge-patch algebra in
 * `src/lib/notifications.ts`: `getAt`, `isOverridden`, `normalizeMine`,
 * `mergeSettings`, `setOverride`, `clearOverride`, `diffPatch`,
 * `isEmptyPatch`, and `fieldState`, checked on nested override trees, dotted
 * paths, and RFC merge-patch round-trips.
 *
 * ```ts
 * normalizeMine({ enabled: null, events: { reply: null } })              // → {}
 * mergeSettings(defaults, { events: { reply: true } }).events            // → { ...defaults.events, reply: true }
 * clearOverride(setOverride(mine, 'events.reply', true), 'events.reply') // → normalizeMine(mine) without events.reply
 * applyPatch(normalizeMine(base), diffPatch(base, next))                 // → normalizeMine(next)
 * isEmptyPatch(diffPatch(base, next))                                    // → true iff normalizeMine(base) equals normalizeMine(next)
 * ```
 *
 * Why does a partial patch drop a user's edit? When a key holds a plain object
 * in `base` (including an empty `{}` left by a reset) and a primitive or array
 * in `next`, recursing on `isObj(bv) || isObj(nv)` treats the new leaf as `{}`
 * and emits either leaf-deletes or an empty patch instead of the new value.
 *
 * Three moving parts govern the algebra: the **normalized override tree**
 * (null/undefined leaves stripped and empty parent objects pruned), **own-key
 * path resolution** (dotted lookups that never walk `Object.prototype`), and
 * the **merge-patch diff** (changed leaves carried verbatim, arrays atomic,
 * removed leaves encoded as `null`, and unchanged leaves omitted).
 *
 * Five laws govern this contract:
 * 1. **Normalization & pruning:** For every nested override value (including
 *    `null` or `undefined`), `normalizeMine` removes every `null`/`undefined`
 *    leaf, prunes empty parent objects, keeps arrays intact as atomic values,
 *    never mutates its input, and is idempotent (`notifications.ts:96`,
 *    `notifications.test.ts:51-56`).
 * 2. **Deep merge, own-property lookup & `fieldState`:** For every defaults
 *    tree, override tree `mine`, and leaf dotted path, `mergeSettings` overlays
 *    normalized overrides onto `defaults` without mutating `defaults`, treats
 *    arrays as atomic values, and treats `null`/`undefined` as inherited;
 *    `getAt` and `isOverridden` inspect own properties only (never prototype
 *    names such as `toString` or `constructor`); and `fieldState` agrees with
 *    `getAt(mergeSettings(defaults, mine), path)` on leaf paths
 *    (`notifications.ts:90, 112, 182`, `notifications.test.ts:31-71`).
 * 3. **Override edit round-trip:** For every override tree `mine`, dotted path
 *    `p`, and non-null leaf value `v`, `setOverride(mine, p, v)` writes `v` at
 *    `p` without mutating `mine` or unrelated keys; `clearOverride` removes `p`
 *    and prunes empty parents; and `clearOverride(setOverride({}, p, v), p)`
 *    equals `{}` (`notifications.ts:126, 137`, `notifications.test.ts:83-97`).
 * 4. **Minimal merge-patch round-trip:** For every two override trees `base`
 *    and `next` (including object↔leaf shape changes and unnormalized `null`
 *    or `{}` containers), applying `diffPatch(base, next)` to
 *    `normalizeMine(base)` under RFC merge-patch semantics reproduces
 *    `normalizeMine(next)`; `isEmptyPatch(diffPatch(base, next))` holds iff
 *    `normalizeMine(base)` equals `normalizeMine(next)`; and unchanged leaves
 *    are omitted from the patch (`notifications.ts:152-156`,
 *    `notifications.test.ts:99-165`).
 * 5. **No throws on valid inputs:** For every valid defaults tree, override
 *    tree (including `null`/`undefined`), and dotted path string (including
 *    prototype property names), none of the nine owned functions throw
 *    (`notifications.ts:81-187`).
 *
 * The pure reference model implements normalization, own-property lookup,
 * deep merge, path editing, and RFC merge-patch application independently of
 * production. The driver invokes each owned function inside `try/catch` and
 * observes its return values, input immutability, and any thrown error.
 *
 * Limits: `setOverride` is tested with concrete non-null/defined leaf values;
 * setting `null`, `undefined`, or `{}` is excluded. `fieldState` agreement
 * with `mergeSettings` is checked on leaf paths and prototype-key paths, not
 * on non-leaf section objects. Display helpers (`describeValue`, `timeZones`,
 * `browserTimeZone`) are not owned by this oracle.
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
  clearOverride,
  diffPatch,
  fieldState,
  getAt,
  isEmptyPatch,
  isOverridden,
  mergeSettings,
  normalizeMine,
  setOverride,
  type Patch,
} from "../lib/notifications";

// ── Grammar: override trees, defaults, and dotted paths ──────────────────────

type LeafVal = boolean | string | number | ReadonlyArray<string>;
type TreeNode =
  | LeafVal
  | null
  | undefined
  | { readonly [k: string]: TreeNode };

type EditPath =
  | "enabled"
  | "events.approvals"
  | "events.reply"
  | "quiet_hours.start"
  | "quiet_hours.enabled"
  | "verdict_classifications"
  | "sinks.mail"
  | "sinks.ntfy"
  | "enabled.nested"
  | "missing.deep.key";

type LookupPath =
  | EditPath
  | "toString"
  | "constructor"
  | "valueOf"
  | "events.toString"
  | "events.constructor";

type NotifHistory = {
  baseKind: "obj" | "null" | "undefined" | "prim";
  nextKind: "obj" | "null" | "undefined" | "prim";
  base: Record<string, TreeNode>;
  next: Record<string, TreeNode>;
  editPath: EditPath;
  editValue: LeafVal;
  clearPath: EditPath;
  lookupPath: LookupPath;
};

const leafArb: fc.Arbitrary<LeafVal> = fc.oneof(
  fc.boolean(),
  fc.constantFrom("low", "medium", "high", "22:00", "07:00", "UTC"),
  fc.array(fc.constantFrom("truePositive", "falsePositive", "unknown"), { maxLength: 2 }),
);

const nullableLeafArb: fc.Arbitrary<LeafVal | null | undefined> = fc.oneof(
  { weight: 5, arbitrary: leafArb },
  { weight: 2, arbitrary: fc.constant(null) },
  { weight: 1, arbitrary: fc.constant(undefined) },
);

const innerObjArb: fc.Arbitrary<Record<string, LeafVal | null | undefined>> = fc.dictionary(
  fc.constantFrom("approvals", "reply", "start", "enabled", "mail", "ntfy"),
  nullableLeafArb,
  { minKeys: 0, maxKeys: 3 },
);

const topValArb: fc.Arbitrary<TreeNode> = fc.oneof(
  { weight: 4, arbitrary: nullableLeafArb },
  { weight: 4, arbitrary: innerObjArb },
);

const treeObjArb: fc.Arbitrary<Record<string, TreeNode>> = fc.dictionary(
  fc.constantFrom("enabled", "events", "quiet_hours", "verdict_classifications", "sinks"),
  topValArb,
  { minKeys: 0, maxKeys: 4 },
);

const editPathArb: fc.Arbitrary<EditPath> = fc.constantFrom(
  "enabled",
  "events.approvals",
  "events.reply",
  "quiet_hours.start",
  "quiet_hours.enabled",
  "verdict_classifications",
  "sinks.mail",
  "sinks.ntfy",
  "enabled.nested",
  "missing.deep.key",
);

const lookupPathArb: fc.Arbitrary<LookupPath> = fc.constantFrom(
  "enabled",
  "events.approvals",
  "events.reply",
  "quiet_hours.start",
  "quiet_hours.enabled",
  "verdict_classifications",
  "sinks.mail",
  "sinks.ntfy",
  "enabled.nested",
  "missing.deep.key",
  "toString",
  "constructor",
  "valueOf",
  "events.toString",
  "events.constructor",
);

const historyArb: fc.Arbitrary<NotifHistory> = fc.record({
  baseKind: fc.constantFrom<"obj" | "null" | "undefined" | "prim">("obj", "obj", "obj", "null", "undefined", "prim"),
  nextKind: fc.constantFrom<"obj" | "null" | "undefined" | "prim">("obj", "obj", "obj", "null", "undefined", "prim"),
  base: treeObjArb,
  next: treeObjArb,
  editPath: editPathArb,
  editValue: leafArb,
  clearPath: editPathArb,
  lookupPath: lookupPathArb,
});

const DEFAULTS = {
  enabled: true,
  events: { approvals: true, reply: false },
  quiet_hours: { enabled: false, start: "22:00" },
  verdict_classifications: ["truePositive"],
  sinks: { mail: false, ntfy: true },
} as const;

function materialize(kind: NotifHistory["baseKind"], obj: Record<string, TreeNode>): unknown {
  if (kind === "null") return null;
  if (kind === "undefined") return undefined;
  if (kind === "prim") return "not-an-object";
  return structuredClone(obj);
}

// ── Independent reference model ──────────────────────────────────────────────

function isPlain(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function refNormalize(v: unknown): Record<string, unknown> {
  if (!isPlain(v)) return {};
  const walk = (o: Record<string, unknown>): Record<string, unknown> => {
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(o)) {
      if (val === null || val === undefined) continue;
      if (isPlain(val)) {
        const inner = walk(val);
        if (Object.keys(inner).length > 0) out[k] = inner;
      } else {
        out[k] = Array.isArray(val) ? [...val] : val;
      }
    }
    return out;
  };
  return walk(v);
}

function refGetAt(obj: unknown, path: string): unknown {
  let cur: unknown = obj;
  for (const seg of path.split(".")) {
    if (!isPlain(cur) || !Object.hasOwn(cur, seg)) return undefined;
    cur = cur[seg];
  }
  return cur;
}

function refIsOverridden(mine: unknown, path: string): boolean {
  const v = refGetAt(mine, path);
  return v !== undefined && v !== null;
}

function refMerge(defaults: unknown, mine: unknown): unknown {
  if (mine === undefined || mine === null) return structuredClone(defaults);
  if (isPlain(defaults) && isPlain(mine)) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(defaults)) out[k] = structuredClone(v);
    for (const [k, v] of Object.entries(mine)) {
      out[k] = refMerge(Object.hasOwn(defaults, k) ? defaults[k] : undefined, v);
    }
    return out;
  }
  return structuredClone(mine);
}

function refSetOverride(mine: unknown, path: string, value: unknown): Record<string, unknown> {
  const norm = refNormalize(mine);
  const segs = path.split(".");
  const setRec = (o: Record<string, unknown>, i: number): Record<string, unknown> => {
    const k = segs[i]!;
    if (i === segs.length - 1) return { ...o, [k]: structuredClone(value) };
    const child = Object.hasOwn(o, k) && isPlain(o[k]) ? o[k] : {};
    return { ...o, [k]: setRec(child, i + 1) };
  };
  return setRec(norm, 0);
}

function refClearOverride(mine: unknown, path: string): Record<string, unknown> {
  const norm = refNormalize(mine);
  const segs = path.split(".");
  const dropRec = (o: Record<string, unknown>, i: number): Record<string, unknown> => {
    const k = segs[i]!;
    if (!Object.hasOwn(o, k)) return o;
    const { [k]: child, ...rest } = o;
    if (i === segs.length - 1) return rest;
    if (!isPlain(child)) return o;
    const inner = dropRec(child, i + 1);
    return Object.keys(inner).length > 0 ? { ...rest, [k]: inner } : rest;
  };
  return dropRec(norm, 0);
}

function refApplyPatch(base: Record<string, unknown>, patch: Patch): Record<string, unknown> {
  const out: Record<string, unknown> = { ...structuredClone(base) };
  for (const [k, v] of Object.entries(patch)) {
    if (v === null) {
      delete out[k];
    } else if (isPlain(v)) {
      const existing = Object.hasOwn(out, k) && isPlain(out[k]) ? out[k] : {};
      const inner = refApplyPatch(existing, v as Patch);
      if (Object.keys(inner).length > 0) out[k] = inner;
      else delete out[k];
    } else {
      out[k] = structuredClone(v);
    }
  }
  return out;
}

function deepEqual(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((x, i) => deepEqual(x, b[i]));
  }
  if (isPlain(a) && isPlain(b)) {
    const ka = Object.keys(a);
    const kb = Object.keys(b);
    return ka.length === kb.length && ka.every((k) => Object.hasOwn(b, k) && deepEqual(a[k], b[k]));
  }
  return false;
}

/** Check whether a patch contains any leaf identical to the normalized base value at the same path. */
function patchContainsUnchangedLeaf(base: Record<string, unknown>, patch: Patch): boolean {
  for (const [k, v] of Object.entries(patch)) {
    const hasB = Object.hasOwn(base, k);
    const bv = hasB ? base[k] : undefined;
    if (v === null) {
      if (!hasB) return true;
    } else if (isPlain(v)) {
      if (Object.keys(v).length === 0) return true;
      if (isPlain(bv) && patchContainsUnchangedLeaf(bv, v as Patch)) return true;
    } else {
      if (hasB && deepEqual(bv, v)) return true;
    }
  }
  return false;
}

type ModelExpected = {
  normBase: Record<string, unknown>;
  normNext: Record<string, unknown>;
  merged: unknown;
  getAtVal: unknown;
  overridden: boolean;
  fieldStateVal: { value: unknown; overridden: boolean; defaultValue: unknown };
  afterSet: Record<string, unknown>;
  afterClear: Record<string, unknown>;
  afterSetThenClearEmpty: Record<string, unknown>;
  sameNorm: boolean;
  reachedStates: Set<string>;
};

const PROTO_PATHS = new Set(["toString", "constructor", "valueOf", "events.toString", "events.constructor"]);

function runModel(h: NotifHistory): ModelExpected {
  const baseVal = materialize(h.baseKind, h.base);
  const nextVal = materialize(h.nextKind, h.next);
  const normBase = refNormalize(baseVal);
  const normNext = refNormalize(nextVal);
  const merged = refMerge(DEFAULTS, baseVal);
  const getAtVal = refGetAt(baseVal, h.lookupPath);
  const overridden = refIsOverridden(baseVal, h.lookupPath);
  const defaultValue = refGetAt(DEFAULTS, h.lookupPath);
  const fieldStateVal = {
    value: overridden ? getAtVal : defaultValue,
    overridden,
    defaultValue,
  };
  const afterSet = refSetOverride(baseVal, h.editPath, h.editValue);
  const afterClear = refClearOverride(baseVal, h.clearPath);
  const afterSetThenClearEmpty = refClearOverride(refSetOverride({}, h.editPath, h.editValue), h.editPath);
  const sameNorm = deepEqual(normBase, normNext);

  const reachedStates = new Set<string>();
  if (h.baseKind !== "obj") reachedStates.add("non_object_mine");
  if (isPlain(baseVal)) {
    for (const v of Object.values(baseVal)) {
      if (v === null || v === undefined) reachedStates.add("null_or_undef_pruned");
      if (isPlain(v) && Object.keys(v).length === 0) reachedStates.add("empty_obj_pruned");
      if (Array.isArray(v)) reachedStates.add("array_atomic_value");
    }
  }
  if (PROTO_PATHS.has(h.lookupPath)) reachedStates.add("prototype_key_lookup");
  if (overridden) reachedStates.add("field_overridden");
  else reachedStates.add("field_inherited");
  if (h.editPath.includes(".")) {
    const parentKey = h.editPath.split(".")[0]!;
    if (Object.hasOwn(normBase, parentKey) && !isPlain(normBase[parentKey])) {
      reachedStates.add("set_overwrites_non_object_parent");
    }
  }
  if (h.clearPath.includes(".")) {
    const parentKey = h.clearPath.split(".")[0]!;
    const leafKey = h.clearPath.split(".")[1]!;
    if (Object.hasOwn(normBase, parentKey)) {
      const parentVal = normBase[parentKey];
      if (!isPlain(parentVal)) {
        reachedStates.add("clear_non_object_parent");
      } else if (Object.hasOwn(parentVal, leafKey)) {
        if (Object.keys(parentVal).length === 1) reachedStates.add("clear_prunes_empty_parent");
        else reachedStates.add("clear_keeps_sibling");
      }
    }
  }

  // Detect diffPatch shape transitions
  if (isPlain(baseVal) && isPlain(nextVal)) {
    for (const k of new Set([...Object.keys(baseVal), ...Object.keys(nextVal)])) {
      const bv = Object.hasOwn(baseVal, k) ? baseVal[k] : undefined;
      const nv = Object.hasOwn(nextVal, k) ? nextVal[k] : undefined;
      if (isPlain(bv) && nv !== undefined && nv !== null && !isPlain(nv)) {
        if (Object.keys(bv).length === 0) reachedStates.add("diff_empty_obj_to_leaf");
        else reachedStates.add("diff_object_to_leaf");
      }
      if (!isPlain(bv) && bv !== undefined && bv !== null && isPlain(nv)) {
        reachedStates.add("diff_leaf_to_object");
      }
      if (isPlain(bv) && Object.keys(refNormalize(bv)).length > 0 && (nv === undefined || nv === null)) {
        reachedStates.add("diff_object_deleted");
      }
    }
  }
  if (sameNorm) reachedStates.add("diff_empty_patch");
  else reachedStates.add("diff_non_empty_patch");

  return {
    normBase,
    normNext,
    merged,
    getAtVal,
    overridden,
    fieldStateVal,
    afterSet,
    afterClear,
    afterSetThenClearEmpty,
    sameNorm,
    reachedStates,
  };
}

// ── Shared driver against real notifications.ts ──────────────────────────────

type DriverObs = {
  normBase: unknown;
  normBaseIdem: unknown;
  baseMutatedByNorm: boolean;
  merged: unknown;
  defaultsMutatedByMerge: boolean;
  getAtVal: unknown;
  overridden: unknown;
  fieldStateVal: unknown;
  afterSet: unknown;
  baseMutatedBySet: boolean;
  afterClear: unknown;
  baseMutatedByClear: boolean;
  afterSetThenClearEmpty: unknown;
  patch: unknown;
  emptyPatch: unknown;
  appliedPatch: unknown;
  patchHasUnchanged: boolean | null;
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

function toObservationSafe(v: unknown): unknown {
  if (typeof v === "function") return `[Function:${v.name || "anonymous"}]`;
  if (Array.isArray(v)) return v.map(toObservationSafe);
  if (isPlain(v)) {
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(v)) out[k] = toObservationSafe(val);
    return out;
  }
  return v;
}

function runDriver(h: NotifHistory, observe: (checkpoint: string, value: unknown) => void): void {
  const errors: string[] = [];
  const baseForNorm = materialize(h.baseKind, h.base);
  const baseSnapshot = structuredClone(baseForNorm);
  const normBase = safeCall(() => normalizeMine(baseForNorm as never), errors);
  const baseMutatedByNorm = !deepEqual(baseForNorm, baseSnapshot);
  const normBaseIdem = safeCall(() => normalizeMine(normBase as never), errors);

  const defaultsCopy = structuredClone(DEFAULTS);
  const baseForMerge = materialize(h.baseKind, h.base);
  const merged = safeCall(() => mergeSettings(defaultsCopy, baseForMerge as never), errors);
  const defaultsMutatedByMerge = !deepEqual(defaultsCopy, DEFAULTS);

  const baseForLookup = materialize(h.baseKind, h.base);
  const getAtVal = safeCall(() => getAt(baseForLookup, h.lookupPath), errors);
  const overridden = safeCall(() => isOverridden(baseForLookup, h.lookupPath), errors);
  const fsVal = safeCall(() => fieldState(DEFAULTS, baseForLookup as never, h.lookupPath), errors);

  const baseForSet = materialize(h.baseKind, h.base);
  const baseSetSnap = structuredClone(baseForSet);
  const afterSet = safeCall(() => setOverride(baseForSet as never, h.editPath, structuredClone(h.editValue)), errors);
  const baseMutatedBySet = !deepEqual(baseForSet, baseSetSnap);

  const baseForClear = materialize(h.baseKind, h.base);
  const baseClearSnap = structuredClone(baseForClear);
  const afterClear = safeCall(() => clearOverride(baseForClear as never, h.clearPath), errors);
  const baseMutatedByClear = !deepEqual(baseForClear, baseClearSnap);

  const afterSetThenClearEmpty = safeCall(
    () => clearOverride(setOverride({}, h.editPath, structuredClone(h.editValue)), h.editPath),
    errors,
  );

  const baseForDiff = materialize(h.baseKind, h.base);
  const nextForDiff = materialize(h.nextKind, h.next);
  const patch = safeCall(() => diffPatch(baseForDiff, nextForDiff), errors);
  const emptyPatch = safeCall(() => (isPlain(patch) ? isEmptyPatch(patch as Patch) : isEmptyPatch({} as Patch)), errors);
  const isPatchObj = isPlain(patch);
  const normBaseRef = refNormalize(baseForDiff);
  const appliedPatch = isPatchObj ? refApplyPatch(normBaseRef, patch as Patch) : { __invalidPatch: patch };
  const patchHasUnchanged = isPatchObj ? patchContainsUnchangedLeaf(normBaseRef, patch as Patch) : null;

  const obs: DriverObs = {
    normBase: toObservationSafe(normBase),
    normBaseIdem: toObservationSafe(normBaseIdem),
    baseMutatedByNorm,
    merged: toObservationSafe(merged),
    defaultsMutatedByMerge,
    getAtVal: toObservationSafe(getAtVal),
    overridden: toObservationSafe(overridden),
    fieldStateVal: toObservationSafe(fsVal),
    afterSet: toObservationSafe(afterSet),
    baseMutatedBySet,
    afterClear: toObservationSafe(afterClear),
    baseMutatedByClear,
    afterSetThenClearEmpty: toObservationSafe(afterSetThenClearEmpty),
    patch: toObservationSafe(patch),
    emptyPatch: isPatchObj ? emptyPatch : { __invalidPatch: true },
    appliedPatch: toObservationSafe(appliedPatch),
    patchHasUnchanged,
    threw: errors.length > 0 ? errors[0]! : null,
  };
  observe("result", obs);
}

function readObs(observations: ReadonlyArray<Observation>): DriverObs {
  return observations.find((o) => o.checkpoint === "result")!.value as DriverObs;
}

// ── Constructed histories & state lists ──────────────────────────────────────

const ALL_STATES = [
  "non_object_mine",
  "null_or_undef_pruned",
  "empty_obj_pruned",
  "array_atomic_value",
  "prototype_key_lookup",
  "field_overridden",
  "field_inherited",
  "set_overwrites_non_object_parent",
  "clear_non_object_parent",
  "clear_prunes_empty_parent",
  "clear_keeps_sibling",
  "diff_object_to_leaf",
  "diff_empty_obj_to_leaf",
  "diff_leaf_to_object",
  "diff_object_deleted",
  "diff_empty_patch",
  "diff_non_empty_patch",
] as const;

function splitStates(required: ReadonlyArray<string>): {
  states: ReadonlyArray<string>;
  measured: ReadonlyArray<string>;
} {
  const req = new Set(required);
  return { states: required, measured: ALL_STATES.filter((s) => !req.has(s)) };
}

const BUILT_NORM_PRUNING = {
  name: "norm-prunes-null-empty-keeps-array",
  enters: ["null_or_undef_pruned", "empty_obj_pruned", "array_atomic_value"],
  build: (base: NotifHistory): NotifHistory => ({
    ...base,
    baseKind: "obj",
    base: {
      enabled: null,
      events: {},
      quiet_hours: { start: undefined, enabled: true },
      verdict_classifications: [],
    },
  }),
};

const BUILT_NON_OBJ_MINE = {
  name: "non-object-mine",
  enters: ["non_object_mine"],
  build: (base: NotifHistory): NotifHistory => ({
    ...base,
    baseKind: "null",
    lookupPath: "toString",
  }),
};

const BUILT_NON_OBJ_AND_PROTO = {
  name: "non-object-mine-and-proto-key",
  enters: ["non_object_mine", "prototype_key_lookup"],
  build: (base: NotifHistory): NotifHistory => ({
    ...base,
    baseKind: "null",
    lookupPath: "toString",
  }),
};

const BUILT_PROTO_ON_OBJ = {
  name: "prototype-key-on-object",
  enters: ["prototype_key_lookup", "field_inherited"],
  build: (base: NotifHistory): NotifHistory => ({
    ...base,
    baseKind: "obj",
    base: { events: { reply: true } },
    lookupPath: "events.constructor",
  }),
};

const BUILT_OVERRIDDEN_FIELD = {
  name: "overridden-leaf-field",
  enters: ["field_overridden"],
  build: (base: NotifHistory): NotifHistory => ({
    ...base,
    baseKind: "obj",
    base: { events: { reply: true } },
    lookupPath: "events.reply",
  }),
};

const BUILT_EDIT_AND_CLEAR = {
  name: "edit-overwrite-and-clear-prune",
  enters: ["set_overwrites_non_object_parent", "clear_prunes_empty_parent"],
  build: (base: NotifHistory): NotifHistory => ({
    ...base,
    baseKind: "obj",
    base: { enabled: true, events: { reply: true } },
    editPath: "enabled.nested",
    editValue: "high",
    clearPath: "events.reply",
  }),
};

const BUILT_CLEAR_SIBLING_AND_NON_OBJ = {
  name: "clear-keeps-sibling",
  enters: ["clear_keeps_sibling"],
  build: (base: NotifHistory): NotifHistory => ({
    ...base,
    baseKind: "obj",
    base: { events: { approvals: false, reply: true } },
    clearPath: "events.reply",
  }),
};

const BUILT_CLEAR_NON_OBJ_PARENT = {
  name: "clear-non-object-parent",
  enters: ["clear_non_object_parent"],
  build: (base: NotifHistory): NotifHistory => ({
    ...base,
    baseKind: "obj",
    base: { enabled: true },
    clearPath: "enabled.nested",
  }),
};

const BUILT_DIFF_OBJECT_TO_LEAF = {
  name: "diff-object-to-leaf-and-empty-obj-to-leaf",
  enters: ["diff_object_to_leaf", "diff_empty_obj_to_leaf", "diff_non_empty_patch"],
  build: (base: NotifHistory): NotifHistory => ({
    ...base,
    baseKind: "obj",
    nextKind: "obj",
    base: { events: { reply: true }, sinks: {} },
    next: { events: true, sinks: "high" },
  }),
};

const BUILT_DIFF_LEAF_TO_OBJECT_AND_DELETE = {
  name: "diff-leaf-to-object-and-object-deleted",
  enters: ["diff_leaf_to_object", "diff_object_deleted", "diff_non_empty_patch"],
  build: (base: NotifHistory): NotifHistory => ({
    ...base,
    baseKind: "obj",
    nextKind: "obj",
    base: { enabled: false, quiet_hours: { start: "22:00" } },
    next: { enabled: { approvals: true } },
  }),
};

const BUILT_DIFF_EMPTY = {
  name: "diff-identical-normalized-empty-patch",
  enters: ["diff_empty_patch"],
  build: (base: NotifHistory): NotifHistory => ({
    ...base,
    baseKind: "obj",
    nextKind: "obj",
    base: { enabled: true, events: { reply: true, approvals: null } },
    next: { enabled: true, events: { reply: true } },
  }),
};

// ── Law 1: Normalization & pruning ───────────────────────────────────────────

oracleProperty<NotifHistory, ModelExpected>({
  id: "notifications-normalize-mine",
  owns: [
    "src/lib/notifications.ts#getAt",
    "src/lib/notifications.ts#isOverridden",
    "src/lib/notifications.ts#normalizeMine",
    "src/lib/notifications.ts#mergeSettings",
    "src/lib/notifications.ts#setOverride",
    "src/lib/notifications.ts#clearOverride",
    "src/lib/notifications.ts#diffPatch",
    "src/lib/notifications.ts#isEmptyPatch",
    "src/lib/notifications.ts#fieldState",
  ],
  law: {
    statement:
      "For every nested override value (including null or undefined), normalizeMine removes all null/undefined leaves, prunes empty parent objects, preserves arrays as atomic values, never mutates its input, and is idempotent.",
    authority: "web/src/lib/notifications.ts:96; web/src/__tests__/notifications.test.ts:51-56",
    limits: "Tested on JSON-like override trees up to depth 2.",
  },
  histories: {
    arbitrary: historyArb,
    ...splitStates(["non_object_mine", "null_or_undef_pruned", "empty_obj_pruned", "array_atomic_value"]),
    runs: 100,
    bases: 3,
    fixedSeeds: [20261205],
    constructed: [BUILT_NORM_PRUNING, BUILT_NON_OBJ_MINE],
  },
  model: (h) => runModel(h),
  reached: (_h, _t, exp) => exp.reachedStates,
  driver: runDriver,
  check: (_h, observations, exp): Verdict => {
    const obs = readObs(observations);
    return (
      differs("result:normBase", "normalize-mine", obs.normBase, exp.normBase, "normalizeMine output differs") ??
      differs("result:normIdem", "normalize-mine", obs.normBaseIdem, exp.normBase, "normalizeMine is not idempotent") ??
      differs("result:noMutate", "normalize-mine", obs.baseMutatedByNorm, false, "normalizeMine mutated its input") ??
      pass
    );
  },
  calibrations: [
    {
      name: "rejects-unpruned-null-leaf",
      law: "normalize-mine",
      history: { constructed: "norm-prunes-null-empty-keeps-array" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "result"
            ? { ...o, value: { ...(o.value as DriverObs), normBase: { enabled: null } } }
            : o,
        ),
    },
  ],
});

// ── Law 2: Deep merge, own-property lookup & fieldState ──────────────────────

oracleProperty<NotifHistory, ModelExpected>({
  id: "notifications-merge-and-lookup",
  owns: [
    "src/lib/notifications.ts#getAt",
    "src/lib/notifications.ts#isOverridden",
    "src/lib/notifications.ts#normalizeMine",
    "src/lib/notifications.ts#mergeSettings",
    "src/lib/notifications.ts#setOverride",
    "src/lib/notifications.ts#clearOverride",
    "src/lib/notifications.ts#diffPatch",
    "src/lib/notifications.ts#isEmptyPatch",
    "src/lib/notifications.ts#fieldState",
  ],
  law: {
    statement:
      "For every defaults tree, override tree mine, and leaf dotted path, mergeSettings overlays normalized overrides onto defaults without mutating defaults, treats arrays as atomic values, and treats null/undefined as inherited; getAt and isOverridden read own properties only (never Object.prototype keys); and fieldState matches getAt(mergeSettings(defaults, mine), path).",
    authority: "web/src/lib/notifications.ts:90, 112, 182; web/src/__tests__/notifications.test.ts:31-71",
    limits: "fieldState is checked on leaf paths and prototype property names, not non-leaf section objects.",
  },
  histories: {
    arbitrary: historyArb,
    ...splitStates(["prototype_key_lookup", "field_overridden", "field_inherited"]),
    runs: 100,
    bases: 3,
    fixedSeeds: [20261205],
    constructed: [BUILT_PROTO_ON_OBJ, BUILT_OVERRIDDEN_FIELD],
  },
  model: (h) => runModel(h),
  reached: (_h, _t, exp) => exp.reachedStates,
  driver: runDriver,
  check: (_h, observations, exp): Verdict => {
    const obs = readObs(observations);
    return (
      differs("result:merged", "merge-and-lookup", obs.merged, exp.merged, "mergeSettings output differs") ??
      differs(
        "result:defaultsUnmutated",
        "merge-and-lookup",
        obs.defaultsMutatedByMerge,
        false,
        "mergeSettings mutated defaults",
      ) ??
      differs("result:getAt", "merge-and-lookup", obs.getAtVal, exp.getAtVal, "getAt output differs") ??
      differs(
        "result:isOverridden",
        "merge-and-lookup",
        obs.overridden,
        exp.overridden,
        "isOverridden output differs",
      ) ??
      differs(
        "result:fieldState",
        "merge-and-lookup",
        obs.fieldStateVal,
        exp.fieldStateVal,
        "fieldState disagrees with mergeSettings / isOverridden",
      ) ??
      pass
    );
  },
  calibrations: [
    {
      name: "rejects-prototype-override-false-positive",
      law: "merge-and-lookup",
      history: { constructed: "prototype-key-on-object" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "result"
            ? { ...o, value: { ...(o.value as DriverObs), overridden: true } }
            : o,
        ),
    },
  ],
});

// ── Law 3: Override edit round-trip (setOverride / clearOverride) ────────────

oracleProperty<NotifHistory, ModelExpected>({
  id: "notifications-override-edits",
  owns: [
    "src/lib/notifications.ts#getAt",
    "src/lib/notifications.ts#isOverridden",
    "src/lib/notifications.ts#normalizeMine",
    "src/lib/notifications.ts#mergeSettings",
    "src/lib/notifications.ts#setOverride",
    "src/lib/notifications.ts#clearOverride",
    "src/lib/notifications.ts#diffPatch",
    "src/lib/notifications.ts#isEmptyPatch",
    "src/lib/notifications.ts#fieldState",
  ],
  law: {
    statement:
      "For every override tree mine, dotted path p, and non-null leaf value v, setOverride(mine, p, v) writes v at p without mutating mine or unrelated keys; clearOverride removes p and prunes parents that become empty; and clearOverride(setOverride({}, p, v), p) equals {}.",
    authority: "web/src/lib/notifications.ts:126, 137; web/src/__tests__/notifications.test.ts:83-97",
    limits: "setOverride is tested with concrete non-null/defined leaf values; setting null, undefined, or {} is excluded.",
  },
  histories: {
    arbitrary: historyArb,
    ...splitStates([
      "set_overwrites_non_object_parent",
      "clear_non_object_parent",
      "clear_prunes_empty_parent",
      "clear_keeps_sibling",
    ]),
    runs: 100,
    bases: 3,
    fixedSeeds: [20261205],
    constructed: [BUILT_EDIT_AND_CLEAR, BUILT_CLEAR_SIBLING_AND_NON_OBJ, BUILT_CLEAR_NON_OBJ_PARENT],
  },
  model: (h) => runModel(h),
  reached: (_h, _t, exp) => exp.reachedStates,
  driver: runDriver,
  check: (_h, observations, exp): Verdict => {
    const obs = readObs(observations);
    return (
      differs("result:afterSet", "override-edits", obs.afterSet, exp.afterSet, "setOverride output differs") ??
      differs("result:setNoMutate", "override-edits", obs.baseMutatedBySet, false, "setOverride mutated input") ??
      differs("result:afterClear", "override-edits", obs.afterClear, exp.afterClear, "clearOverride output differs") ??
      differs(
        "result:clearNoMutate",
        "override-edits",
        obs.baseMutatedByClear,
        false,
        "clearOverride mutated input",
      ) ??
      differs(
        "result:setThenClear",
        "override-edits",
        obs.afterSetThenClearEmpty,
        exp.afterSetThenClearEmpty,
        "clearOverride(setOverride({}, p, v), p) did not return {}",
      ) ??
      pass
    );
  },
  calibrations: [
    {
      name: "rejects-unpruned-empty-parent-after-clear",
      law: "override-edits",
      history: { constructed: "edit-overwrite-and-clear-prune" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "result"
            ? { ...o, value: { ...(o.value as DriverObs), afterClear: { enabled: true, events: {} } } }
            : o,
        ),
    },
  ],
});

// ── Law 4: Minimal merge-patch round-trip (diffPatch / isEmptyPatch) ─────────

oracleProperty<NotifHistory, ModelExpected>({
  id: "notifications-diff-patch-roundtrip",
  owns: [
    "src/lib/notifications.ts#getAt",
    "src/lib/notifications.ts#isOverridden",
    "src/lib/notifications.ts#normalizeMine",
    "src/lib/notifications.ts#mergeSettings",
    "src/lib/notifications.ts#setOverride",
    "src/lib/notifications.ts#clearOverride",
    "src/lib/notifications.ts#diffPatch",
    "src/lib/notifications.ts#isEmptyPatch",
    "src/lib/notifications.ts#fieldState",
  ],
  law: {
    statement:
      "For every two override trees base and next (including object↔leaf shape changes and unnormalized null/{} entries), applying diffPatch(base, next) to normalizeMine(base) under RFC merge-patch semantics reproduces normalizeMine(next); isEmptyPatch(diffPatch(base, next)) holds iff normalizeMine(base) equals normalizeMine(next); and unchanged leaves are omitted.",
    authority: "web/src/lib/notifications.ts:152-156; web/src/__tests__/notifications.test.ts:99-165",
    limits: "Tested on JSON-like override trees up to depth 2.",
  },
  histories: {
    arbitrary: historyArb,
    ...splitStates([
      "diff_object_to_leaf",
      "diff_empty_obj_to_leaf",
      "diff_leaf_to_object",
      "diff_object_deleted",
      "diff_empty_patch",
      "diff_non_empty_patch",
    ]),
    runs: 100,
    bases: 3,
    fixedSeeds: [20261205],
    constructed: [
      BUILT_DIFF_OBJECT_TO_LEAF,
      BUILT_DIFF_LEAF_TO_OBJECT_AND_DELETE,
      BUILT_DIFF_EMPTY,
    ],
  },
  model: (h) => runModel(h),
  reached: (_h, _t, exp) => exp.reachedStates,
  driver: runDriver,
  check: (_h, observations, exp): Verdict => {
    const obs = readObs(observations);
    const roundTrip = differs(
      "result:appliedPatch",
      "diff-patch-roundtrip",
      obs.appliedPatch,
      exp.normNext,
      "applying diffPatch(base, next) to normalizeMine(base) did not reproduce normalizeMine(next)",
    );
    if (roundTrip) return roundTrip;
    const emptyDiff = differs(
      "result:isEmptyPatch",
      "diff-patch-roundtrip",
      obs.emptyPatch,
      exp.sameNorm,
      "isEmptyPatch(diffPatch(base, next)) disagrees with normalized equality",
    );
    if (emptyDiff) return emptyDiff;
    if (obs.patchHasUnchanged !== false) {
      return violation(
        "result:minimalPatch",
        "diffPatch included an unchanged or redundant entry",
        "diff-patch-roundtrip",
        { actual: obs.patch, expected: "minimal patch without unchanged leaves or empty objects" },
      );
    }
    return pass;
  },
  calibrations: [
    {
      name: "rejects-dropped-leaf-on-object-to-leaf",
      law: "diff-patch-roundtrip",
      history: { constructed: "diff-object-to-leaf-and-empty-obj-to-leaf" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "result"
            ? { ...o, value: { ...(o.value as DriverObs), appliedPatch: {} } }
            : o,
        ),
    },
  ],
});

// ── Law 5: No throws on valid inputs ─────────────────────────────────────────

oracleProperty<NotifHistory, ModelExpected>({
  id: "notifications-no-throws",
  owns: [
    "src/lib/notifications.ts#getAt",
    "src/lib/notifications.ts#isOverridden",
    "src/lib/notifications.ts#normalizeMine",
    "src/lib/notifications.ts#mergeSettings",
    "src/lib/notifications.ts#setOverride",
    "src/lib/notifications.ts#clearOverride",
    "src/lib/notifications.ts#diffPatch",
    "src/lib/notifications.ts#isEmptyPatch",
    "src/lib/notifications.ts#fieldState",
  ],
  law: {
    statement:
      "For every valid defaults tree, override tree (including null, undefined, or non-object values), and dotted path string (including prototype property names), none of the nine owned override/patch functions throw.",
    authority: "web/src/lib/notifications.ts:81-187 public function signatures",
    limits: "Does not cover non-string paths or circular object references.",
  },
  histories: {
    arbitrary: historyArb,
    ...splitStates(["non_object_mine", "prototype_key_lookup"]),
    runs: 100,
    bases: 3,
    fixedSeeds: [20261205],
    constructed: [BUILT_NON_OBJ_AND_PROTO],
  },
  model: (h) => runModel(h),
  reached: (_h, _t, exp) => exp.reachedStates,
  driver: runDriver,
  check: (_h, observations): Verdict => {
    const obs = readObs(observations);
    return (
      differs("result:threw", "no-throws", obs.threw, null, "an owned notifications helper threw on valid input") ??
      pass
    );
  },
  calibrations: [
    {
      name: "rejects-unexpected-throw",
      law: "no-throws",
      history: { constructed: "non-object-mine-and-proto-key" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "result"
            ? { ...o, value: { ...(o.value as DriverObs), threw: "TypeError: boom" } }
            : o,
        ),
    },
  ],
});
