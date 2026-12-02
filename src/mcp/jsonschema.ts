// Minimal JSON Schema (2020-12 subset) validator for tool arguments. Covers exactly the keywords our own
// schemas use: type, properties, required, additionalProperties:false, enum, minimum, maximum, minLength,
// maxLength, pattern, items, minItems, maxItems. No $ref, no composition: our schemas avoid them on purpose.

export type JsonType = "object" | "array" | "string" | "integer" | "number" | "boolean" | "null";

export type JsonSchema = {
  type?: JsonType | JsonType[];
  description?: string;
  properties?: Record<string, JsonSchema>;
  required?: string[];
  additionalProperties?: boolean | JsonSchema;
  enum?: ReadonlyArray<string | number | boolean | null>;
  minimum?: number;
  maximum?: number;
  minLength?: number;
  maxLength?: number;
  pattern?: string;
  items?: JsonSchema;
  minItems?: number;
  maxItems?: number;
  default?: unknown;
  format?: string;
  [k: string]: unknown;
};

export interface SchemaIssue {
  path: string;
  problem: string;
}

function typeOf(v: unknown): string {
  if (v === null) return "null";
  if (Array.isArray(v)) return "array";
  if (typeof v === "number") return Number.isInteger(v) ? "integer" : "number";
  return typeof v;
}

/** Returns the first few problems; empty means valid. */
export function validate(schema: JsonSchema, value: unknown, path = "", out: SchemaIssue[] = []): SchemaIssue[] {
  if (out.length >= 5) return out;
  const at = path || "(arguments)";
  if (schema.type) {
    const t = typeOf(value);
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    const ok = types.some((x) => x === t || (x === "number" && t === "integer"));
    if (!ok) {
      out.push({ path: at, problem: `must be ${types.join(" or ")}, got ${t}` });
      return out;
    }
  }
  if (schema.enum && !schema.enum.includes(value as never)) {
    out.push({ path: at, problem: `must be one of: ${schema.enum.join(", ")}` });
    return out;
  }
  if (typeof value === "string") {
    const len = Array.from(value).length;
    if (schema.minLength !== undefined && len < schema.minLength) out.push({ path: at, problem: `must have at least ${schema.minLength} characters` });
    if (schema.maxLength !== undefined && len > schema.maxLength) out.push({ path: at, problem: `must have at most ${schema.maxLength} characters` });
    if (schema.pattern && !new RegExp(schema.pattern, "u").test(value)) out.push({ path: at, problem: `must match ${schema.pattern}` });
  }
  if (typeof value === "number") {
    if (schema.minimum !== undefined && value < schema.minimum) out.push({ path: at, problem: `must be >= ${schema.minimum}` });
    if (schema.maximum !== undefined && value > schema.maximum) out.push({ path: at, problem: `must be <= ${schema.maximum}` });
  }
  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) out.push({ path: at, problem: `must have at least ${schema.minItems} items` });
    if (schema.maxItems !== undefined && value.length > schema.maxItems) out.push({ path: at, problem: `must have at most ${schema.maxItems} items` });
    if (schema.items) value.forEach((v, i) => validate(schema.items as JsonSchema, v, `${path}[${i}]`, out));
  }
  if (value && typeof value === "object" && !Array.isArray(value)) {
    const obj = value as Record<string, unknown>;
    for (const r of schema.required ?? []) {
      if (obj[r] === undefined) out.push({ path: path ? `${path}.${r}` : r, problem: "is required" });
    }
    const props = schema.properties ?? {};
    for (const [k, v] of Object.entries(obj)) {
      const p = path ? `${path}.${k}` : k;
      const sub = props[k];
      if (sub) validate(sub, v, p, out);
      else if (schema.additionalProperties === false) out.push({ path: p, problem: "is not a known parameter" });
      else if (schema.additionalProperties && typeof schema.additionalProperties === "object") validate(schema.additionalProperties, v, p, out);
    }
  }
  return out;
}
