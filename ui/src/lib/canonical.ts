/**
 * RFC 8785 integer-only canonical JSON encoder matching packages/passport/canonical.py.
 * Object keys sort by UTF-16 code units (matching Python's `utf-16-be`).
 */
export function canonicalJson(value: unknown): string {
  const parts: string[] = [];

  function encode(item: unknown, depth: number): void {
    if (depth > 32) {
      throw new Error("JSON depth limit exceeded");
    }
    if (item === null) {
      parts.push("null");
    } else if (typeof item === "boolean") {
      parts.push(item ? "true" : "false");
    } else if (typeof item === "number") {
      if (!Number.isInteger(item) || !Number.isSafeInteger(item)) {
        throw new Error("Only safe integers are allowed in canonical profile");
      }
      parts.push(Object.is(item, -0) ? "0" : String(item));
    } else if (typeof item === "string") {
      parts.push(JSON.stringify(item));
    } else if (Array.isArray(item)) {
      parts.push("[");
      for (let i = 0; i < item.length; i += 1) {
        if (i > 0) parts.push(",");
        encode(item[i], depth + 1);
      }
      parts.push("]");
    } else if (typeof item === "object") {
      const record = item as Record<string, unknown>;
      const keys = Object.keys(record).filter((k) => record[k] !== undefined);
      keys.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      parts.push("{");
      for (let i = 0; i < keys.length; i += 1) {
        const key = keys[i]!;
        if (i > 0) parts.push(",");
        parts.push(JSON.stringify(key));
        parts.push(":");
        encode(record[key], depth + 1);
      }
      parts.push("}");
    } else {
      throw new Error(`Unsupported canonical value type: ${typeof item}`);
    }
  }

  encode(value, 1);
  return parts.join("");
}

export function utf8Bytes(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

export async function sha256Hex(data: string | Uint8Array): Promise<string> {
  const bytes = typeof data === "string" ? utf8Bytes(data) : data;
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy.buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function decodeBase64Url(input: string): Uint8Array {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padding = "=".repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(normalized + padding);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}
