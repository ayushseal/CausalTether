/**
 * Parse headers and canonical request body from backend-generated curl commands
 * (matching shlex.quote formatting in packages/mcp_proxy/workbench.py).
 */
export interface ParsedWire {
  headers: Record<string, string>;
  rawBody: string;
  prettyBody: string;
}

function unquoteShellArg(token: string): string {
  if (token.startsWith("'") && token.endsWith("'") && token.length >= 2) {
    return token.slice(1, -1).replace(/'\"'\"'/g, "'");
  }
  return token;
}

function tokenizeShell(command: string): string[] {
  const tokens: string[] = [];
  let i = 0;
  const len = command.length;
  while (i < len) {
    while (i < len && command[i] === " ") i += 1;
    if (i >= len) break;
    let current = "";
    while (i < len && command[i] !== " ") {
      const ch = command[i]!;
      if (ch === "'") {
        const end = command.indexOf("'", i + 1);
        if (end === -1) {
          current += command.slice(i);
          i = len;
        } else {
          current += command.slice(i, end + 1);
          i = end + 1;
        }
      } else if (ch === '"') {
        i += 1;
        while (i < len && command[i] !== '"') {
          current += command[i];
          i += 1;
        }
        i += 1;
      } else {
        current += ch;
        i += 1;
      }
    }
    tokens.push(current);
  }
  return tokens;
}

export function parseCurlWire(curl: string | undefined): ParsedWire | null {
  if (!curl) return null;
  const tokens = tokenizeShell(curl);
  const headers: Record<string, string> = {};
  let rawBody = "";
  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i]!;
    if (tok === "-H" && i + 1 < tokens.length) {
      const header = unquoteShellArg(tokens[i + 1]!);
      const colon = header.indexOf(":");
      if (colon !== -1) {
        headers[header.slice(0, colon).trim()] = header.slice(colon + 1).trim();
      }
      i += 1;
    } else if (tok === "--data-binary" && i + 1 < tokens.length) {
      rawBody = unquoteShellArg(tokens[i + 1]!);
      i += 1;
    }
  }
  let prettyBody = rawBody;
  try {
    prettyBody = JSON.stringify(JSON.parse(rawBody), null, 2);
  } catch {
    // Keep rawBody as-is when intentionally malformed
  }
  return { headers, rawBody, prettyBody };
}

export function findFirstByteDiffIndex(a: string, b: string): number | null {
  const minLen = Math.min(a.length, b.length);
  for (let i = 0; i < minLen; i += 1) {
    if (a[i] !== b[i]) return i;
  }
  if (a.length !== b.length) return minLen;
  return null;
}

export function decodeBase64UrlJson(token: string): Record<string, unknown> | null {
  try {
    const normalized = token.replace(/-/g, "+").replace(/_/g, "/");
    const pad = "=".repeat((4 - (normalized.length % 4)) % 4);
    const bytes = Uint8Array.from(atob(normalized + pad), (c) => c.charCodeAt(0));
    const text = new TextDecoder().decode(bytes);
    return JSON.parse(text) as Record<string, unknown>;
  } catch {
    return null;
  }
}
