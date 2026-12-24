import { Check, Copy, ShieldAlert, Terminal } from "lucide-react";
import { useState } from "react";
import type { ScenarioRunResponse } from "../../lib/api";
import {
  decodeBase64UrlJson,
  findFirstByteDiffIndex,
  parseCurlWire,
} from "../../lib/wire";
import { SemanticPill } from "../common/StatusBadge";

interface WireCurlPanelProps {
  runResult: ScenarioRunResponse | null;
  previousWireBody: string | null;
  lastWireOp: "fresh" | "tamper" | "replay" | null;
  busy: boolean;
  highlighted: boolean;
  onWireOp: (op: "fresh" | "tamper" | "replay") => void;
}

export function WireCurlPanel({
  runResult,
  previousWireBody,
  lastWireOp,
  busy,
  highlighted,
  onWireOp,
}: WireCurlPanelProps) {
  const [decodeHeaders, setDecodeHeaders] = useState(false);
  const [showHeaders, setShowHeaders] = useState(false);
  const [copiedCurl, setCopiedCurl] = useState(false);

  const parsedWire = runResult?.curl ? parseCurlWire(runResult.curl) : null;
  const currentBody = parsedWire?.rawBody ?? "";
  const diffIndex =
    lastWireOp === "tamper" && previousWireBody && currentBody
      ? findFirstByteDiffIndex(previousWireBody, currentBody)
      : null;

  const copyCurl = async () => {
    if (!runResult?.curl) return;
    try {
      await navigator.clipboard.writeText(runResult.curl);
      setCopiedCurl(true);
      window.setTimeout(() => setCopiedCurl(false), 1800);
    } catch {
      // Clipboard blocked
    }
  };

  return (
    <section
      id="raw-wire-inspector"
      className={`glass-panel flex h-full min-w-0 flex-col rounded-panel ${
        highlighted ? "border-accent-line" : ""
      }`}
    >
      {/* Header matching mockup Raw Wire & cURL Inspector */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-rule px-4 py-3">
        <div className="flex items-center gap-2">
          <Terminal className="h-4 w-4 text-accent" aria-hidden="true" />
          <h3 className="text-sm font-medium text-ink">
            Raw Wire &amp; cURL Inspector
          </h3>
          {runResult?.status !== undefined && (
            <SemanticPill
              tone={runResult.status === 200 ? "ok" : "bad"}
              label={`HTTP ${runResult.status}`}
            />
          )}
        </div>

        {parsedWire && (
          <button
            type="button"
            onClick={() => setShowHeaders((v) => !v)}
            className="font-mono text-xs text-cool hover:underline"
          >
            {showHeaders ? "Hide wire headers" : "Wire headers"}
          </button>
        )}
      </div>

      {/* Interactive Wire Operations Bar */}
      <div className="flex flex-wrap items-center gap-2 border-b border-rule bg-paper-3 px-4 py-2.5">
        <button
          type="button"
          disabled={busy || !parsedWire}
          onClick={() => onWireOp("replay")}
          className="btn-nowrap rounded-control border border-accent-line bg-accent-soft px-2.5 py-1.5 text-xs font-medium text-accent transition-colors duration-150 ease-console hover:border-accent disabled:opacity-40"
        >
          Replay (409)
        </button>
        <button
          type="button"
          disabled={busy || !parsedWire}
          onClick={() => onWireOp("tamper")}
          className="btn-nowrap rounded-control border border-bad-line bg-bad-soft px-2.5 py-1.5 text-xs font-medium text-bad transition-colors duration-150 ease-console hover:border-bad disabled:opacity-40"
        >
          Tamper 1 Byte (401)
        </button>
        <button
          type="button"
          disabled={busy || !parsedWire}
          onClick={() => onWireOp("fresh")}
          className="btn-nowrap rounded-control border border-accent bg-accent px-2.5 py-1.5 text-xs font-semibold text-accent-ink transition-colors duration-150 ease-console hover:bg-transparent hover:text-accent disabled:opacity-40"
        >
          Fresh Request
        </button>
      </div>

      <div className="flex-1 space-y-3 p-4">
        {!parsedWire ? (
          <div className="glass-well rounded-panel p-5 text-xs leading-relaxed text-ink-muted">
            Run any protected or benign scenario on the left rail to capture its
            canonical RFC 8785 JSON body, detached Ed25519 wire proofs, and
            reproducible curl frame.
          </div>
        ) : (
          <>
            {diffIndex !== null && (
              <div className="flex items-start gap-2 rounded-control border border-bad-line bg-bad-soft px-3 py-2 font-mono text-xs text-bad">
                <ShieldAlert
                  className="mt-0.5 h-3.5 w-3.5 shrink-0"
                  aria-hidden="true"
                />
                <span>
                  1-byte mutation at offset {diffIndex}:{" "}
                  <code className="text-ink">
                    {previousWireBody?.slice(
                      Math.max(0, diffIndex - 8),
                      diffIndex + 8
                    )}
                  </code>{" "}
                  changed to{" "}
                  <code className="underline">
                    {currentBody.slice(
                      Math.max(0, diffIndex - 8),
                      diffIndex + 8
                    )}
                  </code>{" "}
                  (body_sha256 mismatch yields HTTP 401).
                </span>
              </div>
            )}

            {showHeaders && (
              <div className="glass-well rounded-panel p-3.5">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-ink-muted">
                    Detached wire headers
                  </span>
                  <button
                    type="button"
                    onClick={() => setDecodeHeaders((d) => !d)}
                    className="text-xs font-medium text-cool hover:underline"
                  >
                    {decodeHeaders ? "Hide claims" : "Decode claims"}
                  </button>
                </div>
                <div className="mt-2 max-h-40 space-y-1.5 overflow-auto font-mono text-xs">
                  {Object.entries(parsedWire.headers).map(([key, value]) => (
                    <div key={key} className="break-all">
                      <span className="text-ok">{key}: </span>
                      <span className="text-ink-2">{value}</span>
                      {decodeHeaders &&
                        (key.toLowerCase() === "aegis-passport" ||
                          key.toLowerCase() === "aegis-proof") && (
                          <pre className="mt-1.5 overflow-auto rounded-control border border-rule bg-paper-3 p-2 text-xs text-ink-muted">
                            <code>
                              {JSON.stringify(
                                decodeBase64UrlJson(value),
                                null,
                                2
                              )}
                            </code>
                          </pre>
                        )}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Canonical RFC 8785 body block */}
            <div className="glass-well rounded-panel p-3.5">
              <div className="mb-2 flex items-center justify-between gap-2 text-xs text-ink-muted">
                <span>
                  Canonical RFC 8785 ({currentBody.length} bytes)
                </span>
                {runResult?.authorization_receipt?.request_sha256 && (
                  <span className="truncate font-mono text-ok">
                    sha256:{" "}
                    {runResult.authorization_receipt.request_sha256.slice(
                      0,
                      14
                    )}
                    …
                  </span>
                )}
              </div>
              {diffIndex !== null ? (
                <pre className="max-h-44 overflow-auto whitespace-pre-wrap break-all font-mono text-xs leading-relaxed text-ink">
                  <span>{currentBody.slice(0, diffIndex)}</span>
                  <mark className="bg-bad px-0.5 text-accent-ink">
                    {currentBody[diffIndex] ?? ""}
                  </mark>
                  <span>{currentBody.slice(diffIndex + 1)}</span>
                </pre>
              ) : (
                <pre className="max-h-44 overflow-auto font-mono text-xs leading-relaxed text-ok">
                  <code>{parsedWire.prettyBody}</code>
                </pre>
              )}
            </div>

            {/* Reproducible curl command */}
            {runResult?.curl && (
              <div className="glass-well rounded-panel p-3.5">
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="font-mono text-xs text-ink-muted">
                    $ curl reproducible frame
                  </span>
                  <button
                    type="button"
                    onClick={copyCurl}
                    className="inline-flex items-center gap-1 font-mono text-xs text-ink hover:text-accent"
                  >
                    {copiedCurl ? (
                      <>
                        <Check className="h-3 w-3 text-ok" aria-hidden="true" />
                        <span className="text-ok">Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" aria-hidden="true" />
                        <span>Copy</span>
                      </>
                    )}
                  </button>
                </div>
                <pre className="max-h-28 overflow-auto break-all whitespace-pre-wrap font-mono text-xs text-accent">
                  <code>{runResult.curl}</code>
                </pre>
              </div>
            )}
          </>
        )}
      </div>
    </section>
  );
}
