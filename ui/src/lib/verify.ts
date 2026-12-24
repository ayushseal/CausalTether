import * as ed25519 from "@noble/ed25519";
import type { EvidenceBundle, ExportPublicKey } from "./api";
import { canonicalJson, decodeBase64Url, sha256Hex, utf8Bytes } from "./canonical";

export interface BrowserReceiptStatus {
  sequence: number;
  event_id: string;
  kind: string;
  decision: "ALLOW" | "DENY";
  reason: string;
  chainOk: boolean;
  signatureOk: boolean;
  errorCode: string | null;
}

export interface BrowserVerificationResult {
  status: "VALID" | "INVALID" | "UNTRUSTED";
  chain: "PASS" | "FAIL";
  signatures: "PASS" | "FAIL";
  checkpoint: "PASS" | "FAIL";
  trustedKey: "PASS" | "FAIL";
  failureCodes: string[];
  receiptStatuses: BrowserReceiptStatus[];
  firstFailedSequence: number | null;
  verifiedAtIso: string;
}

const GENESIS_HASH = "0".repeat(64);

export async function verifyBundleInBrowser(
  bundle: EvidenceBundle,
  trustedKey: ExportPublicKey | null
): Promise<BrowserVerificationResult> {
  const failureCodes: string[] = [];
  let chainOk = true;
  let signaturesOk = true;
  let checkpointOk = true;
  let trustedKeyOk = true;
  let firstFailedSequence: number | null = null;
  const receiptStatuses: BrowserReceiptStatus[] = [];

  let pubKeyBytes: Uint8Array | null = null;
  try {
    pubKeyBytes = decodeBase64Url(bundle.public_key.public_key);
    const computedFp = await sha256Hex(pubKeyBytes);
    if (computedFp !== bundle.public_key.fingerprint_sha256) {
      trustedKeyOk = false;
      failureCodes.push("KEY_FINGERPRINT_MISMATCH");
    }
    if (
      !trustedKey ||
      trustedKey.public_key !== bundle.public_key.public_key ||
      trustedKey.fingerprint_sha256 !== bundle.public_key.fingerprint_sha256
    ) {
      trustedKeyOk = false;
      failureCodes.push("UNTRUSTED_KEY");
    }
  } catch {
    trustedKeyOk = false;
    failureCodes.push("INVALID_TRUST_ANCHOR");
  }

  let expectedPrev = GENESIS_HASH;
  for (let idx = 0; idx < bundle.events.length; idx += 1) {
    const receipt = bundle.events[idx]!;
    let itemChainOk = true;
    let itemSigOk = true;
    let itemError: string | null = null;

    if (receipt.event.sequence !== idx + 1) {
      itemChainOk = false;
      itemError = "SEQUENCE_MISMATCH";
    } else if (receipt.event.run_id !== bundle.run_id) {
      itemChainOk = false;
      itemError = "RUN_MISMATCH";
    } else if (receipt.previous_hash !== expectedPrev) {
      itemChainOk = false;
      itemError = "PREVIOUS_HASH_MISMATCH";
    } else {
      try {
        const computedEventHash = await sha256Hex(canonicalJson(receipt.event));
        if (computedEventHash !== receipt.event_hash) {
          itemChainOk = false;
          itemError = "EVENT_HASH_MISMATCH";
        } else {
          const receiptPayload = canonicalJson({
            domain: "aegisflow.ledger.v1",
            event_hash: receipt.event_hash,
            previous_hash: receipt.previous_hash,
            sequence: receipt.event.sequence,
            run_id: receipt.event.run_id,
            signer_key_id: receipt.signer_key_id,
          });
          const computedReceiptHash = await sha256Hex(receiptPayload);
          if (computedReceiptHash !== receipt.receipt_hash) {
            itemChainOk = false;
            itemError = "RECEIPT_HASH_MISMATCH";
          } else if (pubKeyBytes) {
            const sigOk = await ed25519.verifyAsync(
              decodeBase64Url(receipt.signature),
              utf8Bytes(receiptPayload),
              pubKeyBytes
            );
            if (!sigOk) {
              itemSigOk = false;
              itemError = "INVALID_RECEIPT_SIGNATURE";
            }
          } else {
            itemSigOk = false;
            itemError = "UNTRUSTED_KEY";
          }
        }
      } catch {
        itemChainOk = false;
        itemError = "NON_CANONICAL_JSON";
      }
    }

    if ((!itemChainOk || !itemSigOk) && firstFailedSequence === null) {
      firstFailedSequence = receipt.event.sequence;
    }
    if (!itemChainOk) chainOk = false;
    if (!itemSigOk) signaturesOk = false;
    if (itemError && !failureCodes.includes(itemError)) {
      failureCodes.push(itemError);
    }

    receiptStatuses.push({
      sequence: receipt.event.sequence,
      event_id: receipt.event.event_id,
      kind: receipt.event.kind,
      decision: receipt.event.verdict.decision,
      reason: receipt.event.verdict.reason,
      chainOk: itemChainOk,
      signatureOk: itemSigOk,
      errorCode: itemError,
    });
    expectedPrev = receipt.receipt_hash;
  }

  try {
    const eventsHash = await sha256Hex(canonicalJson(bundle.events));
    if (eventsHash !== bundle.events_sha256) {
      chainOk = false;
      failureCodes.push("EVENTS_HASH_MISMATCH");
    }
  } catch {
    chainOk = false;
    failureCodes.push("EVENTS_HASH_MISMATCH");
  }

  const headHash =
    bundle.events.length > 0
      ? bundle.events[bundle.events.length - 1]!.receipt_hash
      : GENESIS_HASH;
  const cp = bundle.checkpoint.claims;
  if (
    cp.run_id !== bundle.run_id ||
    cp.event_count !== bundle.events.length ||
    cp.head_hash !== headHash ||
    cp.signer_key_id !== bundle.public_key.key_id
  ) {
    checkpointOk = false;
    failureCodes.push("CHECKPOINT_MISMATCH");
  } else if (pubKeyBytes) {
    try {
      const cpPayload = canonicalJson({
        domain: "aegisflow.checkpoint.v1",
        claims: cp,
      });
      const validCp = await ed25519.verifyAsync(
        decodeBase64Url(bundle.checkpoint.signature),
        utf8Bytes(cpPayload),
        pubKeyBytes
      );
      if (!validCp) {
        checkpointOk = false;
        failureCodes.push("INVALID_CHECKPOINT_SIGNATURE");
      }
    } catch {
      checkpointOk = false;
      failureCodes.push("INVALID_CHECKPOINT_SIGNATURE");
    }
  }

  const status: BrowserVerificationResult["status"] =
    chainOk && signaturesOk && checkpointOk && trustedKeyOk
      ? "VALID"
      : !trustedKeyOk && chainOk && signaturesOk && checkpointOk
        ? "UNTRUSTED"
        : "INVALID";

  return {
    status,
    chain: chainOk ? "PASS" : "FAIL",
    signatures: signaturesOk ? "PASS" : "FAIL",
    checkpoint: checkpointOk ? "PASS" : "FAIL",
    trustedKey: trustedKeyOk ? "PASS" : "FAIL",
    failureCodes,
    receiptStatuses,
    firstFailedSequence,
    verifiedAtIso: new Date().toISOString(),
  };
}

/**
 * Mutate a single byte in a cloned local copy of the bundle without touching the server.
 */
export function tamperOneByteLocalCopy(bundle: EvidenceBundle): EvidenceBundle {
  const clone = JSON.parse(JSON.stringify(bundle)) as EvidenceBundle;
  if (clone.events.length > 0) {
    const first = clone.events[0]!;
    const code = first.event.detail_code;
    first.event.detail_code =
      code.length > 0 ? (code[0] === "X" ? "Y" : "X") + code.slice(1) : "X";
  }
  return clone;
}
