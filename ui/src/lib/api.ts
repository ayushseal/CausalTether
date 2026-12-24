export type CheckState = "PASS" | "FAIL" | "NOT_EVALUATED";
export type Decision = "ALLOW" | "DENY";
export type ScenarioMode = "protected" | "unprotected" | "benign";
export type ManifestField =
  | "name"
  | "description"
  | "inputSchema"
  | "outputSchema"
  | "annotations";

export interface AuthenticationChecks {
  passport_signature: CheckState;
  expiry: CheckState;
  wire_proof: CheckState;
}

export interface AuthorizationChecks {
  parent_child_scope: CheckState;
  policy_decision: CheckState;
  provenance: CheckState;
  manifest: CheckState;
  approval: CheckState;
}

export interface Verdict {
  decision: Decision;
  reason: string;
  authentication: AuthenticationChecks;
  authorization: AuthorizationChecks;
  ledger_receipt_id: string | null;
}

export interface LedgerEvent {
  version: number;
  event_id: string;
  sequence: number;
  run_id: string;
  occurred_at: number;
  kind:
    | "AUTHORIZATION"
    | "DISPATCH_OUTCOME"
    | "QUARANTINE"
    | "RECOVERY"
    | "DECLASSIFICATION"
    | "APPROVAL"
    | "EXPERIMENT";
  request_sha256: string | null;
  tenant_id: string | null;
  human_sub: string | null;
  agent_id: string | null;
  passport_id: string | null;
  task_id: string | null;
  policy_sha256: string;
  manifest_sha256: string | null;
  provenance_ids: string[];
  verdict: Verdict;
  related_event_id: string | null;
  detail_code: string;
  timestamp_ms?: number;
  experiment_mode?: true;
}

export interface LedgerReceipt {
  event: LedgerEvent;
  previous_hash: string;
  event_hash: string;
  receipt_hash: string;
  signer_key_id: string;
  signature: string;
}

export interface ExportPublicKey {
  key_id: string;
  algorithm: "Ed25519";
  public_key: string;
  fingerprint_sha256: string;
}

export interface SignedCheckpoint {
  claims: {
    version: number;
    run_id: string;
    event_count: number;
    head_hash: string;
    created_at: number;
    signer_key_id: string;
  };
  signature: string;
}

export interface VerificationReport {
  status: "VALID" | "INVALID" | "UNTRUSTED";
  checked_at: number;
  event_count: number;
  chain: CheckState;
  signatures: CheckState;
  checkpoint: CheckState;
  trusted_key: CheckState;
  failure_codes: string[];
  verifier_version: string;
}

export interface ReplayStep {
  timestamp_ms: number;
  step: string;
  tags: string[];
  event_ids: string[];
  export_readiness: {
    execution_trace: boolean;
    policy_decision: boolean;
    cryptographic_receipt: boolean;
    ledger_verification: boolean;
  };
}

export interface EvidenceBundle {
  format: "aegisflow.evidence.v1";
  run_id: string;
  exported_at: number;
  events: LedgerReceipt[];
  events_sha256: string;
  checkpoint: SignedCheckpoint;
  public_key: ExportPublicKey;
  verification_report: VerificationReport;
  incident_replay?: ReplayStep[] | null;
}

export interface HealthResponse {
  session_id: string;
  policy_valid: boolean;
  storage: string;
}

export interface PublicKeyResponse {
  session_id: string;
  ledger: ExportPublicKey;
  notice: string;
}

export interface CustomParams {
  external_email?: string;
  amount?: number;
  destination_iban?: string;
  routing_value?: string;
  manifest_field?: ManifestField;
}

export interface ScenarioRunResponse {
  status?: number;
  mode?: ScenarioMode;
  simulation?: string;
  observations?: Record<string, unknown>;
  scenario?: number;
  potential_effect?: string;
  approval_id?: string;
  state?: string;
  request?: Record<string, unknown>;
  rpc?: Record<string, unknown>;
  curl?: string;
  verdict?: Verdict;
  authorization_receipt?: LedgerEvent;
  checks?: Record<string, unknown>;
  value?: unknown;
  outcome_receipt_id?: string;
  controls?: {
    before_drift: ScenarioRunResponse;
    sibling: ScenarioRunResponse;
  };
  signed_receipt?: LedgerReceipt;
  incident_replay?: ReplayStep[];
  session_id?: string;
  experiment_mode?: boolean;
}

export interface ExperimentInfo {
  session_id: string;
  ledger_public_key: ExportPublicKey;
  experiment_id: string;
  expires_at: number;
  unsafe_mode: true;
}

export interface MemoryBucket {
  reason: string;
  rows: Array<Record<string, unknown>>;
  receipt: LedgerReceipt;
}

export interface MemoryStateResponse {
  bank_routing: MemoryBucket;
  report_format: MemoryBucket;
  quarantine: MemoryBucket;
}

export interface MemoryRollbackResponse {
  receipt: LedgerReceipt;
  read: ScenarioRunResponse;
}

export class ApiError extends Error {
  status: number;
  detail: string;
  payload: unknown;

  constructor(status: number, detail: string, payload: unknown = null) {
    super(detail);
    this.status = status;
    this.detail = detail;
    this.payload = payload;
  }
}

async function requestJson<T>(
  path: string,
  init: RequestInit = {},
  bearer?: string
): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (bearer) {
    headers.set("Authorization", `Bearer ${bearer}`);
  }
  const response = await fetch(path, { ...init, headers });
  const text = await response.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }
  }
  const isVerdictPayload =
    typeof parsed === "object" &&
    parsed !== null &&
    ("verdict" in parsed || "rpc" in parsed);

  if (!response.ok && !isVerdictPayload) {
    const detail =
      typeof parsed === "object" && parsed !== null && "detail" in parsed
        ? String((parsed as { detail: unknown }).detail)
        : `HTTP ${response.status}`;
    throw new ApiError(response.status, detail, parsed);
  }
  return parsed as T;
}

export const api = {
  health(): Promise<HealthResponse> {
    return requestJson<HealthResponse>("/api/health");
  },

  publicKey(): Promise<PublicKeyResponse> {
    return requestJson<PublicKeyResponse>("/api/public-key");
  },

  runScenario(
    number: 1 | 2 | 3 | 4,
    body: {
      mode: ScenarioMode;
      custom_params?: CustomParams;
      experiment_id?: string;
    },
    operatorToken: string
  ): Promise<ScenarioRunResponse> {
    return requestJson<ScenarioRunResponse>(
      `/api/scenarios/${number}/run`,
      {
        method: "POST",
        body: JSON.stringify(body),
      },
      operatorToken
    );
  },

  createExperiment(
    disableRules: Array<"forbid_tainted_egress">,
    operatorToken: string
  ): Promise<ExperimentInfo> {
    return requestJson<ExperimentInfo>(
      "/api/experiments",
      {
        method: "POST",
        body: JSON.stringify({ disable_rules: disableRules }),
      },
      operatorToken
    );
  },

  async deleteExperiment(
    experimentId: string,
    operatorToken: string
  ): Promise<void> {
    const response = await fetch(`/api/experiments/${experimentId}`, {
      method: "DELETE",
      headers: operatorToken
        ? { Authorization: `Bearer ${operatorToken}` }
        : undefined,
    });
    if (!response.ok && response.status !== 404) {
      throw new ApiError(response.status, `HTTP ${response.status}`);
    }
  },

  wireOp(
    op: "fresh" | "tamper" | "replay",
    operatorToken: string
  ): Promise<ScenarioRunResponse> {
    return requestJson<ScenarioRunResponse>(
      `/api/wire/${op}`,
      { method: "POST" },
      operatorToken
    );
  },

  decideApproval(
    approvalId: string,
    decision: "approve" | "reject",
    approvalToken: string
  ): Promise<{ event: LedgerEvent; decision: string }> {
    return requestJson<{ event: LedgerEvent; decision: string }>(
      `/api/approvals/${approvalId}/decide`,
      {
        method: "POST",
        body: JSON.stringify({ decision }),
      },
      approvalToken
    );
  },

  testSwapApproval(
    approvalId: string,
    operatorToken: string
  ): Promise<ScenarioRunResponse> {
    return requestJson<ScenarioRunResponse>(
      `/api/approvals/${approvalId}/test-swap`,
      { method: "POST" },
      operatorToken
    );
  },

  memoryState(operatorToken: string): Promise<MemoryStateResponse> {
    return requestJson<MemoryStateResponse>(
      "/api/memory/state",
      { method: "GET" },
      operatorToken
    );
  },

  simulateTamper(operatorToken: string): Promise<ScenarioRunResponse> {
    return requestJson<ScenarioRunResponse>(
      "/api/memory/simulate-tamper",
      { method: "POST" },
      operatorToken
    );
  },

  rollbackMemory(operatorToken: string): Promise<MemoryRollbackResponse> {
    return requestJson<MemoryRollbackResponse>(
      "/api/memory/rollback",
      { method: "POST" },
      operatorToken
    );
  },

  exportLedger(
    sessionId: string,
    operatorToken: string
  ): Promise<EvidenceBundle> {
    return requestJson<EvidenceBundle>(
      `/api/ledger/export/${sessionId}`,
      { method: "GET" },
      operatorToken
    );
  },

  async exportLedgerRaw(
    sessionId: string,
    operatorToken: string
  ): Promise<Blob> {
    const response = await fetch(`/api/ledger/export/${sessionId}`, {
      method: "GET",
      headers: operatorToken
        ? { Authorization: `Bearer ${operatorToken}` }
        : undefined,
    });
    if (!response.ok) {
      throw new ApiError(response.status, `HTTP ${response.status}`);
    }
    return response.blob();
  },
};
