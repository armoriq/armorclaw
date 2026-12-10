type LoggerLike = {
  debug?: (message: string) => void;
  info?: (message: string) => void;
  warn?: (message: string) => void;
  error?: (message: string) => void;
  log?: (message: string) => void;
};

export type CsrgProofHeaders = {
  path?: string;
  proof?: unknown;
  valueDigest?: string;
};

export type VerifyStepResponse = {
  allowed: boolean;
  reason: string;
  verification_source?: string;
  node_hash?: string;
  csrg_path?: string;
  csrg_merkle_root?: string;
  step: {
    step_index: number;
    action: string;
    params: Record<string, unknown>;
  };
  execution_state: {
    plan_id: string;
    intent_reference: string;
    executed_steps: number[];
    current_step: number;
    total_steps: number;
    status: string;
    is_completed: boolean;
  };
};

export type CreateAuditLogDto = {
  token: string;
  plan_id?: string;
  step_index: number;
  action: string;
  tool: string;
  input: unknown;
  output: unknown;
  status: "success" | "failed";
  error_message?: string;
  duration_ms: number;
  executed_at: string;
  is_delegated?: boolean;
  delegated_by?: string;
  delegated_to?: string;
  delegation_token_id?: string;
};

export type AuditLogResponse = {
  audit_id: string;
  iap_audit_index?: number;
  iap_commitment?: string;
  iap_sync_status: string;
};

type IapVerificationOptions = {
  iapBaseUrl?: string;
  requireCsrgProofs?: boolean;
  timeoutMs?: number;
  logger?: LoggerLike;
  /** Sent as X-API-Key. Without it the backend rejects audit writes with 401. */
  apiKey?: string;
};

type JsonResponse<T> = {
  ok: boolean;
  status: number;
  data: T | null;
  text: string;
};

const DEFAULT_BACKEND_URL = "https://api.armoriq.ai";

function resolveIapBaseUrl(fallback?: string): string {
  const configured = process.env.IAP_BACKEND_URL || process.env.CONMAP_AUTO_URL;
  if (configured) {
    return configured;
  }
  return fallback || DEFAULT_BACKEND_URL;
}

function createLogger(logger?: LoggerLike): Required<LoggerLike> {
  const fallback = logger ?? {};
  const log = fallback.log ?? (() => {});
  return {
    debug: fallback.debug ?? fallback.info ?? log,
    info: fallback.info ?? log,
    warn: fallback.warn ?? log,
    error: fallback.error ?? log,
    log,
  };
}

async function postJson<T>(
  url: string,
  payload: Record<string, unknown>,
  timeoutMs: number,
  apiKey?: string,
): Promise<JsonResponse<T>> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        // Without this the backend answers 401 "API key is required". Audit
        // logging failed silently for exactly that reason: the call is
        // fire-and-forget, so nothing surfaced to the user and the compliance
        // trail simply did not exist.
        ...(apiKey ? { "X-API-Key": apiKey } : {}),   
      },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
    const text = await response.text();
    let data: T | null = null;
    if (text) {
      try {
        data = JSON.parse(text) as T;
      } catch {
        data = null;
      }
    }
    return {
      ok: response.ok,
      status: response.status,
      data,
      text,
    };
  } finally {
    clearTimeout(timeout);
  }
}

export class IAPVerificationService {
  /** Last announced endpoint summary, so identical re-inits stay quiet. */
  private static lastAnnounced = "";
  private readonly logger: Required<LoggerLike>;
  private readonly iapBaseUrl: string;
  private readonly requireCsrgProofs: boolean;
  private readonly timeoutMs: number;
  private readonly apiKey: string | undefined;

  constructor(options: IapVerificationOptions = {}) {
    this.logger = createLogger(options.logger);
    this.iapBaseUrl = resolveIapBaseUrl(options.iapBaseUrl);
    this.requireCsrgProofs =
      options.requireCsrgProofs ??
      (process.env.REQUIRE_CSRG_PROOFS ?? "true").toLowerCase() === "true";
    this.timeoutMs = options.timeoutMs ?? 30000;
    this.apiKey = options.apiKey;

    if (!options.iapBaseUrl && this.iapBaseUrl.includes("localhost")) {
      this.logger.warn(
        `IAP_BACKEND_URL not set; defaulting to local backend at ${this.iapBaseUrl}`,
      );
    }
    // One service is constructed per agent scope, so this used to print four
    // identical lines several times per gateway start and again on every
    // inbound message. It is startup state, not an event: say it once, on one
    // line, and only when it changes.
    const summary =
      `IAP ${this.iapBaseUrl}` +
      ` | proofs=${this.requireCsrgProofs ? "required" : "optional"}`;
    if (summary !== IAPVerificationService.lastAnnounced) {
      IAPVerificationService.lastAnnounced = summary;
      this.logger.info(`armoriq: ${summary}`);
    }
  }

  /**
   * Verify step with IAP service
   */
  async verifyStep(
    token: string,
    csrgProofs?: CsrgProofHeaders,
    toolName?: string,
  ): Promise<VerifyStepResponse> {
    this.logger.debug("Calling IAP verify-step endpoint...");

    const payload: Record<string, unknown> = { token };

    if (csrgProofs?.path) {
      payload.path = csrgProofs.path;
      const stepMatch = csrgProofs.path.match(/\/steps\/\[(\d+)\]/);
      if (stepMatch) {
        payload.step_index = Number.parseInt(stepMatch[1] ?? "0", 10);
      }
    }
    if (toolName) {
      payload.tool_name = toolName;
    }
    if (csrgProofs?.proof && Array.isArray(csrgProofs.proof)) {
      payload.proof = csrgProofs.proof;
    }
    if (csrgProofs?.valueDigest) {
      payload.context = {
        csrg_value_digest: csrgProofs.valueDigest,
        proof_source: "client",
      };
    }

    const response = await postJson<VerifyStepResponse>(
      `${this.iapBaseUrl}/iap/verify-step`,
      payload,
      this.timeoutMs,
      this.apiKey,
    );

    if (response.ok && response.data) {
      this.logger.debug(
        `IAP verify-step responded: ${response.data.allowed ? "ALLOWED" : "DENIED"} reason=${response.data.reason}`,
      );
      return response.data;
    }

    if (response.data) {
      return response.data;
    }

    throw new Error(
      response.text
        ? `IAP verify-step failed: ${response.text}`
        : `IAP verify-step failed with status ${response.status}`,
    );
  }

  csrgProofsRequired(): boolean {
    return this.requireCsrgProofs;
  }

  /**
   * Create audit log in IAP service
   */
  async createAuditLog(dto: CreateAuditLogDto): Promise<AuditLogResponse> {
    this.logger.debug("Calling IAP audit endpoint...");
    this.logger.debug(`Payload: ${JSON.stringify(dto, null, 2)}`);

    const response = await postJson<AuditLogResponse>(
      `${this.iapBaseUrl}/iap/audit`,
      dto as unknown as Record<string, unknown>,
      this.timeoutMs,
      this.apiKey,
    );

    if (!response.ok || !response.data) {
      const message = response.text
        ? `IAP audit creation failed: ${response.text}`
        : `IAP audit creation failed with status ${response.status}`;
      this.logger.error(message);
      throw new Error(message);
    }

    this.logger.info(`IAP audit log created: ${response.data.audit_id}`);
    return response.data;
  }
}
