type LoggerLike = {
  debug?: (message: string) => void;
  info?: (message: string) => void;
  warn?: (message: string) => void;
  error?: (message: string) => void;
  log?: (message: string) => void;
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
  private readonly timeoutMs: number;
  private readonly apiKey: string | undefined;

  constructor(options: IapVerificationOptions = {}) {
    this.logger = createLogger(options.logger);
    this.iapBaseUrl = resolveIapBaseUrl(options.iapBaseUrl);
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
    const summary = `IAP ${this.iapBaseUrl}`;
    if (summary !== IAPVerificationService.lastAnnounced) {
      IAPVerificationService.lastAnnounced = summary;
      this.logger.info(`armoriq: ${summary}`);
    }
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
