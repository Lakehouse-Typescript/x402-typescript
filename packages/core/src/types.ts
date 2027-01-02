export type JsonObject = Record<string, unknown>;
export type Network = `${string}:${string}`;
export type PaymentFlow = "authorization" | "upfront" | "escrow";

export interface ResourceInfo {
  url: string;
  description?: string;
  mimeType?: string;
  serviceName?: string;
  tags?: string[];
  iconUrl?: string;
}

export interface PaymentRequirements {
  scheme: string;
  network: Network;
  amount: string;
  asset: string;
  payTo: string;
  /** Seconds the buyer has to pay. `cloudflare:*` terms may leave it out or use 0, which promises nothing. */
  maxTimeoutSeconds: number;
  extra?: JsonObject;
}

export interface PaymentRequired {
  x402Version: 2;
  error?: string;
  resource: ResourceInfo;
  accepts: PaymentRequirements[];
  extensions?: JsonObject;
}

export interface PaymentPayload {
  x402Version: 2;
  resource?: ResourceInfo;
  accepted: PaymentRequirements;
  payload: JsonObject;
  extensions?: JsonObject;
}

export interface LegacyRequirements {
  scheme: string;
  network: string;
  maxAmountRequired: string;
  asset: string;
  payTo: string;
  resource: string;
  description: string;
  mimeType?: string;
  outputSchema?: JsonObject | null;
  maxTimeoutSeconds: number;
  extra?: JsonObject;
}

export interface LegacyPaymentRequired {
  x402Version: 1;
  error: string;
  accepts: LegacyRequirements[];
}

export interface LegacyPaymentPayload {
  x402Version: 1;
  scheme: string;
  network: string;
  payload: JsonObject;
}

export type RequiredMessage = PaymentRequired | LegacyPaymentRequired;
export type PaymentMessage = PaymentPayload | LegacyPaymentPayload;

export interface VerifyResult {
  isValid: boolean;
  invalidReason?: string;
  invalidMessage?: string;
  payer?: string;
  extensions?: JsonObject;
  extra?: JsonObject;
  /** Extension outcomes meant for the resource server only. They are never forwarded to the buyer. */
  extensionResponses?: JsonObject;
}

export interface Settlement {
  success: boolean;
  transaction: string;
  network: string;
  payer?: string;
  amount?: string;
  errorReason?: string;
  errorMessage?: string;
  extensions?: JsonObject;
  extra?: JsonObject;
  asset?: string;
  /** Extension outcomes meant for the resource server only. They are never forwarded to the buyer. */
  extensionResponses?: JsonObject;
}

export interface SupportedKind {
  x402Version: number;
  scheme: string;
  /** A CAIP-2 identifier for version 2, or a legacy name such as `base-sepolia` for version 1. */
  network: string;
  extra?: JsonObject;
}

export interface Supported {
  kinds: SupportedKind[];
  extensions: string[];
  signers: Record<string, string[]>;
}

export interface PaymentContext {
  requirements: PaymentRequirements;
  method: string;
  flow: PaymentFlow;
}

export interface CreateContext extends PaymentContext {
  resource: ResourceInfo;
  extensions?: JsonObject;
  version: 1 | 2;
  verifiedRequestBindings?: readonly { profile: string; hash: string }[];
  /** Report "pending" before submitting funds, then a definitive outcome if known. */
  reportSubmission?: (status: "pending" | "paid" | "unpaid") => void;
}

export interface CreatedPayment {
  payload: JsonObject;
  extensions?: JsonObject;
}

export interface HttpRequestEvidence {
  type: "http:1";
  method: string;
  url: string;
  headers: Record<string, string>;
}

export interface VerifyContext extends PaymentContext {
  payment: PaymentPayload;
  requestEvidence?: HttpRequestEvidence;
}

export interface SettleContext extends VerifyContext {
  amount?: string;
  phase?: SettlementPhase;
  verification?: VerifyResult;
}

export interface MethodDefinition {
  defaultFlow: PaymentFlow;
  flows: readonly PaymentFlow[];
}

export interface Mechanism {
  scheme: string;
  network: string;
  defaultMethod: string;
  deliveryMethod?: string;
  methods: Readonly<Record<string, MethodDefinition>>;
  implicitFlow?: boolean;
  /** Codes the scheme defines for terms that core refuses before the mechanism runs. */
  errorCodes?: {
    /** An unsupported transfer method. A function can tell methods the scheme defines from unknown ones. */
    method?: string | ((method: unknown) => string);
    /** An unsupported payment flow, or one that has to be stated and is not. */
    flow?: string;
    /** A settlement above the amount the buyer signed. */
    amount?: string;
  };
  dynamicExtra?: readonly string[];
  requiresResourceBinding?: readonly string[];
  validatePaymentBinding?(payment: PaymentPayload, requirements: PaymentRequirements): void;
  /** Resource servers call this before anything else happens. It refuses payloads that only the server may send to the facilitator. */
  validateClientPayload?(payload: JsonObject): void;
  /** Turn a facilitator quote into terms for a second request. Return undefined for an unrelated settlement. */
  resolveQuote?(requirements: PaymentRequirements, payment: PaymentPayload, settlement: Settlement): PaymentRequirements | undefined;
  prepareRequired?(requirements: PaymentRequirements): Promise<PaymentRequirements>;
  /** True when create only prepares a payload or reports every submission through reportSubmission. */
  tracksSubmission?: boolean;
  create?(context: CreateContext): Promise<CreatedPayment>;
  prepareSettlement?(context: SettleContext): PaymentPayload | Promise<PaymentPayload>;
  verify?(context: VerifyContext): Promise<VerifyResult>;
  settle?(context: SettleContext): Promise<Settlement>;
  validateSettlement?(context: SettleContext, settlement: Settlement): Promise<void>;
  acceptSettlement?(payment: PaymentPayload, settlement: Settlement): Promise<void>;
  deferSettlement?(context: SettleContext): Promise<boolean>;
  cancelSettlement?(context: SettleContext): Promise<boolean>;
  signerAddresses?: readonly string[];
  /** Facilitator capabilities per transfer method, listed in `/supported`. Payment splits are refused unless `maxSplits` is stated here. */
  supportedExtra?: Readonly<Record<string, JsonObject>>;
}

export type SettlementPhase = "deposit" | "charge" | "cancel";

export interface SettlementOptions {
  phase?: SettlementPhase;
  amount?: string;
  version?: 1 | 2;
  requestEvidence?: HttpRequestEvidence;
}

export interface FacilitatorPort {
  supported(): Promise<Supported>;
  verify(payment: PaymentPayload, requirements: PaymentRequirements, version?: 1 | 2, requestEvidence?: HttpRequestEvidence): Promise<VerifyResult>;
  settle(payment: PaymentPayload, requirements: PaymentRequirements, options?: SettlementOptions): Promise<Settlement>;
}
