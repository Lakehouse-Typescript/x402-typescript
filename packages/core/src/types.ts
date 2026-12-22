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
}

export interface SupportedKind {
  x402Version: number;
  scheme: string;
  network: Network;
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
}

export interface CreatedPayment {
  payload: JsonObject;
  extensions?: JsonObject;
}

export interface VerifyContext extends PaymentContext {
  payment: PaymentPayload;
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
  create?(context: CreateContext): Promise<CreatedPayment>;
  prepareSettlement?(context: SettleContext): PaymentPayload | Promise<PaymentPayload>;
  verify?(context: VerifyContext): Promise<VerifyResult>;
  settle?(context: SettleContext): Promise<Settlement>;
  validateSettlement?(context: SettleContext, settlement: Settlement): Promise<void>;
  acceptSettlement?(payment: PaymentPayload, settlement: Settlement): Promise<void>;
  deferSettlement?(context: SettleContext): Promise<boolean>;
  cancelSettlement?(context: SettleContext): Promise<boolean>;
  signerAddresses?: readonly string[];
  supportedExtra?: Readonly<Record<string, JsonObject>>;
}

export type SettlementPhase = "deposit" | "charge" | "cancel";

export interface SettlementOptions {
  phase?: SettlementPhase;
  amount?: string;
  version?: 1 | 2;
}

export interface FacilitatorPort {
  supported(): Promise<Supported>;
  verify(payment: PaymentPayload, requirements: PaymentRequirements, version?: 1 | 2): Promise<VerifyResult>;
  settle(payment: PaymentPayload, requirements: PaymentRequirements, options?: SettlementOptions): Promise<Settlement>;
}
