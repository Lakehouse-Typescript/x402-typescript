import { createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify, constants } from "node:crypto";
import type { JsonWebKeyInput, KeyObject } from "node:crypto";
import { recoverTypedDataAddress } from "viem";
import { PaymentError, canonical, isNetwork, isObject, isAtomicAmount } from "@x402-typescript/core";
import type { JsonObject, PaymentRequirements } from "@x402-typescript/core";

type JsonWebKey = JsonWebKeyInput["key"];

export interface Offer {
  version: 1; resourceUrl: string; scheme: string; network: string; asset: string; payTo: string; amount: string; validUntil?: number;
}
export interface Receipt {
  version: 1; network: string; resourceUrl: string; payer: string; issuedAt: number; transaction?: string;
}
export type Artifact = Offer | Receipt;
export type ArtifactKind = "offer" | "receipt";
export interface SignedArtifact {
  format: "eip712" | "jws"; signature: string; payload?: Artifact; acceptIndex?: number;
}
export type JwsAlgorithm = "EdDSA" | "ES256K" | "ES256" | "RS256" | "PS256";

const offerFields = [
  ["version", "uint256"], ["resourceUrl", "string"], ["scheme", "string"], ["network", "string"],
  ["asset", "string"], ["payTo", "string"], ["amount", "string"], ["validUntil", "uint256"],
];
const receiptFields = [
  ["version", "uint256"], ["network", "string"], ["resourceUrl", "string"], ["payer", "string"],
  ["issuedAt", "uint256"], ["transaction", "string"],
];

function fail(): never { throw new PaymentError("invalid_signed_artifact"); }
function validate(value: unknown, kind: ArtifactKind): Artifact {
  if (!isObject(value) || value.version !== 1 || !isNetwork(value.network) || typeof value.resourceUrl !== "string") return fail();
  try {
    const url = new URL(value.resourceUrl);
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) return fail();
  } catch { return fail(); }
  const fields = new Set((kind === "offer" ? offerFields : receiptFields).map(([name]) => name));
  if (Object.keys(value).some((key) => !fields.has(key))) return fail();
  if (kind === "offer") {
    if (![value.scheme, value.asset, value.payTo].every((v) => typeof v === "string" && v.length) ||
        !isAtomicAmount(value.amount) || (value.validUntil !== undefined && (!Number.isSafeInteger(value.validUntil) || Number(value.validUntil) < 0))) return fail();
  } else if (typeof value.payer !== "string" || !value.payer || !Number.isSafeInteger(value.issuedAt) || Number(value.issuedAt) < 0 ||
      (value.transaction !== undefined && typeof value.transaction !== "string")) return fail();
  return value as unknown as Artifact;
}

export function artifactTypedData(kind: ArtifactKind, value: Artifact) {
  validate(value, kind);
  const name = kind === "offer" ? "Offer" : "Receipt";
  const fields = kind === "offer" ? offerFields : receiptFields;
  const message: JsonObject = { ...value };
  if (kind === "offer") message.validUntil ??= 0;
  else message.transaction ??= "";
  return {
    domain: { name: `x402 ${kind}`, version: "1", chainId: 1 },
    primaryType: name,
    types: { [name]: fields.map(([field, type]) => ({ name: field!, type: type! })) },
    message,
  };
}

export async function signEip712Artifact(
  kind: ArtifactKind, payload: Artifact, signer: (data: ReturnType<typeof artifactTypedData>) => Promise<string>,
): Promise<SignedArtifact> {
  const signature = await signer(artifactTypedData(kind, payload));
  if (!/^0x[0-9a-fA-F]{130}$/.test(signature)) return fail();
  return { format: "eip712", payload, signature };
}

function keyObject(key: KeyObject | JsonWebKey, privateKey = false): KeyObject {
  if ("type" in key && typeof key.type === "string" && "export" in key) return key as KeyObject;
  return privateKey ? createPrivateKey({ key: key as JsonWebKey, format: "jwk" }) :
    createPublicKey({ key: key as JsonWebKey, format: "jwk" });
}

function algorithm(alg: JwsAlgorithm, key: KeyObject): { digest: string | null; options: Record<string, unknown> } {
  if (alg === "EdDSA" && key.asymmetricKeyType === "ed25519") return { digest: null, options: { key } };
  if ((alg === "ES256" || alg === "ES256K") && key.asymmetricKeyType === "ec" &&
      key.asymmetricKeyDetails?.namedCurve === (alg === "ES256" ? "prime256v1" : "secp256k1")) {
    return { digest: "sha256", options: { key, dsaEncoding: "ieee-p1363" } };
  }
  if ((alg === "RS256" || alg === "PS256") && key.asymmetricKeyType === "rsa" && (key.asymmetricKeyDetails?.modulusLength ?? 0) >= 2048) {
    return { digest: "sha256", options: alg === "PS256"
      ? { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }
      : { key, padding: constants.RSA_PKCS1_PADDING } };
  }
  return fail();
}

function b64(data: string | Uint8Array): string { return Buffer.from(data).toString("base64url"); }
function unb64(value: string): Buffer {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return fail();
  const bytes = Buffer.from(value, "base64url");
  if (bytes.toString("base64url") !== value) return fail();
  return bytes;
}
function thumbprint(jwk: JsonWebKey): string {
  const fields = jwk.kty === "OKP" ? ["crv", "kty", "x"] :
    jwk.kty === "EC" ? ["crv", "kty", "x", "y"] : jwk.kty === "RSA" ? ["e", "kty", "n"] : fail();
  const value: JsonObject = {};
  for (const field of fields) {
    const item = (jwk as Record<string, unknown>)[field];
    if (typeof item !== "string") return fail();
    value[field] = item;
  }
  return canonical(value);
}

export function signJwsArtifact(
  kind: ArtifactKind, payload: Artifact, alg: JwsAlgorithm, kid: string, privateKey: KeyObject | JsonWebKey, includeJwk = false,
): SignedArtifact {
  validate(payload, kind);
  if (!kid || kid.length > 1024) return fail();
  const key = keyObject(privateKey, true);
  const publicJwk = createPublicKey(key).export({ format: "jwk" });
  const header = { alg, kid, ...(includeJwk ? { jwk: publicJwk } : {}) };
  const signingInput = `${b64(JSON.stringify(header))}.${b64(JSON.stringify(payload))}`;
  const { digest, options } = algorithm(alg, key);
  const signature = cryptoSign(digest, Buffer.from(signingInput), options as never);
  return { format: "jws", signature: `${signingInput}.${b64(signature)}` };
}

export interface ArtifactTrust {
  resolveKey(kid: string): Promise<KeyObject | JsonWebKey | undefined>;
  authorize(resourceUrl: string, signer: { kid?: string; address?: string; key?: JsonWebKey }, issuedAt?: number): Promise<boolean>;
  algorithms?: readonly JwsAlgorithm[];
}

export async function verifyArtifact(kind: ArtifactKind, artifact: SignedArtifact, trust: ArtifactTrust): Promise<Artifact> {
  let payload: Artifact;
  let signer: { kid?: string; address?: string; key?: JsonWebKey };
  if (artifact.format === "eip712") {
    if (!artifact.payload || !/^0x[0-9a-fA-F]{130}$/.test(artifact.signature)) return fail();
    payload = validate(artifact.payload, kind);
    if (kind === "offer" && (!payload.network.startsWith("eip155:") || !/^0x[0-9a-fA-F]{40}$/.test((payload as Offer).payTo))) return fail();
    try {
      const address = await recoverTypedDataAddress({ ...artifactTypedData(kind, payload), signature: artifact.signature } as never);
      signer = { address };
    } catch { return fail(); }
  } else if (artifact.format === "jws") {
    if (artifact.payload !== undefined || artifact.signature.length > 32_768) return fail();
    const parts = artifact.signature.split(".");
    if (parts.length !== 3) return fail();
    let header: JsonObject, body: unknown;
    try {
      header = JSON.parse(unb64(parts[0]!).toString("utf8")) as JsonObject;
      body = JSON.parse(unb64(parts[1]!).toString("utf8")) as unknown;
    } catch { return fail(); }
    if (!isObject(header) || typeof header.kid !== "string" || !header.kid ||
        typeof header.alg !== "string" || !["EdDSA", "ES256K", "ES256", "RS256", "PS256"].includes(header.alg) ||
        (trust.algorithms && !trust.algorithms.includes(header.alg as JwsAlgorithm)) ||
        Object.keys(header).some((key) => !["alg", "kid", "jwk", "typ"].includes(key))) return fail();
    payload = validate(body, kind);
    const resolved = await trust.resolveKey(header.kid);
    if (header.jwk !== undefined && (!isObject(header.jwk) || "d" in header.jwk)) return fail();
    if (!resolved && !isObject(header.jwk)) return fail();
    const key = keyObject((resolved ?? header.jwk) as KeyObject | JsonWebKey);
    const jwk = key.export({ format: "jwk" });
    if (header.jwk && thumbprint(header.jwk as JsonWebKey) !== thumbprint(jwk)) return fail();
    const { digest, options } = algorithm(header.alg as JwsAlgorithm, key);
    if (!cryptoVerify(digest, Buffer.from(parts.slice(0, 2).join(".")), options as never, unb64(parts[2]!))) return fail();
    signer = { kid: header.kid, key: jwk };
  } else return fail();
  if (!await trust.authorize(payload.resourceUrl, signer, kind === "receipt" ? (payload as Receipt).issuedAt : undefined)) {
    throw new PaymentError("unauthorized_artifact_signer");
  }
  return payload;
}

export function matchesOffer(offer: Offer, resourceUrl: string, req: PaymentRequirements, now = Math.floor(Date.now() / 1000)): boolean {
  return offer.version === 1 && offer.resourceUrl === resourceUrl && offer.scheme === req.scheme && offer.network === req.network &&
    offer.asset === req.asset && offer.payTo === req.payTo && offer.amount === req.amount &&
    (!offer.validUntil || offer.validUntil >= now);
}

const draft = "https://json-schema.org/draft/2020-12/schema";

function artifactSchema(kind: ArtifactKind, format: SignedArtifact["format"]): JsonObject {
  const fields = kind === "offer" ? offerFields : receiptFields;
  const index = kind === "offer" ? { acceptIndex: { type: "integer" } } : {};
  if (format === "jws") {
    return { type: "object", properties: { format: { type: "string", const: "jws" }, ...index, signature: { type: "string" } }, required: ["format", "signature"] };
  }
  return {
    type: "object",
    properties: {
      format: { type: "string", const: "eip712" }, ...index,
      payload: {
        type: "object",
        properties: Object.fromEntries(fields.map(([name, type]) => [name!, { type: type === "string" ? "string" : "integer" }])),
        required: fields.map(([name]) => name!).filter((name) => name !== "validUntil" && name !== "transaction"),
      },
      signature: { type: "string" },
    },
    required: ["format", "payload", "signature"],
  };
}

export function offerReceipt(offers: SignedArtifact[]): JsonObject {
  const formats = [...new Set(offers.map((offer) => offer.format))].map((format) => artifactSchema("offer", format));
  return {
    info: { offers },
    schema: {
      $schema: draft, type: "object",
      properties: { offers: { type: "array", ...(formats.length ? { items: formats.length === 1 ? formats[0]! : { oneOf: formats } } : {}) } },
      required: ["offers"],
    },
  };
}

export function offersExtension(offers: SignedArtifact[]): JsonObject { return { "offer-receipt": offerReceipt(offers) }; }

export function receiptExtension(receipt: SignedArtifact): JsonObject {
  return {
    "offer-receipt": {
      info: { receipt },
      schema: { $schema: draft, type: "object", properties: { receipt: artifactSchema("receipt", receipt.format) }, required: ["receipt"] },
    },
  };
}
