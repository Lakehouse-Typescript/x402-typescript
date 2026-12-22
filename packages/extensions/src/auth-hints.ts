import { PaymentError, isObject } from "@x402-typescript/core";
import type { JsonObject, PaymentRequired } from "@x402-typescript/core";

export interface AuthMethod extends JsonObject { type: string }
export interface AuthRequirement { acceptIndexes: number[]; methods: AuthMethod[] }

export function authHints(requirements: AuthRequirement[]): JsonObject {
  for (const item of requirements) {
    if (!item.acceptIndexes.length || item.acceptIndexes.some((i) => !Number.isSafeInteger(i) || i < 0) || !item.methods.length) {
      throw new PaymentError("invalid_auth_hints");
    }
    for (const method of item.methods) validateMethod(method);
  }
  return {
    info: { authRequirements: requirements },
    schema: {
      $schema: "https://json-schema.org/draft/2020-12/schema", type: "object", required: ["authRequirements"],
      properties: { authRequirements: { type: "array", items: {
        type: "object", required: ["acceptIndexes", "methods"], properties: {
          acceptIndexes: { type: "array", items: { type: "integer" } },
          methods: { type: "array", items: { type: "object", required: ["type"], properties: { type: { type: "string" } } } },
        },
      } } },
    },
  };
}

function validateMethod(method: JsonObject): asserts method is AuthMethod {
  if (typeof method.type !== "string" || !method.type) throw new PaymentError("invalid_auth_hints");
  if (method.type === "oauth2") {
    if (!["Bearer", "DPoP"].includes(String(method.tokenType))) throw new PaymentError("invalid_auth_hints");
    for (const field of ["authorizationServer", "tokenEndpoint", ...(method.registrationEndpoint === undefined ? [] : ["registrationEndpoint"])]) {
      try {
        const url = new URL(String(method[field]));
        if (url.protocol !== "https:" || url.username || url.password) throw new Error();
      } catch { throw new PaymentError("invalid_auth_hints"); }
    }
  }
}

export function authMethodsFor(required: PaymentRequired, acceptIndex: number): AuthMethod[] {
  if (!Number.isSafeInteger(acceptIndex) || acceptIndex < 0 || acceptIndex >= required.accepts.length) return [];
  const ext = required.extensions?.["auth-hints"];
  if (!isObject(ext) || !isObject(ext.info) || !Array.isArray(ext.info.authRequirements)) return [];
  const result: AuthMethod[] = [];
  for (const entry of ext.info.authRequirements) {
    if (!isObject(entry) || !Array.isArray(entry.acceptIndexes) || !Array.isArray(entry.methods)) throw new PaymentError("invalid_auth_hints");
    if (!entry.acceptIndexes.includes(acceptIndex)) continue;
    for (const method of entry.methods) {
      if (!isObject(method)) throw new PaymentError("invalid_auth_hints");
      validateMethod(method);
      result.push(method);
    }
  }
  return result;
}
