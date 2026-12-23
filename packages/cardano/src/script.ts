import * as C from "@emurgo/cardano-serialization-lib-nodejs";
import { Application, compileUPLC, parseUPLC, UPLCConst, UPLCProgram } from "@harmoniclabs/uplc";
import { DataB, DataI, DataList } from "@harmoniclabs/plutus-data";
import type { Data } from "@harmoniclabs/plutus-data";
import { Encoder } from "cbor-x";
import { canonical, isObject } from "@x402-typescript/core";
import type { Network, PaymentRequirements } from "@x402-typescript/core";
import { address, fail, hex, paymentKey } from "./codec.js";
import { vestedPayCode } from "./blueprint.js";
import type { CardanoScript, CardanoTransport } from "./transport.js";

const encoder = new Encoder({ useRecords: false, tagUint8Array: false });
function scriptObject(script: CardanoScript): C.PlutusScript {
  const bytes = Buffer.from(hex(script.code, 131072), "hex");
  switch (script.type) {
    case "plutusV1": return C.PlutusScript.new(bytes);
    case "plutusV2": return C.PlutusScript.new_v2(bytes);
    case "plutusV3": return C.PlutusScript.new_v3(bytes);
    default: return fail("invalid_payment_requirements");
  }
}
function apply(script: CardanoScript, args: Data[]): C.PlutusScript {
  if (!args.length) return scriptObject(script);
  try {
    const raw = Buffer.from(hex(script.code, 131072), "hex");
    const program = parseUPLC(raw, "cbor");
    let body = program.body;
    for (const arg of args) body = new Application(body, UPLCConst.data(arg));
    const flat = compileUPLC(new UPLCProgram(program.version, body));
    return scriptObject({ type: script.type, code: encoder.encode(Buffer.from(flat)).toString("hex") });
  } catch { return fail("invalid_payment_requirements"); }
}
function scriptHash(value: unknown): string {
  if (typeof value !== "string" || !/^[0-9a-f]{56}$/.test(value)) return fail("invalid_payment_requirements");
  return value;
}
export async function declaredScript(req: PaymentRequirements, network: Network, transport?: CardanoTransport): Promise<C.PlutusData | undefined> {
  const extra = req.extra ?? {}, target = address(req.payTo, network, false);
  const targetHash = target.payment_cred()?.to_scripthash()?.to_hex();
  let script: CardanoScript | undefined;
  if (extra.script !== undefined) {
    if (!isObject(extra.script) || !["plutusV1", "plutusV2", "plutusV3"].includes(String(extra.script.type)) ||
        typeof extra.script.code !== "string") return fail("invalid_payment_requirements");
    script = { type: extra.script.type as CardanoScript["type"], code: hex(extra.script.code, 131072) };
  }
  const declaredHash = extra.scriptHash === undefined ? undefined : scriptHash(extra.scriptHash);
  const params: Data[] = [];
  if (extra.parameters !== undefined) {
    if (!isObject(extra.parameters) || Object.keys(extra.parameters).length > 32) return fail("invalid_payment_requirements");
    for (const p of Object.values(extra.parameters)) {
      if (!isObject(p) || Object.keys(p).some((k) => !["value", "type"].includes(k))) return fail("invalid_payment_requirements");
      if (p.type === "bytes" && typeof p.value === "string" && Buffer.byteLength(p.value) <= 4096) params.push(new DataB(Buffer.from(p.value, "utf8")));
      else if (p.type === "bigint" && ((typeof p.value === "number" && Number.isSafeInteger(p.value)) ||
          (typeof p.value === "string" && /^-?(?:0|[1-9][0-9]{0,77})$/.test(p.value)))) params.push(new DataI(BigInt(p.value as string | number)));
      else return fail("invalid_payment_requirements");
    }
  }
  if (!script && declaredHash && params.length) script = await transport?.script?.(declaredHash);
  if (script) {
    const base = scriptObject(script).hash().to_hex();
    if (declaredHash && declaredHash !== base) return fail("invalid_payment_requirements");
    const actual = apply(script, params).hash().to_hex();
    if (actual !== targetHash) return fail("invalid_payment_requirements");
  } else if (!declaredHash || params.length || declaredHash !== targetHash) return fail("invalid_payment_requirements");
  if (extra.datum === undefined) return undefined;
  if (script?.type === "plutusV1") return fail("invalid_payment_requirements");
  try { return C.PlutusData.from_hex(hex(extra.datum, 65536)); } catch { return fail("invalid_payment_requirements"); }
}
export function sameDatum(a: C.PlutusData | undefined, b: C.PlutusData | undefined): boolean {
  if (!a || !b) return a === b;
  return a.to_json(C.PlutusDatumSchema.DetailedSchema) === b.to_json(C.PlutusDatumSchema.DetailedSchema);
}
export interface MasumiDeployment { requiredAdmins: string; adminVkeys: string[]; cooldownPeriod: string }
export const defaultDeployment: Readonly<MasumiDeployment> = {
  requiredAdmins: "2",
  adminVkeys: ["fc16a1fcf309aed03ec18bb2176f5ea29acea70bb79145ebaffa8e75",
    "7f78161369549d8e2b138fee724c9fa606d6107a66720bdb4c48ada6", "89eef9ea84e0ee7fe4921fa93eb2873ff6e34473f751d5d52cb75aa6"],
  cooldownPeriod: "420000",
};
const deployments = new Map<string, string>();
export function masumiScriptHash(deployment: MasumiDeployment = defaultDeployment as MasumiDeployment): string {
  const key = canonical(deployment), cached = deployments.get(key);
  if (cached) return cached;
  const args = [new DataI(BigInt(deployment.requiredAdmins)), new DataList(deployment.adminVkeys.map((v) => new DataB(Buffer.from(v, "hex")))),
    new DataI(BigInt(deployment.cooldownPeriod))];
  const result = apply({ type: "plutusV3", code: vestedPayCode }, args).hash().to_hex();
  if (deployments.size >= 32) deployments.delete(deployments.keys().next().value!);
  deployments.set(key, result);
  return result;
}
export function assertEscrow(req: PaymentRequirements, network: Network, deployment: MasumiDeployment): void {
  const a = address(req.payTo, network, false), hash = a.payment_cred()?.to_scripthash()?.to_hex();
  if (!hash || hash !== masumiScriptHash(deployment) || !C.EnterpriseAddress.from_address(a)) return fail("invalid_payment_requirements");
}
export function credentialHash(a: C.Address): string { return paymentKey(a); }
