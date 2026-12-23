import { PreparedTransaction } from "@canton-network/core-ledger-proto";
export const network = "canton:devnet", now = 1_700_000_000_000;
export const party = (name, n) => name + "::1220" + n.repeat(64);
export const dso = party("dso", "a"), buyer = party("buyer", "b"), seller = party("seller", "c"),
  fee = party("fee", "d"), sync = party("global-domain", "e");
export const ids = { factory: "00" + "11".repeat(32), approval: "00" + "22".repeat(32), holding: "00" + "33".repeat(32) };
const identifier = (p, m, e) => ({ packageId: p.repeat(64), moduleName: m, entityName: e });
export const templates = {
  factory: identifier("a", "Splice.ExternalPartyAmuletRules", "ExternalPartyAmuletRules"),
  approval: identifier("b", "Splice.AmuletRules", "TransferPreapproval"),
  holding: identifier("c", "Splice.Amulet", "Amulet"),
  iface: identifier("d", "Splice.Api.Token.TransferInstructionV1", "TransferFactory"),
};
export const name = (i) => [i.packageId, i.moduleName, i.entityName].join(":");
export const policy = { transferFactoryInterfaces: [name(templates.iface)], coin: {
  factory: [name(templates.factory)], preapproval: [name(templates.approval)], holding: [name(templates.holding)] } };
export const requirements = { scheme: "exact", network, asset: "CC", amount: "1000000000", payTo: seller,
  maxTimeoutSeconds: 60, extra: { assetTransferMethod: "transfer-factory", feePayer: fee, synchronizerId: sync,
    instrumentId: { admin: dso, id: "Amulet" }, executeBeforeSeconds: 120, memo: "invoice-1" } };
const val = (kind, value) => ({ sum: { oneofKind: kind, [kind]: value } });
const p = (v) => val("party", v), t = (v) => val("text", v), n = (v) => val("numeric", v),
  ts = (v) => val("timestamp", String(BigInt(v) * 1000n)), c = (v) => val("contractId", v);
const rec = (obj) => val("record", { fields: Object.entries(obj).map(([label, value]) => ({ label, value })) });
const list = (...elements) => val("list", { elements });
const map = (obj) => val("textMap", { entries: Object.entries(obj).map(([key, value]) => ({ key, value: t(value) })) });
export function fixture({ time = now, commandId = "command-1", mutate } = {}) {
  const make = (id, templateId, signatories, argument) => ({ lfVersion: "2.1", contractId: id,
    packageName: "splice", templateId, signatories, stakeholders: signatories, argument });
  const factory = make(ids.factory, templates.factory, [dso], rec({ dso: p(dso) }));
  const approval = make(ids.approval, templates.approval, [dso, seller], rec({
    dso: p(dso), receiver: p(seller), provider: p(seller), validFrom: ts(time - 60_000),
    lastRenewedAt: ts(time - 30_000), expiresAt: ts(time + 600_000) }));
  const holding = make(ids.holding, templates.holding, [dso, buyer], rec({
    dso: p(dso), owner: p(buyer), amount: rec({ initialAmount: n("2.0000000000"),
      createdAt: rec({ number: val("int64", "1") }), ratePerRound: rec({ rate: n("0.0") }) }) }));
  const transfer = rec({ sender: p(buyer), receiver: p(seller), amount: n("0.1000000000"),
    instrumentId: rec({ admin: p(dso), id: t("Amulet") }), requestedAt: ts(time - 1000),
    executeBefore: ts(time + 119000), inputHoldingCids: list(c(ids.holding)), meta: rec({ values: map({ "x402.memo": "invoice-1" }) }) });
  const ex = (contract, choiceId, chosenValue, children = [], interfaceId) => ({
    lfVersion: "2.1", contractId: contract.contractId, packageName: contract.packageName,
    templateId: contract.templateId, signatories: contract.signatories, stakeholders: contract.stakeholders,
    actingParties: [buyer], ...(interfaceId ? { interfaceId } : {}), choiceId, chosenValue, consuming: false, children,
  });
  const root = ex(factory, "TransferFactory_Transfer", rec({ expectedAdmin: p(dso), transfer,
    extraArgs: rec({ context: rec({ values: val("textMap", { entries: [] }) }), meta: rec({ values: map({}) }) }) }), ["1"], templates.iface);
  const send = ex(approval, "TransferPreapproval_SendV2", rec({ sender: p(buyer) }));
  const nodes = [root, send].map((exercise, i) => ({ nodeId: String(i), versionedNode: {
    oneofKind: "v1", v1: { nodeType: { oneofKind: "exercise", exercise } } } }));
  const value = PreparedTransaction.create({ transaction: { version: "2.1", roots: ["0"], nodes,
    nodeSeeds: [0, 1].map((nodeId) => ({ nodeId, seed: Buffer.alloc(32, nodeId + 1) })) },
    metadata: { submitterInfo: { actAs: [buyer], commandId }, synchronizerId: sync, mediatorGroup: 0,
      transactionUuid: "12345678-1234-1234-1234-123456789abc", preparationTime: BigInt(time) * 1000n,
      maxLedgerEffectiveTime: BigInt(time + 119000) * 1000n,
      inputContracts: [factory, approval, holding].map((v) => ({ contract: { oneofKind: "v1", v1: v },
        createdAt: 1n, eventBlob: Buffer.from([1]) })) } });
  if (mutate) mutate(value);
  return { value, bytes: PreparedTransaction.toBinary(value) };
}
export function createdHolding() {
  return { templateId: name(templates.holding), contractId: ids.holding, signatories: [dso, buyer],
    createArgument: { dso, owner: buyer, amount: { initialAmount: "2.0" } } };
}
