import { Algodv2, modelsv2 } from "algosdk";
import type { SignedTransaction, SuggestedParams } from "algosdk";

export interface AlgorandTransport {
  params(): Promise<SuggestedParams>;
  round(): Promise<bigint>;
  simulate(group: readonly SignedTransaction[]): Promise<void>;
  submit(group: readonly Uint8Array[]): Promise<void>;
  status(txid: string): Promise<"confirmed" | "pending" | "failed">;
}

export class AlgorandRpc implements AlgorandTransport {
  constructor(private readonly algod: Algodv2) {}
  async params(): Promise<SuggestedParams> { return this.algod.getTransactionParams().do(); }
  async round(): Promise<bigint> { return (await this.algod.status().do()).lastRound; }
  async simulate(group: readonly SignedTransaction[]): Promise<void> {
    const request = new modelsv2.SimulateRequest({ allowEmptySignatures: false, fixSigners: false,
      allowUnnamedResources: false, txnGroups: [new modelsv2.SimulateRequestTransactionGroup({ txns: [...group] })] });
    const response = await this.algod.simulateTransactions(request).do();
    const result = response.txnGroups[0];
    if (response.txnGroups.length !== 1 || !result || result.failureMessage ||
        result.txnResults.length !== group.length || result.txnResults.some((tx) => !!tx.txnResult.poolError) ||
        response.evalOverrides?.allowEmptySignatures || response.evalOverrides?.fixSigners ||
        response.evalOverrides?.allowUnnamedResources) throw new Error("Algorand simulation failed");
  }
  async submit(group: readonly Uint8Array[]): Promise<void> { await this.algod.sendRawTransaction([...group]).do(); }
  async status(txid: string): Promise<"confirmed" | "pending" | "failed"> {
    try {
      const result = await this.algod.pendingTransactionInformation(txid).do();
      if (result.confirmedRound && result.confirmedRound > 0n) return "confirmed";
      return result.poolError ? "failed" : "pending";
    } catch { return "pending"; }
  }
}
