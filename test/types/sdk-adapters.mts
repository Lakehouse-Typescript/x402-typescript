// Compile against the installed SDK objects and the built package's public exports.
import type { PrivateKey } from "casper-js-sdk";
import type { CasperSigningKey } from "x402-typescript/casper";
import type { Account as AptosAccount } from "@aptos-labs/ts-sdk";
import type { Client, UserClient } from "@keetanetwork/keetanet-client";
import type { Account as StarknetAccount } from "starknet";
import type { TronWeb } from "tronweb";
import { aptosAccountSigner, type AptosSigner } from "x402-typescript/aptos";
import type { KeetaClient, KeetaUserClient } from "x402-typescript/keeta";
import type { StarknetAccount as ExecutorAccount } from "x402-typescript/starknet";
import type { TronWebClient } from "x402-typescript/tron";

declare const privateKey: PrivateKey;
const casper: CasperSigningKey = privateKey;
declare const aptos: AptosAccount;
declare const keeta: Client;
declare const buyer: UserClient;
declare const starknet: StarknetAccount;
declare const tron: TronWeb;
const signer: AptosSigner = aptosAccountSigner(aptos);
const network: KeetaClient = keeta;
const user: KeetaUserClient = buyer;
const executor: ExecutorAccount = starknet;
const rpc: TronWebClient = tron;
void [casper, signer, network, user, executor, rpc];
