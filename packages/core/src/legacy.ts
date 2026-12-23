import { PaymentError } from "./errors.js";
import { isNetwork, isObject, parseLegacyRequirements, parseSettlement } from "./validation.js";
import type {
  LegacyPaymentPayload, LegacyPaymentRequired, LegacyRequirements, Network, PaymentPayload,
  PaymentRequired, PaymentRequirements, ResourceInfo, Settlement,
} from "./types.js";

// The first name listed for a network is the one written to version 1 messages.
const aliases: Readonly<Record<string, Network>> = {
  "base": "eip155:8453",
  "base-sepolia": "eip155:84532",
  "ethereum": "eip155:1",
  "sepolia": "eip155:11155111",
  "ethereum-sepolia": "eip155:11155111",
  "abstract": "eip155:2741",
  "abstract-testnet": "eip155:11124",
  "iotex": "eip155:4689",
  "sei": "eip155:1329",
  "sei-testnet": "eip155:1328",
  "peaq": "eip155:3338",
  "story": "eip155:1514",
  "educhain": "eip155:41923",
  "skale-base-sepolia": "eip155:324705682",
  "megaeth": "eip155:4326",
  "monad": "eip155:143",
  "monad-testnet": "eip155:10143",
  "stable": "eip155:988",
  "stable-testnet": "eip155:2201",
  "celo": "eip155:42220",
  "flare": "eip155:14",
  "hemi": "eip155:43111",
  "hemi-testnet": "eip155:743111",
  "avalanche": "eip155:43114",
  "avalanche-fuji": "eip155:43113",
  "polygon": "eip155:137",
  "polygon-amoy": "eip155:80002",
  "arbitrum": "eip155:42161",
  "arbitrum-sepolia": "eip155:421614",
  "optimism": "eip155:10",
  "optimism-sepolia": "eip155:11155420",
  "linea": "eip155:59144",
  "linea-sepolia": "eip155:59141",
  "unichain": "eip155:130",
  "unichain-sepolia": "eip155:1301",
  "solana": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
  "solana-devnet": "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
  "solana-testnet": "solana:4uhcVJyU9pJkvQyS88uRDiswHXSCkY3z",
};

export class LegacyNetworks {
  private readonly names: Readonly<Record<string, Network>>;

  constructor(additional: Readonly<Record<string, Network>> = {}) {
    this.names = { ...aliases, ...additional };
  }

  normalize(name: string): Network {
    if (isNetwork(name)) return name;
    const network = this.names[name];
    if (!network || !isNetwork(network)) throw new PaymentError("invalid_network");
    return network;
  }

  name(network: Network): string {
    const entry = Object.entries(this.names).find(([, value]) => value === network);
    return entry?.[0] ?? network;
  }
}

export function normalizeLegacyRequirements(input: LegacyRequirements, networks = new LegacyNetworks()): PaymentRequirements {
  const value = parseLegacyRequirements(input);
  return {
    scheme: value.scheme,
    network: networks.normalize(value.network),
    amount: value.maxAmountRequired,
    asset: value.asset,
    payTo: value.payTo,
    maxTimeoutSeconds: value.maxTimeoutSeconds,
    ...(value.extra === undefined ? {} : { extra: value.extra }),
  };
}

export function legacyResource(value: LegacyRequirements): ResourceInfo {
  return {
    url: value.resource,
    description: value.description,
    ...(value.mimeType === undefined ? {} : { mimeType: value.mimeType }),
  };
}

export function toLegacyRequired(value: PaymentRequired, networks = new LegacyNetworks()): LegacyPaymentRequired {
  return {
    x402Version: 1,
    error: value.error ?? "Payment required",
    accepts: value.accepts.map((item) => ({
      scheme: item.scheme,
      network: networks.name(item.network),
      maxAmountRequired: item.amount,
      asset: item.asset,
      payTo: item.payTo,
      resource: value.resource.url,
      description: value.resource.description ?? "",
      ...(value.resource.mimeType === undefined ? {} : { mimeType: value.resource.mimeType }),
      maxTimeoutSeconds: item.maxTimeoutSeconds,
      ...(item.extra === undefined ? {} : { extra: item.extra }),
    })),
  };
}

export function toLegacyPayment(value: PaymentPayload, networks = new LegacyNetworks()): LegacyPaymentPayload {
  return {
    x402Version: 1,
    scheme: value.accepted.scheme,
    network: networks.name(value.accepted.network),
    payload: value.payload,
  };
}

/** Reads a settlement from a version 1 message, where networks may use legacy names. */
export function parseLegacySettlement(value: unknown, networks = new LegacyNetworks(), network?: Network): Settlement {
  if (!isObject(value) || typeof value.network !== "string" || value.network === "") return parseSettlement(value, network);
  let named: string = value.network;
  try { named = networks.normalize(value.network); }
  catch (error) { if (!network || !(error instanceof PaymentError)) throw error; }
  return parseSettlement({ ...value, network: named }, network);
}
