import type { ResourceInfo } from "./types.js";

const printable = (value: unknown): value is string => typeof value === "string" && /^[\x20-\x7e]{1,32}$/.test(value);

export function isValidServiceName(value: unknown): value is string { return printable(value); }

export function sanitizeTags(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const tags: string[] = [];
  for (const tag of value) {
    if (printable(tag) && !tags.some((item) => item.toLowerCase() === tag.toLowerCase())) tags.push(tag);
    if (tags.length === 5) break;
  }
  return tags;
}

export function isValidIconUrl(value: unknown): value is string {
  if (typeof value !== "string" || value.length > 2048 || /[\x00-\x20\x7f]/.test(value)) return false;
  try {
    const rawHost = /^https?:\/\/(?:[^/?#@]*@)?(\[[^\]]+\]|[^/:?#]+)/i.exec(value)?.[1];
    if (!rawHost) return false;
    const decoded = decodeURIComponent(rawHost).toLowerCase();
    const url = new URL(value);
    const host = url.hostname.toLowerCase().replace(/\.$/, "");
    const loopback = new Set(["localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"]);
    const literal = (name: string) => name.includes(":") || /^\d+(?:\.\d+)*$/.test(name) || /^0x[0-9a-f]+$/i.test(name);
    return ["http:", "https:"].includes(url.protocol) && !url.username && !url.password &&
      !loopback.has(decoded.replace(/\.$/, "")) && !loopback.has(host) && !literal(decoded) && !literal(host);
  } catch { return false; }
}

export function sanitizeResourceServiceMetadata(resource: ResourceInfo): ResourceInfo {
  const { serviceName, tags, iconUrl, ...rest } = resource;
  const cleanTags = sanitizeTags(tags);
  return {
    ...rest,
    ...(isValidServiceName(serviceName) ? { serviceName } : {}),
    ...(cleanTags.length ? { tags: cleanTags } : {}),
    ...(isValidIconUrl(iconUrl) ? { iconUrl } : {}),
  };
}
