/**
 * What the verifier keeps of the newest release list it accepted, one small file for each environment and list: the
 * list's `issued_at` and SHA-256, and the newest key grant and lowest valid grant number it saw (release-grant.ts). It
 * holds nothing about a request, a receipt or a key of the user.
 *
 * A check never fails for want of a place: a file that cannot be read counts as nothing remembered, and one that cannot
 * be written is left out. Two processes that write at once can lose the newer of two notes, and the next check writes it.
 */
import { randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";
import { sha256BareHex, utf8Bytes } from "@gray/attest";
import { get, isObject, parseStrict, toJsonString, type Json } from "@gray/json";
import { mergeReleaseListMemory, type ReleaseListMemory } from "../release-grant.ts";
import type { KnownEntry } from "./entries.ts";

const SCHEMA = "gray-lane-list-memory/1";
const HASH = /^[0-9a-f]{64}$/;

/** `$XDG_STATE_HOME/gray-lane-verify`, or `~/.local/state/gray-lane-verify`; null when there is no home folder. */
export function defaultStateDirectory(env: NodeJS.ProcessEnv = process.env): string | null {
  const state = env.XDG_STATE_HOME;
  if (state !== undefined && isAbsolute(state)) return join(state, "gray-lane-verify");
  try {
    const home = homedir();
    return isAbsolute(home) ? join(home, ".local", "state", "gray-lane-verify") : null;
  } catch {
    return null;
  }
}

/** The entry list's name in the memory. Entries of one environment share it, for they publish one list. */
export function entryListName(entry: KnownEntry): string {
  return `${entry.environment ?? sha256BareHex(utf8Bytes(entry.releaseList))}-entry`;
}

export function readListMemory(directory: string, name: string): ReleaseListMemory | null {
  let value: Json;
  try {
    value = parseStrict(readFileSync(join(directory, `${name}.json`), "utf8"));
  } catch {
    return null;
  }
  if (!isObject(value) || get(value, "schema") !== SCHEMA) return null;
  const whole = (member: string): bigint | null => {
    const number = get(value, member);
    return typeof number === "bigint" && number >= 0n ? number : null;
  };
  const hash = (member: string): string | null => {
    const text = get(value, member);
    return typeof text === "string" && HASH.test(text) ? text : null;
  };
  const listSha256 = hash("list_sha256");
  const grantSha256 = hash("grant_sha256");
  return {
    issuedAt: listSha256 === null ? null : whole("issued_at"),
    listSha256,
    grantNumber: grantSha256 === null ? null : whole("grant_number"),
    grantSha256,
    grantMinimum: whole("grant_minimum"),
  };
}

export function writeListMemory(directory: string, name: string, memory: ReleaseListMemory): void {
  const target = join(directory, `${name}.json`);
  const temporary = `${target}.${randomBytes(6).toString("hex")}.tmp`;
  try {
    const next = mergeReleaseListMemory(readListMemory(directory, name), memory);
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    writeFileSync(temporary, `${toJsonString({
      schema: SCHEMA,
      issued_at: next.issuedAt,
      list_sha256: next.listSha256,
      grant_number: next.grantNumber,
      grant_sha256: next.grantSha256,
      grant_minimum: next.grantMinimum,
    })}\n`, { mode: 0o600, flag: "wx" });
    renameSync(temporary, target);
  } catch {
    try {
      unlinkSync(temporary);
    } catch {
      // Nothing was written.
    }
  }
}
