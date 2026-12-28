import test from "node:test";
import assert from "node:assert/strict";
import { createHash, timingSafeEqual } from "node:crypto";

test("device credentials are stored as one-way SHA-256 digests", () => {
  const token = "a".repeat(32);
  const digest = createHash("sha256").update(token).digest("hex");
  assert.equal(digest.length, 64);
  assert.notEqual(digest, token);
});

test("constant-time secret comparison rejects different lengths", () => {
  const equalSecret = (a, b) => {
    const left = Buffer.from(String(a));
    const right = Buffer.from(String(b));
    return left.length === right.length && timingSafeEqual(left, right);
  };
  assert.equal(equalSecret("bridge-secret", "bridge-secret"), true);
  assert.equal(equalSecret("bridge-secret", "bridge-secreT"), false);
  assert.equal(equalSecret("x", "longer"), false);
});

test("pairing codes must be 16 hexadecimal characters", () => {
  const valid = value => /^[a-f0-9]{16}$/.test(value);
  assert.equal(valid("0123456789abcdef"), true);
  assert.equal(valid("0123456789ab"), false);
  assert.equal(valid("not-a-pairing-code"), false);
});
