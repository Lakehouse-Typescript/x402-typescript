import assert from "node:assert/strict";
import { test } from "node:test";
import { createRequire } from "node:module";
import { PaymentError, isPaymentError } from "x402-typescript";
import * as errors from "x402-typescript/errors";

test("PaymentError matches by class and code", () => {
  assert.equal(errors.PaymentError, PaymentError);
  assert.equal(errors.isPaymentError, isPaymentError);
  const error = new PaymentError("invalid_network");
  assert.equal(isPaymentError(error, "other"), false);
  assert.equal(isPaymentError(error, "other", "invalid_network"), true);
  assert.ok(isPaymentError(error, "invalid_network"));
  assert.ok(isPaymentError(error));
  assert.equal(isPaymentError({ code: "invalid_network" }), false);
  assert.equal(isPaymentError(null), false);
});

test("CommonJS shares the payment error class and guard", () => {
  const require = createRequire(import.meta.url);
  const root = require("x402-typescript");
  const subpath = require("x402-typescript/errors");
  assert.equal(subpath.PaymentError, root.PaymentError);
  assert.equal(subpath.isPaymentError, root.isPaymentError);
  assert.ok(subpath.isPaymentError(new root.PaymentError("invalid_network"), "invalid_network"));
});
