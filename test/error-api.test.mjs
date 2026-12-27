import assert from "node:assert/strict";
import { test } from "node:test";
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
