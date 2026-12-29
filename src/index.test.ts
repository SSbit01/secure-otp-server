/**
 * TODO: Remove the dependency on default configurations in "#src/custom/default" across all tests.
 *
 * MANY TESTS ARE STILL MISSING:
 *
 * - Multiple OTP tokens tests.
 * - Credential swapping tests.
 * ...
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  CREDENTIAL_INVALID,
  OTP_INCORRECT,
  OTP_INVALID_COOKIE,
  OTP_INVALID_FORMAT,
  OTP_RESENT_NOT_ALLOWED,
  OTP_TOO_MANY_ATTEMPTS
} from "#src/lib/error/codes";
import {
  OTP_ATTEMPTS_BLOCK,
  OTP_INVALID_BLOCK_SECONDS,
  OTP_LENGTH,
  OTP_MAX_ATTEMPTS,
  OTP_RADIX,
  OTP_RESEND_BLOCK_SECONDS
} from "#src/custom/default";
import { secondsToMs } from "#src/lib/time";
import app from "#src/index";

const ATTEMPTS_WITHOUT_BLOCK = OTP_MAX_ATTEMPTS - OTP_ATTEMPTS_BLOCK;
const OTP_INVALID_BLOCK_MS = secondsToMs(OTP_INVALID_BLOCK_SECONDS);
const OTP_RESEND_BLOCK_MS = secondsToMs(OTP_RESEND_BLOCK_SECONDS);

async function fetchOtpcookie() {
  const body = new URLSearchParams();

  body.append("otp", Math.random().toString(36));

  const res = await app.request("/api/otp/create", {
    method: "POST",
    body,
    headers: {
      "Content-Type": "application/x-www-form-urlencoded"
    }
  });

  const data = await res.json();

  const dateNow = Date.now();

  if (OTP_RESEND_BLOCK_MS) {
    assert.ok(Date.parse(data.resendBlock) > dateNow);
  }

  assert.ok(Date.parse(data.expires) > dateNow);

  return getCookieFromResponse(res);
}

function generateOtp(): string {
  return (
    crypto.getRandomValues(new BigUint64Array(1))[0]
      .toString(OTP_RADIX)
      .substring(0, OTP_LENGTH)
      .padStart(OTP_LENGTH, "0")
  );
}

function getCookieFromResponse(res: Response) {
  const arr = res.headers.getSetCookie();

  const result = [];

  for (const cookie of arr) {
    result.push(cookie.split(";")[0]);
  }

  return result.join("; ");
}

describe("OTP Generation", () => {
  let cookie: string;

  it("Generate OTP without `Content-Type` and body", async () => {
    const res = await app.request("/api/otp/create", {
      method: "POST"
    });

    const data = await res.json();

    assert.strictEqual(data.error, CREDENTIAL_INVALID);
  });

  it("Generate OTP without body", async () => {
    const res = await app.request("/api/otp/create", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      }
    });

    const data = await res.json();

    assert.strictEqual(data.error, CREDENTIAL_INVALID);
  });

  it("Generate OTP with an invalid `Content-Type`", async () => {
    const body = new URLSearchParams();

    body.append("email", "email@example.com");

    const res = await app.request("/api/otp/create", {
      method: "POST",
      body,
      headers: {
        "Content-Type": "text/plain"
      }
    });

    const data = await res.json();

    assert.strictEqual(data.error, CREDENTIAL_INVALID);
  });

  it("Generate OTP with an invalid credential type", async () => {
    const res = await app.request("/api/otp/create", {
      method: "POST",
      body: JSON.stringify({ credential: "test" }),
      headers: {
        "Content-Type": "application/json"
      }
    });

    const data = await res.json();

    assert.strictEqual(data.error, CREDENTIAL_INVALID);
  });

  it("Generate OTP with an invalid credential", async () => {
    const res = await app.request("/api/otp/create", {
      method: "POST",
      body: new URLSearchParams(),
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      }
    });

    const data = await res.json();

    assert.strictEqual(data.error, CREDENTIAL_INVALID);
  });

  it("Generate OTP", async () => {
    cookie = await fetchOtpcookie();
  });
});

describe("OTP Resending", () => {
  let cookie: string;

  it("Generate OTP again", async () => {
    cookie = await fetchOtpcookie();
  });

  it("Resend OTP without sending the cookie", async () => {
    const res = await app.request("/api/otp/resend", {
      method: "POST"
    });

    const data = await res.json();

    assert.strictEqual(data.error, OTP_INVALID_COOKIE);
  });

  it("Resend OTP with invalid cookie", async () => {
    const cookieArray = cookie.split("; ");

    const partToBeReplaced = cookieArray[0].substring(5, 10);

    cookieArray[0] = cookieArray[0].replace(partToBeReplaced, "aaaaa");

    const res = await app.request("/api/otp/resend", {
      method: "POST",
      headers: {
        cookie: cookieArray.join("; ")
      }
    });

    const data = await res.json();

    assert.strictEqual(data.error, OTP_INVALID_COOKIE);
  });

  it("Resend OTP without waiting", async () => {
    const res = await app.request("/api/otp/resend", {
      method: "POST",
      headers: {
        cookie
      }
    });

    const data = await res.json();

    assert.strictEqual(data.error, OTP_RESENT_NOT_ALLOWED);
  });

  it("Resend OTP", async (t) => {
    t.mock.timers.enable({
      apis: ["Date", "setTimeout", "setInterval"],
      now: Date.now()
    });

    t.mock.timers.tick(OTP_RESEND_BLOCK_MS);

    const res = await app.request("/api/otp/resend", {
      method: "POST",
      headers: {
        cookie
      }
    });

    const data = await res.json();

    assert.strictEqual(typeof data.expires, "string");

    t.mock.timers.reset();
  });
});

describe("OTP Sending", () => {
  let cookie: string;

  it("Generate OTP again", async () => {
    cookie = await fetchOtpcookie();
  });

  it("Send invalid OTP format", async () => {
    const body = new URLSearchParams();

    body.append("otp", "$$AAA");

    const res = await app.request("/api/otp/verify", {
      method: "POST",
      body,
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        cookie
      }
    });

    const data = await res.json();

    assert.strictEqual(data.error, OTP_INVALID_FORMAT);
  });

  it("Send an OTP without sending the cookie", async () => {
    const res = await app.request("/api/otp/verify", {
      method: "POST",
      body: `otp=${generateOtp()}`,
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      }
    });

    const data = await res.json();

    assert.strictEqual(data.error, OTP_INVALID_COOKIE);
  });

  it("Send an OTP with an invalid cookie", async () => {
    const cookieArray = cookie.split("; ");

    const partToBeReplaced = cookieArray[0].substring(5, 10);

    cookieArray[0] = cookieArray[0].replace(partToBeReplaced, "aaaaa");

    const res = await app.request("/api/otp/verify", {
      method: "POST",
      body: `otp=${generateOtp()}`,
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "cookie": cookieArray.join("; ")
      }
    });

    const data = await res.json();

    assert.strictEqual(data.error, OTP_INVALID_COOKIE);
  });

  it("Verify with an invalid `Content-Type`", async () => {
    const res = await app.request("/api/otp/verify", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        cookie
      }
    });

    const data = await res.json();

    assert.strictEqual(data.error, OTP_INVALID_FORMAT);

    return data;
  });

  it("Verify without body", async () => {
    const res = await app.request("/api/otp/verify", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        cookie
      }
    });

    const data = await res.json();

    assert.strictEqual(data.error, OTP_INVALID_FORMAT);

    return data;
  });

  it("Verify with invalid body", async () => {
    const res = await app.request("/api/otp/verify", {
      method: "POST",
      body: `ot=${generateOtp()}`,
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        cookie
      }
    });

    const data = await res.json();

    assert.strictEqual(data.error, OTP_INVALID_FORMAT);

    return data;
  });

  async function sendInvalidOtp() {
    const res = await app.request("/api/otp/verify", {
      method: "POST",
      body: `otp=${generateOtp()}`,
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        cookie
      }
    });

    cookie = getCookieFromResponse(res);

    const data = await res.json();

    assert.strictEqual(data.error, OTP_INCORRECT);

    return data;
  }

  for (let i = 1; i < ATTEMPTS_WITHOUT_BLOCK; i++) {
    it(`(1) Send an invalid OTP - attempt: ${i}`, sendInvalidOtp);
  }

  it(`(1) Send an invalid OTP - attempt: ${ATTEMPTS_WITHOUT_BLOCK}`, async () => {
    const data = await sendInvalidOtp();

    if (OTP_INVALID_BLOCK_MS) {
      assert.ok(Date.parse(data.otpBlock) > Date.now());
    }
  });

  it(`(1) Send an invalid OTP - attempt: ${ATTEMPTS_WITHOUT_BLOCK + 1}`, async (t) => {
    t.mock.timers.enable({
      apis: ["Date", "setTimeout", "setInterval"],
      now: Date.now()
    });

    t.mock.timers.tick(OTP_INVALID_BLOCK_MS);

    const res = await app.request("/api/otp/verify", {
      method: "POST",
      body: `otp=${generateOtp()}`,
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        cookie
      }
    });

    const data = await res.json();

    assert.strictEqual(data.error, OTP_TOO_MANY_ATTEMPTS);

    t.mock.timers.reset();
  });
});
