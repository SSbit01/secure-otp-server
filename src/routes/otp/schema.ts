import { validator } from "hono/validator";
import { ERR_OTP_INVALID_FORMAT } from "#src/lib/error";
import { regexOtp } from "#src/lib/otp";

export const otpValueValidator = validator("form", async ({ otp }, c) => {
  if (typeof otp === "string") {
    otp = otp.trim();

    if (regexOtp.test(otp)) {
      return otp;
    }
  }

  return c.json(ERR_OTP_INVALID_FORMAT, 400);
});
