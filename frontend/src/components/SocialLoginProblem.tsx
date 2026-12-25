import { useSearchParams } from "react-router-dom";
import { Problem } from "./ui";

const MESSAGES: Record<string, string> = {
  email_not_verified: "The provider has not verified your email address",
  account_suspended: "This account is suspended",
  session_ended: "Your session ended before the account was linked. Sign in and try again",
  identity_in_use: "That account is already linked to another user",
};

/** The API sends people back with "?error=code" when a social login or linking fails. */
export function SocialLoginProblem() {
  const code = useSearchParams()[0].get("error");
  return code ? (
    <Problem error={new Error(MESSAGES[code] ?? "This provider did not work. Try again")} />
  ) : null;
}
