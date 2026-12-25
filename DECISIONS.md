# Decisions

What was chosen, why, and what it costs.

## 1. The account is created when the email is confirmed, not before
- **Reason:** Nobody can prepare an account with your address and wait for you. The confirm page also asks for the password, so a click on an attacker's link does nothing.
- **Cost:** People type the password twice. The sign-up data lives in the one-time token until then.

## 2. Short JWT plus a session lookup on each request
- **Reason:** Sign-out, suspension and theft detection work at once.
- **Cost:** One read by primary key per request. A plain session cookie would be simpler for a single web app; the token form also fits mobile apps and further services.

## 3. Refresh tokens are used once, with a grace period of 10 seconds
- **Reason:** A second use shows that a token was copied. The grace period covers two tabs and lost responses.
- **Cost:** A thief within those seconds also gets a token. It is found at the next refresh, because only one of the two may continue.

## 4. One origin instead of CORS
- **Reason:** nginx (or Vite) serves the app and passes `/api` on. The cookie can be `SameSite=Strict`, and there is no CORS policy to get wrong.
- **Cost:** App and API must share an address.

## 5. A password reset removes passkeys, linked accounts and API keys
- **Reason:** An intruder may have added one of them as a way back in.
- **Cost:** People who only forgot their password must add them again. Two-step verification stays, or a stolen mailbox would be enough.

## 6. Without Redis, signing in is refused
- **Reason:** Without counters, passwords and codes could be guessed.
- **Cost:** Redis is needed for new sign-ins, API keys and sensitive actions. Open sessions continue. The breach check is the opposite: if that service is down, sign-up continues.

## 7. Organization roles are fixed in code, global roles are in the database
- **Reason:** Four fixed roles are easy to understand and to test as one table. Staff roles differ in every company.
- **Cost:** Customers cannot define their own organization roles.

## 8. Synchronous SQLAlchemy
- **Reason:** Row locks and transactions protect most rules here, and they are easier to read and test in plain code.
- **Cost:** Each request holds a thread while it waits for the database.

## 9. Own code instead of Auth0 or Keycloak
- **Reason:** The purpose is to learn and to show how it works.
- **Cost:** For a company product, a ready solution is often the better choice.
