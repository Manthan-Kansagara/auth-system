# Auth System Interview Answer Guide

How to approach a question about sign-in and permissions, how deep to go and where to stop, followed by spoken answers based on this project.

**Contents**

---

## Part 1: The method

### The one rule

Answer the question that was asked, first and briefly. Then offer more.

```mermaid
flowchart LR
    A["Layer 1: direct answer"] --> B["Layer 2: reason and the attack it stops"] --> C["Layer 3: trade-off"] --> D["Stop and let them ask"]
```

### Depth levels

| Level | Time | Use it for |
|---|---|---|
| Depth 1 | 10 to 20 seconds | yes or no, a single fact |
| Depth 2 | 30 to 60 seconds | "what", "why", "how" |
| Depth 3 | 1 to 2 minutes | comparisons, design choices |
| Depth 4 | 2 to 5 minutes, as a conversation | "design the login of our product" |

### For a design question

1. **Who signs in**: people, scripts, employees of customers?
2. **How they prove it**: password, social login, passkey, second factor.
3. **How the session lives**: where the token is, how long, how it ends.
4. **What they may do**: roles, tenants, who grants rights.
5. **What goes wrong**: stolen token, stolen database, lost phone.
6. **How you notice**: audit log, warning mails, alerts.

### Be honest about experience

**Say:** I built this as a complete project with tests, including tests that try the attacks. It has not run with real users, and for a company I would first check whether a ready service fits better.

<!--pagebreak-->

## Part 2: Basics

### 1. Authentication versus authorization?
*Depth 1*

**Say:** Authentication is who you are, authorization is what you may do. The first happens at sign-in, the second on every request. In HTTP, a missing or invalid identity is 401 and a missing right is 403.

**Follow-up:** *Why do you sometimes answer 404 instead of 403?* So that outsiders cannot learn which organizations exist.

### 2. Walk me through your login.
*Depth 3*

**Say:** The browser sends email and password. The API first checks three rate limits, then compares the password with an Argon2id hash. For an unknown email it checks a dummy hash, so the time is about the same. If two-step verification is on, it returns a short-lived token and no session yet. After the code, it creates a session row and gives two things: an access token for 10 minutes, and a refresh token in an HttpOnly cookie. All sign-in methods end in the same function, so none can skip the second step.

### 3. How do you store passwords?
*Depth 2*

**Say:** As Argon2id hashes. Each has its own random salt, so equal passwords look different and prepared tables do not help. Argon2 needs a lot of memory for each guess, here 64 MiB, which slows down graphics cards. If I raise the cost later, the next correct login writes a new hash.

**Trap:** Do not say "encrypted". Encryption can be reversed by whoever has the key.

### 4. Why is SHA-256 fine for refresh tokens but not for passwords?
*Depth 2*

**Say:** A slow hash protects values that can be guessed. People choose weak passwords, so each guess must be expensive. My tokens are 256 random bits, and nobody can guess those, so a fast hash is enough. API keys are hashed on every call, where a slow hash would hurt.

### 5. What is inside a JWT?
*Depth 2*

**Say:** Header, payload and signature, each in Base64. It is signed, not encrypted: anyone can read it, but changing it breaks the signature. Mine holds the user id, the session id, the expiry, issuer and audience. No roles, because they could change while the token is still valid.

**Follow-up:** *What is the `alg: none` attack?* The sender claims that no signature is needed. I pass the allowed algorithm to the library, so the header is not trusted.

### 6. Sessions or JWT?
*Depth 3*

**Say:** A plain session id needs a lookup on each request and can be ended at once. A JWT can be checked without a lookup, but stays valid until it expires. I use a short JWT and still read the session on each request, so sign-out and suspension work immediately. For a single web app, a session cookie alone would be simpler. The JWT is useful for mobile apps and for other services later.

### 7. Do you need CORS?
*Depth 1*

**Say:** Not here. nginx serves the app and the API under one address, so all requests are same-origin. That also keeps the cookie simple.

<!--pagebreak-->

## Part 3: Tokens and the browser

### 8. Why two tokens?
*Depth 2*

**Say:** The access token travels with every request, so it should be short-lived. Without a second token, people would sign in every 10 minutes. The refresh token goes only to the auth endpoints, is hidden from JavaScript, and works once.

### 9. How do you detect a stolen refresh token?
*Depth 3*

**Say:** By rotation. Each refresh gives a new token and marks the old one as used. If a used token appears again, two parties have it. I cannot know which one is the thief, so I end the session and send a mail. The owner signs in again, the thief cannot.

**Follow-up:** *What about two tabs?* A browser lock lets one tab refresh at a time. On the server there is a grace period of 10 seconds, which also covers a lost response. It can leave two valid tokens, so when one is used the other counts as used, and a thief is still found when the grace period is over.

### 10. Where do you store tokens in the browser?
*Depth 3*

**Say:** The access token in memory, the refresh token in an HttpOnly cookie. In localStorage, any injected script could copy the token and use it elsewhere. My way does not make XSS harmless, since a script could still act while the page is open. So the first defence is escaping by React and a Content Security Policy.

### 11. What is CSRF, and are you safe from it?
*Depth 2*

**Say:** Another site makes the browser send a request, and cookies go along. My normal endpoints need an Authorization header, which another site cannot add. The few cookie endpoints use SameSite=Strict, and the API checks the Origin header.

### 12. XSS versus CSRF?
*Depth 1*

**Say:** In XSS, foreign code runs inside my page. In CSRF, a foreign page sends requests with my cookies, but cannot read the answer. XSS is worse, because it also gets around CSRF protection.

### 13. How does "sign out everywhere" work?
*Depth 2*

**Say:** Each sign-in is a row in the sessions table. Ending it sets `revoked_at`. Every request checks that row, so even an access token that is still valid stops working at once.

<!--pagebreak-->

## Part 4: Two factors, passkeys, social login

### 14. How do authenticator codes work?
*Depth 2*

**Say:** Server and phone share a secret. Both compute an HMAC over the current 30-second step and cut it to 6 digits. Nothing is sent, so it works offline. I accept one step before and after for wrong clocks, and I store the last used step, so that a code works only once.

### 15. Could someone guess the 6 digits?
*Depth 2*

**Say:** Without a limit, yes. I allow 8 tries in 15 minutes per user, and a new password login does not reset that. With three valid steps at a time, it would take about 300 days of constant trying for a 50 percent chance. The attacker also needs the password first, and each failure is in the log.

### 16. What if the phone is lost?
*Depth 2*

**Say:** There are ten backup codes, each valid once and stored only as an HMAC. If they are gone too, an administrator can reset the second factor. That person must have at least the same rights as the user. This is the weak point of every system, because support staff can be tricked.

### 17. Why are passkeys safe from phishing?
*Depth 3*

**Say:** The device holds a private key made for one website. To sign in it signs a random challenge, and the browser adds the real address of the page. A signature made on a fake site carries the wrong address, so my server refuses it. The person cannot make a mistake here, unlike with codes that can be typed anywhere.

**Follow-up:** *Do you ask for a code after a passkey?* No. The device is something you have, and the finger or PIN is a second factor. The server requires that this check took place.

### 18. OAuth versus OpenID Connect?
*Depth 2*

**Say:** OAuth gives an app access to an API. It does not say who the person is. OpenID Connect adds a signed ID token for that. Google supports it. For GitHub I ask its API for the user and the verified emails instead.

### 19. What do state, PKCE and nonce do?
*Depth 3*

**Say:** `state` ties the callback to the browser that started, so nobody can push me into their account. PKCE ties the code to the server that started: without the secret verifier a stolen code is useless. The `nonce` ties the ID token to this sign-in, so an old one cannot be used again.

### 20. A Google login has the same email as an existing account. What now?
*Depth 3*

**Say:** I link them only if Google says the email is verified, and my own accounts always have a verified email. Otherwise someone could register my address at a careless provider and walk into my account. After that I use the provider's permanent id, because emails can change.

### 21. What is account pre-hijacking?
*Depth 3*

**Say:** The attacker opens an account with your email before you do, and waits for you to use it. I create no account until the address is proven, and the confirm page asks for the password from the sign-up. So a click on a link that the attacker caused does not open an account with their password.

<!--pagebreak-->

## Part 5: Permissions

### 22. RBAC versus ABAC?
*Depth 2*

**Say:** With RBAC, rights come from roles. With ABAC, they come from attributes, such as department or time. RBAC is easier to understand and enough for most products. I use it with one relation added: members may change only projects they created.

### 23. Why check permissions and not role names?
*Depth 2*

**Say:** With `if role == "admin"` everywhere, a new role means changing code in many places. My routes ask for a permission such as `users:manage`. Roles are only sets of permissions in the database, so an admin can create one without a release.

### 24. How do you keep the data of customers apart?
*Depth 3*

**Say:** Every organization route goes through one dependency. It loads the membership of the caller and answers 404 if there is none. Projects are then looked up by id *and* organization. A test runs a table of roles and actions, including an outsider. For more safety I could add row-level security in PostgreSQL, so that a forgotten filter shows nothing.

### 25. What is IDOR?
*Depth 2*

**Say:** Changing an id in the address and getting someone else's data, because the server checks only that you are signed in. Random ids make guessing hard, but they are not a check. The fix is to test the ownership of each object on each request.

### 26. How do you stop someone from giving themselves more rights?
*Depth 2*

**Say:** You can give or take only permissions you have, not act on people with rights that you lack, and not change your own roles. In an organization, an admin cannot touch owners or other admins, and cannot replace or cancel an invitation for one of those roles.

### 27. How do your API keys work?
*Depth 3*

**Say:** A random string with the prefix `ak_`, shown once and stored as a hash. A key belongs to one organization and has scopes and an expiry date. On each call I take the overlap of the scopes and the current role of its owner, so a key never has more rights than the person. It never works for account or member pages.

### 28. What is step-up authentication?
*Depth 2*

**Say:** Before a sensitive action, the last proof must be less than 10 minutes old. Otherwise the API answers `reauth_required`, the app opens a dialog and repeats the request afterwards. It protects against an open laptop or a stolen session.

<!--pagebreak-->

## Part 6: Operation and problems

### 29. How do you rate limit logins without locking people out?
*Depth 3*

**Say:** The strict limit counts email and IP address together, so an attacker mostly blocks themselves. A second limit counts the address, against leaked password lists. A third one counts the email, against many machines. That last one can be abused to block a person for an hour, but email links and passkeys still work.

### 30. What happens if Redis is down?
*Depth 2*

**Say:** Signing in answers 503. Without counters, someone could guess freely, so I fail closed. People who are signed in can keep working, since sessions are in PostgreSQL. API keys and sensitive actions stop too, because they are counted. The check for leaked passwords is different: if that service is down, I let the signup pass.

### 31. How does your password reset avoid telling who has an account?
*Depth 2*

**Say:** The answer is the same in both cases, and the mail is sent after the answer, so the time does not reveal it either. The link is stored as a hash, valid for 30 minutes and for one use. A reset ends all sessions and removes passkeys, linked accounts and API keys, since an intruder may have added them.

**Follow-up:** *Isn't that annoying for someone who only forgot the password?* Yes, they must add them again. I chose safety. A milder way is to show a list and let the person decide.

### 32. Give an example of a race condition you handled.
*Depth 3*

**Say:** A one-time link that is clicked twice at the same moment. If the code reads "unused" and then writes "used", both can pass. I do it in one UPDATE with the condition inside, and PostgreSQL lets only one win. For 2FA codes I lock the user row. A test sends the same code from four threads and expects one success.

### 33. Which bug taught you the most?
*Depth 3*

**Say:** Linking a Google account. I checked the session at the start, but not when the person came back from Google. So an intruder could start linking, wait until the owner had reset the password, and then finish. My tests were green, because I had not thought of that order. A review found it. Now I always ask what can change between two steps.

### 34. How do you change the JWT secret?
*Depth 2*

**Say:** With one secret, I replace it and restart. All access tokens become invalid, the apps refresh with their cookie, and nobody notices. With other services checking the tokens, I would use key pairs with a key id and accept the old and the new key for a while.

### 35. What would you add for large customers?
*Depth 2*

**Say:** SAML or OpenID Connect sign-in for their own directory, and SCIM, so that people who leave the company lose access automatically. Then longer audit logs with export, and rules such as allowed networks.

### 36. Would you build this yourself at work?
*Depth 2*

**Say:** Usually not. I would first look at Keycloak, Auth0 or a similar product, because sign-in is easy to get wrong and rarely the thing customers pay for. I would still write the permission part myself, since it depends on the product.

## Part 7: Quick fire

| Question | Answer |
|---|---|
| 401 or 403? | Not signed in; signed in but not allowed |
| Salt or pepper? | Random per password, stored with it; one secret for all, stored elsewhere |
| Hash, HMAC, encryption? | One way; one way with a key; reversible with a key |
| Is Base64 encryption? | No, anyone can decode it |
| Why `HttpOnly`? | Scripts cannot read the cookie |
| Why `Secure`? | The cookie is sent only over HTTPS |
| What is credential stuffing? | Trying leaked email and password pairs on other sites |
| Is SMS a good second factor? | Better than none; weak against SIM swaps and fake sites |
| What is least privilege? | Only the rights that a task needs |
| Implicit flow? | Old OAuth flow with tokens in the address; use the code flow with PKCE |
