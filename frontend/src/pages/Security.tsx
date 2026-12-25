import { browserSupportsWebAuthn, startRegistration } from "@simplewebauthn/browser";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../api/client";
import type { Provider, Security as SecurityData } from "../api/types";
import { useAuth, useMe } from "../components/auth";
import { when } from "../components/format";
import { SocialLoginProblem } from "../components/SocialLoginProblem";
import {
  Action,
  Badge,
  CodeField,
  Field,
  Form,
  Loading,
  Notice,
  Problem,
  Secret,
  Section,
} from "../components/ui";
import { NewPassword } from "./Signup";

export function Security() {
  const security = useQuery({
    queryKey: ["security"],
    queryFn: () => api<SecurityData>("GET", "/me/security"),
  });
  if (security.isPending) return <Loading />;
  if (security.error) return <Problem error={security.error} />;
  return (
    <>
      <SocialLoginProblem />
      <PasswordSection />
      <TwoStep codesLeft={security.data.backup_codes_left} />
      <Passkeys data={security.data} />
      <LinkedAccounts data={security.data} />
    </>
  );
}

function PasswordSection() {
  const me = useMe();
  const { reload } = useAuth();
  const [saved, setSaved] = useState(false);
  return (
    <Section
      title="Password"
      intro={
        me.has_password
          ? "Changing it signs out your other devices."
          : "You do not have a password yet. You can add one."
      }
    >
      {saved && <Notice>Your password was changed.</Notice>}
      <Form
        submit={me.has_password ? "Change password" : "Set password"}
        onSubmit={async ({ current, password }, form) => {
          await api("POST", "/me/password", {
            current_password: current ?? "",
            new_password: password,
          });
          form.reset();
          setSaved(true);
          await reload();
        }}
      >
        {me.has_password && (
          <Field
            label="Current password"
            name="current"
            type="password"
            autoComplete="current-password"
            required
          />
        )}
        <NewPassword label="New password" />
      </Form>
    </Section>
  );
}

type Setup = { secret: string; qr: string };

function TwoStep({ codesLeft }: { codesLeft: number }) {
  const me = useMe();
  const { reload } = useAuth();
  const cache = useQueryClient();
  const [setup, setSetup] = useState<Setup | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [change, setChange] = useState<"codes" | "off" | null>(null);

  async function done(newCodes: string[] | null) {
    setCodes(newCodes);
    setSetup(null);
    setChange(null);
    await reload();
    await cache.invalidateQueries({ queryKey: ["security"] });
  }

  const backupCodes = codes && (
    <>
      <Notice>
        Save these backup codes. Each works once, and this is the only time you can see them.
      </Notice>
      <Secret text={codes.join("\n")} label="Backup codes" />
      <button type="button" onClick={() => setCodes(null)}>
        I saved them
      </button>
    </>
  );

  return (
    <Section
      title="Two-step verification"
      intro="After your password, you also enter a code from an app on your phone."
    >
      {backupCodes ||
        (me.totp_enabled ? (
          <>
            <p>
              <Badge tone="good">On</Badge> {codesLeft} backup codes left
            </p>
            {change ? (
              <Form
                key={change}
                submit={change === "off" ? "Turn off" : "Make new codes"}
                danger={change === "off"}
                onSubmit={async ({ code }) => {
                  if (change === "off") {
                    await api("POST", "/me/totp/disable", { code });
                    await done(null);
                  } else {
                    const answer = await api<{ codes: string[] }>("POST", "/me/totp/backup-codes", {
                      code,
                    });
                    await done(answer.codes);
                  }
                }}
              >
                <CodeField autoFocus />
              </Form>
            ) : (
              <div className="buttons">
                <button onClick={() => setChange("codes")}>New backup codes</button>
                <button className="danger" onClick={() => setChange("off")}>
                  Turn off
                </button>
              </div>
            )}
          </>
        ) : setup ? (
          <>
            <ol>
              <li>Open an authenticator app, for example Google Authenticator or Aegis.</li>
              <li>Scan this picture, or type the key by hand.</li>
              <li>Enter the code that the app shows.</li>
            </ol>
            <img className="qr" src={setup.qr} alt="QR code for your authenticator app" />
            <Secret text={setup.secret} label="Setup key" />
            <Form
              submit="Turn on"
              onSubmit={async ({ code }) =>
                done((await api<{ codes: string[] }>("POST", "/me/totp/enable", { code })).codes)
              }
            >
              <CodeField autoFocus />
            </Form>
          </>
        ) : (
          <Action onClick={async () => setSetup(await api<Setup>("POST", "/me/totp/setup"))}>
            Set up
          </Action>
        ))}
    </Section>
  );
}

function Passkeys({ data }: { data: SecurityData }) {
  const cache = useQueryClient();
  const reload = () => cache.invalidateQueries({ queryKey: ["security"] });
  return (
    <Section
      title="Passkeys"
      intro="Sign in with your fingerprint, face or device PIN. Passkeys cannot be phished."
    >
      <ul className="list">
        {data.passkeys.map((p) => (
          <li key={p.id}>
            <div>
              <strong>{p.name}</strong>
              <small>
                added {when(p.created_at)} · last used {when(p.last_used_at)}
              </small>
            </div>
            <Action
              danger
              confirm="Remove it?"
              onClick={() => api("DELETE", `/me/passkeys/${p.id}`).then(reload)}
            >
              Remove
            </Action>
          </li>
        ))}
      </ul>
      {browserSupportsWebAuthn() ? (
        <Form
          inline
          submit="Add a passkey"
          onSubmit={async ({ name }, form) => {
            const { challenge_id, options } = await api<{ challenge_id: string; options: never }>(
              "POST",
              "/me/passkeys/options",
            );
            const credential = await startRegistration({ optionsJSON: options }).catch(() => {
              throw new Error("No passkey was created");
            });
            await api("POST", "/me/passkeys", { challenge_id, credential, name });
            form.reset();
            await reload();
          }}
        >
          <Field label="Name for this device" name="name" placeholder="Work laptop" required />
        </Form>
      ) : (
        <p>This browser does not support passkeys.</p>
      )}
    </Section>
  );
}

function LinkedAccounts({ data }: { data: SecurityData }) {
  const cache = useQueryClient();
  const providers = useQuery({
    queryKey: ["providers"],
    queryFn: () => api<Provider[]>("GET", "/auth/oauth/providers"),
  });
  const free = providers.data?.filter((p) => !data.identities.some((i) => i.provider === p.name));
  return (
    <Section title="Linked accounts" intro="Other accounts that can sign you in.">
      <ul className="list">
        {data.identities.map((i) => (
          <li key={i.id}>
            <div>
              <strong>{i.provider}</strong>
              <small>
                {i.email} · linked {when(i.created_at)}
              </small>
            </div>
            <Action
              danger
              confirm="Unlink it?"
              onClick={() =>
                api("DELETE", `/me/identities/${i.id}`).then(() =>
                  cache.invalidateQueries({ queryKey: ["security"] }),
                )
              }
            >
              Unlink
            </Action>
          </li>
        ))}
      </ul>
      <div className="buttons">
        {free?.map((p) => (
          <Action
            key={p.name}
            onClick={async () => {
              const { url } = await api<{ url: string }>("POST", `/auth/oauth/${p.name}/link`);
              window.location.assign(url);
            }}
          >
            Link {p.label}
          </Action>
        ))}
      </div>
    </Section>
  );
}
