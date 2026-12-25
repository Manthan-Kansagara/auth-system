import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { api, signOutHere } from "../api/client";
import type { AuditEvent, Session } from "../api/types";
import { useAuth, useMe } from "../components/auth";
import { device, when } from "../components/format";
import { Action, Badge, Field, Form, Loading, Notice, Problem, Section } from "../components/ui";

export function Settings() {
  return (
    <>
      <h1>Settings</h1>
      <nav className="tabs" aria-label="Settings">
        <NavLink to="/settings" end>
          Profile
        </NavLink>
        <NavLink to="/settings/security">Security</NavLink>
        <NavLink to="/settings/sessions">Devices</NavLink>
        <NavLink to="/settings/activity">Activity</NavLink>
      </nav>
      <Outlet />
    </>
  );
}

export function Profile() {
  const me = useMe();
  const { reload } = useAuth();
  const navigate = useNavigate();
  const [note, setNote] = useState("");
  return (
    <>
      {note && <Notice>{note}</Notice>}
      <Section title="Profile">
        <Form
          submit="Save"
          onSubmit={async ({ name }) => {
            await api("PATCH", "/me", { name });
            await reload();
            setNote("Your name was saved.");
          }}
        >
          <Field label="Name" name="name" defaultValue={me.name} required maxLength={80} />
        </Form>
      </Section>
      <Section title="Email address" intro={`You sign in with ${me.email}.`}>
        <Form
          submit="Change email"
          onSubmit={async ({ email }, form) => {
            await api("POST", "/me/email", { email });
            form.reset();
            setNote(`Open the link we sent to ${email} to finish the change.`);
          }}
        >
          <Field label="New email" name="email" type="email" autoComplete="email" required />
        </Form>
      </Section>
      <Section
        title="Delete account"
        intro="Your account, keys and organizations where you are the only member are deleted for ever."
      >
        <Action
          danger
          confirm="Delete everything? This cannot be undone."
          onClick={async () => {
            await api("DELETE", "/me");
            signOutHere();
            navigate("/login");
          }}
        >
          Delete my account
        </Action>
      </Section>
    </>
  );
}

export function Sessions() {
  const cache = useQueryClient();
  const sessions = useQuery({
    queryKey: ["sessions"],
    queryFn: () => api<Session[]>("GET", "/me/sessions"),
  });
  const reload = () => cache.invalidateQueries({ queryKey: ["sessions"] });
  if (sessions.isPending) return <Loading />;
  return (
    <Section title="Devices" intro="Browsers that are signed in to your account.">
      <Problem error={sessions.error} />
      <ul className="list">
        {sessions.data?.map((s) => (
          <li key={s.id}>
            <div>
              <strong>{device(s.user_agent)}</strong> {s.current && <Badge>This device</Badge>}{" "}
              {s.mfa && <Badge tone="good">2 steps</Badge>}
              <small>
                {s.ip} · signed in {when(s.created_at)} with {s.method.replace("_", " ")} · last
                active {when(s.last_used_at)}
              </small>
            </div>
            {!s.current && (
              <Action onClick={() => api("DELETE", `/me/sessions/${s.id}`).then(reload)}>
                Sign out
              </Action>
            )}
          </li>
        ))}
      </ul>
      {(sessions.data?.length ?? 0) > 1 && (
        <Action danger onClick={() => api("POST", "/me/sessions/end-others").then(reload)}>
          Sign out all other devices
        </Action>
      )}
    </Section>
  );
}

export function EventTable({ events }: { events: AuditEvent[] }) {
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            <th>When</th>
            <th>What</th>
            <th>Who</th>
            <th>From</th>
            <th>Details</th>
          </tr>
        </thead>
        <tbody>
          {events.map((e) => (
            <tr key={e.id}>
              <td className="nowrap">{when(e.created_at)}</td>
              <td>
                <code>{e.action}</code>
              </td>
              <td>{e.actor_email ?? "—"}</td>
              <td>
                {e.ip}
                <small>{device(e.user_agent)}</small>
              </td>
              <td>
                {Object.entries(e.detail)
                  .map(([key, value]) => `${key}: ${value}`)
                  .join(", ")}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Activity() {
  const events = useQuery({
    queryKey: ["activity"],
    queryFn: () => api<AuditEvent[]>("GET", "/me/activity"),
  });
  if (events.isPending) return <Loading />;
  return (
    <Section title="Recent activity" intro="Security events on your account.">
      <Problem error={events.error} />
      <EventTable events={events.data ?? []} />
    </Section>
  );
}
