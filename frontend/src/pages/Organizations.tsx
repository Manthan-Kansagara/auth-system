import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router-dom";
import { ApiError, api } from "../api/client";
import type {
  ApiKey,
  AuditEvent,
  Invite,
  Member,
  Org,
  OrgDetail,
  OrgRole,
  Project,
} from "../api/types";
import { useMe } from "../components/auth";
import { when } from "../components/format";
import {
  Action,
  Badge,
  Field,
  Form,
  Loading,
  Notice,
  Problem,
  Secret,
  Section,
  SelectField,
} from "../components/ui";
import { EventTable } from "./Settings";

const ROLES: OrgRole[] = ["viewer", "member", "admin", "owner"];

export function Organizations() {
  const navigate = useNavigate();
  const orgs = useQuery({ queryKey: ["orgs"], queryFn: () => api<Org[]>("GET", "/orgs") });
  if (orgs.isPending) return <Loading />;
  return (
    <>
      <h1>Organizations</h1>
      <Problem error={orgs.error} />
      <Section
        title="Yours"
        intro={orgs.data?.length ? undefined : "You are not in an organization yet."}
      >
        <ul className="list">
          {orgs.data?.map((org) => (
            <li key={org.id}>
              <Link to={`/organizations/${org.id}`}>
                <strong>{org.name}</strong>
              </Link>
              <Badge>{org.role}</Badge>
            </li>
          ))}
        </ul>
      </Section>
      <Section title="New organization">
        <Form
          inline
          submit="Create"
          onSubmit={async ({ name }) =>
            navigate(`/organizations/${(await api<Org>("POST", "/orgs", { name })).id}`)
          }
        >
          <Field label="Organization name" name="name" required maxLength={80} />
        </Form>
      </Section>
    </>
  );
}

export function Organization() {
  const { id = "" } = useParams();
  const org = useQuery({
    queryKey: ["org", id],
    queryFn: () => api<OrgDetail>("GET", `/orgs/${id}`),
  });
  if (org.isPending) return <Loading />;
  if (org.error)
    return (
      <>
        <Problem error={org.error} />
        {org.error instanceof ApiError && org.error.code === "mfa_required" && (
          <>
            <p>
              <Link to="/settings/security">Set up two-step verification</Link>
            </p>
            <LeaveButton id={id} />
          </>
        )}
      </>
    );
  const can = (permission: string) => org.data.permissions.includes(permission);
  return (
    <>
      <h1>
        {org.data.name} <Badge>{org.data.role}</Badge>
      </h1>
      <Projects id={id} can={can} />
      <Members id={id} role={org.data.role} canManage={can("members:manage")} />
      {can("members:manage") && <Invites id={id} role={org.data.role} />}
      <ApiKeys id={id} canWrite={can("projects:write")} />
      {can("org:update") && <OrgSettings org={org.data} canDelete={can("org:delete")} />}
      {can("org:audit") && <OrgActivity id={id} />}
    </>
  );
}

function LeaveButton({ id }: { id: string }) {
  const cache = useQueryClient();
  const navigate = useNavigate();
  return (
    <Action
      danger
      confirm="Leave?"
      onClick={async () => {
        await api("POST", `/orgs/${id}/leave`);
        await cache.invalidateQueries({ queryKey: ["orgs"] });
        navigate("/organizations");
      }}
    >
      Leave
    </Action>
  );
}

function useList<T>(id: string, name: string) {
  const cache = useQueryClient();
  const key = ["org", id, name];
  const query = useQuery({ queryKey: key, queryFn: () => api<T[]>("GET", `/orgs/${id}/${name}`) });
  return {
    items: query.data ?? [],
    error: query.error,
    reload: () => cache.invalidateQueries({ queryKey: key }),
  };
}

function Projects({ id, can }: { id: string; can: (permission: string) => boolean }) {
  const me = useMe();
  const { items, error, reload } = useList<Project>(id, "projects");
  return (
    <Section title="Projects" intro="Members can change their own projects, admins can change all.">
      <Problem error={error} />
      <ul className="list">
        {items.map((p) => (
          <li key={p.id}>
            <strong>{p.name}</strong>
            {(can("projects:write_any") || (can("projects:write") && p.created_by === me.id)) && (
              <Action
                danger
                confirm="Delete it?"
                onClick={() => api("DELETE", `/orgs/${id}/projects/${p.id}`).then(reload)}
              >
                Delete
              </Action>
            )}
          </li>
        ))}
      </ul>
      {can("projects:write") && (
        <Form
          inline
          submit="Add project"
          onSubmit={async ({ name }, form) => {
            await api("POST", `/orgs/${id}/projects`, { name });
            form.reset();
            await reload();
          }}
        >
          <Field label="Project name" name="name" required maxLength={80} />
        </Form>
      )}
    </Section>
  );
}

/** The roles this person may hand out: owners all, admins only those below admin. */
const assignable = (role: OrgRole) =>
  role === "owner" ? ROLES : ROLES.slice(0, ROLES.indexOf(role));

const RoleOptions = ({ roles }: { roles: OrgRole[] }) =>
  roles.map((role) => <option key={role}>{role}</option>);

function Members({ id, role, canManage }: { id: string; role: OrgRole; canManage: boolean }) {
  const me = useMe();
  const cache = useQueryClient();
  const { items, error, reload } = useList<Member>(id, "members");
  const [problem, setProblem] = useState<Error | null>(null);
  const allowed = assignable(role);

  async function change(member: Member, next: string) {
    setProblem(null);
    try {
      await api("PUT", `/orgs/${id}/members/${member.user_id}`, { role: next });
      await cache.invalidateQueries({ queryKey: ["org", id] });
    } catch (reason) {
      setProblem(reason as Error);
    }
  }

  return (
    <Section title="Members">
      <Problem error={error ?? problem} />
      <ul className="list">
        {items.map((m) => {
          const manageable = canManage && allowed.includes(m.role);
          return (
            <li key={m.user_id}>
              <div>
                <strong>{m.name}</strong>
                <small>{m.email}</small>
              </div>
              <span className="buttons">
                {manageable ? (
                  <select
                    aria-label={`Role of ${m.email}`}
                    value={m.role}
                    onChange={(event) => change(m, event.target.value)}
                  >
                    <RoleOptions roles={allowed} />
                  </select>
                ) : (
                  <Badge>{m.role}</Badge>
                )}
                {m.user_id === me.id ? (
                  <LeaveButton id={id} />
                ) : (
                  manageable && (
                    <Action
                      danger
                      confirm="Remove?"
                      onClick={() => api("DELETE", `/orgs/${id}/members/${m.user_id}`).then(reload)}
                    >
                      Remove
                    </Action>
                  )
                )}
              </span>
            </li>
          );
        })}
      </ul>
    </Section>
  );
}

function Invites({ id, role }: { id: string; role: OrgRole }) {
  const { items, error, reload } = useList<Invite>(id, "invitations");
  return (
    <Section title="Invitations">
      <Problem error={error} />
      <ul className="list">
        {items.map((i) => (
          <li key={i.id}>
            <div>
              <strong>{i.email}</strong> <Badge>{i.role}</Badge>
              <small>valid until {when(i.expires_at)}</small>
            </div>
            <Action onClick={() => api("DELETE", `/orgs/${id}/invitations/${i.id}`).then(reload)}>
              Cancel invitation
            </Action>
          </li>
        ))}
      </ul>
      <Form
        inline
        submit="Invite"
        onSubmit={async ({ email, role: wanted }, form) => {
          await api("POST", `/orgs/${id}/invitations`, { email, role: wanted });
          form.reset();
          await reload();
        }}
      >
        <Field label="Email to invite" name="email" type="email" required />
        <SelectField label="Role" name="role" defaultValue="member">
          <RoleOptions roles={assignable(role)} />
        </SelectField>
      </Form>
    </Section>
  );
}

function ApiKeys({ id, canWrite }: { id: string; canWrite: boolean }) {
  const { items, error, reload } = useList<ApiKey>(id, "api-keys");
  const [secret, setSecret] = useState("");
  return (
    <Section
      title="Your API keys"
      intro="For scripts. A key can only reach the projects of this organization."
    >
      <Problem error={error} />
      {secret && (
        <>
          <Notice>Copy the key now. We store only a hash, so it cannot be shown again.</Notice>
          <Secret text={secret} label="New API key" />
        </>
      )}
      <ul className="list">
        {items.map((k) => (
          <li key={k.id}>
            <div>
              <strong>{k.name}</strong> <code>{k.prefix}…</code>
              <small>
                {k.scopes.join(", ")} · until {when(k.expires_at)} · last used{" "}
                {when(k.last_used_at)}
              </small>
            </div>
            <Action
              danger
              confirm="Revoke it?"
              onClick={() => api("DELETE", `/orgs/${id}/api-keys/${k.id}`).then(reload)}
            >
              Revoke
            </Action>
          </li>
        ))}
      </ul>
      <Form
        inline
        submit="Create key"
        onSubmit={async ({ name, scope, days }, form) => {
          const body = { name, scopes: [scope], days: Number(days) };
          setSecret((await api<{ secret: string }>("POST", `/orgs/${id}/api-keys`, body)).secret);
          form.reset();
          await reload();
        }}
      >
        <Field label="Key name" name="name" required maxLength={80} />
        <SelectField label="Access" name="scope">
          <option value="projects:read">Read projects</option>
          {canWrite && <option value="projects:write">Read and write projects</option>}
        </SelectField>
        <SelectField label="Valid for" name="days" defaultValue="90">
          <option value="7">7 days</option>
          <option value="90">90 days</option>
          <option value="365">1 year</option>
        </SelectField>
      </Form>
    </Section>
  );
}

function OrgSettings({ org, canDelete }: { org: OrgDetail; canDelete: boolean }) {
  const cache = useQueryClient();
  const navigate = useNavigate();
  return (
    <Section title="Organization settings">
      <Form
        submit="Save"
        onSubmit={async ({ name, mfa }) => {
          await api("PUT", `/orgs/${org.id}`, { name, require_mfa: mfa === "on" });
          await cache.invalidateQueries({ queryKey: ["org"] });
          await cache.invalidateQueries({ queryKey: ["orgs"] });
        }}
      >
        <Field label="Name" name="name" defaultValue={org.name} required maxLength={80} />
        <label className="check">
          <input type="checkbox" name="mfa" defaultChecked={org.require_mfa} /> Everyone needs
          two-step verification
        </label>
      </Form>
      {canDelete && (
        <Action
          danger
          confirm="Delete the organization and its projects?"
          onClick={async () => {
            await api("DELETE", `/orgs/${org.id}`);
            await cache.invalidateQueries({ queryKey: ["orgs"] });
            navigate("/organizations");
          }}
        >
          Delete organization
        </Action>
      )}
    </Section>
  );
}

function OrgActivity({ id }: { id: string }) {
  const { items, error } = useList<AuditEvent>(id, "activity");
  return (
    <Section title="Activity">
      <Problem error={error} />
      <EventTable events={items} />
    </Section>
  );
}

export function AcceptInvite() {
  const token = new URLSearchParams(useLocation().hash.slice(1)).get("token") ?? "";
  const me = useMe();
  const cache = useQueryClient();
  const navigate = useNavigate();
  const invite = useQuery({
    queryKey: ["invite", token],
    queryFn: () =>
      api<{ organization: string; role: OrgRole }>("POST", "/invitations/preview", { token }),
  });
  if (invite.isPending) return <Loading />;
  if (invite.error)
    return (
      <Section title="Invitation" intro={`You are signed in as ${me.email}.`}>
        <Problem error={invite.error} />
      </Section>
    );
  return (
    <Section
      title={`Join ${invite.data.organization}`}
      intro={`You were invited as ${invite.data.role}.`}
    >
      <Action
        onClick={async () => {
          const { org_id } = await api<{ org_id: string }>("POST", "/invitations/accept", {
            token,
          });
          await cache.invalidateQueries({ queryKey: ["orgs"] });
          navigate(`/organizations/${org_id}`);
        }}
      >
        Accept invitation
      </Action>
    </Section>
  );
}
