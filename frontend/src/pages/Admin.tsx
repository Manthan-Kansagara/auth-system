import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, NavLink, Outlet } from "react-router-dom";
import { api } from "../api/client";
import type { AdminUser, AuditEvent, Role } from "../api/types";
import { useMe } from "../components/auth";
import { when } from "../components/format";
import { Action, Badge, Field, Form, Loading, Problem, Section } from "../components/ui";
import { EventTable } from "./Settings";

const PERMISSIONS = ["users:read", "users:manage", "roles:manage", "audit:read"];
const PAGE = 20;

export function Admin() {
  const me = useMe();
  const can = (permission: string) => me.permissions.includes(permission);
  if (me.admin_needs_mfa)
    return (
      <Section title="Admin" intro="The admin area needs two-step verification.">
        <p>
          {me.totp_enabled ? (
            "Sign out and in again with your code."
          ) : (
            <Link to="/settings/security">Set up two-step verification</Link>
          )}
        </p>
      </Section>
    );
  return (
    <>
      <h1>Admin</h1>
      <nav className="tabs" aria-label="Admin">
        {can("users:read") && (
          <NavLink to="/admin" end>
            Users
          </NavLink>
        )}
        {can("users:read") && <NavLink to="/admin/roles">Roles</NavLink>}
        {can("audit:read") && <NavLink to="/admin/audit">Audit log</NavLink>}
      </nav>
      <Outlet />
    </>
  );
}

function useRoles() {
  return useQuery({ queryKey: ["roles"], queryFn: () => api<Role[]>("GET", "/admin/roles") });
}

export function AdminUsers() {
  const me = useMe();
  const cache = useQueryClient();
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(0);
  const [editing, setEditing] = useState("");
  const roles = useRoles();
  const query = new URLSearchParams({ search, limit: `${PAGE}`, offset: `${page * PAGE}` });
  const users = useQuery({
    queryKey: ["users", search, page],
    queryFn: () => api<{ total: number; items: AdminUser[] }>("GET", `/admin/users?${query}`),
    placeholderData: keepPreviousData,
  });
  const reload = () => cache.invalidateQueries({ queryKey: ["users"] });
  const can = (permission: string) => me.permissions.includes(permission);
  if (users.isPending) return <Loading />;

  return (
    <Section title="Users" intro={`${users.data?.total ?? 0} found`}>
      <Problem error={users.error ?? roles.error} />
      <Field
        label="Search by name or email"
        type="search"
        value={search}
        onChange={(event) => {
          setSearch(event.target.value);
          setPage(0);
        }}
      />
      <ul className="list">
        {users.data?.items.map((user) => (
          <li key={user.id}>
            <div>
              <strong>{user.email}</strong> {!user.is_active && <Badge tone="bad">suspended</Badge>}{" "}
              {user.totp_enabled && <Badge tone="good">2 steps</Badge>}{" "}
              {user.roles.map((role) => (
                <Badge key={role}>{role}</Badge>
              ))}
              <small>
                {user.name} · joined {when(user.created_at)}
              </small>
              {editing === user.id && roles.data && (
                <Form
                  submit="Save roles"
                  onSubmit={async (values) => {
                    const role_ids = Object.keys(values);
                    await api("PUT", `/admin/users/${user.id}/roles`, { role_ids });
                    setEditing("");
                    await reload();
                  }}
                >
                  {roles.data.map((role) => (
                    <label key={role.id} className="check">
                      <input
                        type="checkbox"
                        name={role.id}
                        defaultChecked={user.roles.includes(role.name)}
                      />{" "}
                      {role.name}
                    </label>
                  ))}
                </Form>
              )}
            </div>
            {user.id !== me.id && (
              <span className="buttons">
                {can("roles:manage") && (
                  <button onClick={() => setEditing(editing === user.id ? "" : user.id)}>
                    Roles
                  </button>
                )}
                {can("users:manage") && (
                  <>
                    <Action
                      onClick={() => api("POST", `/admin/users/${user.id}/sign-out`).then(reload)}
                    >
                      Sign out
                    </Action>
                    {user.totp_enabled && (
                      <Action
                        danger
                        confirm="Turn off 2 steps?"
                        onClick={() =>
                          api("POST", `/admin/users/${user.id}/reset-mfa`).then(reload)
                        }
                      >
                        Reset 2 steps
                      </Action>
                    )}
                    <Action
                      danger={user.is_active}
                      confirm={user.is_active ? "Suspend?" : undefined}
                      onClick={() =>
                        api("PUT", `/admin/users/${user.id}/active`, {
                          active: !user.is_active,
                        }).then(reload)
                      }
                    >
                      {user.is_active ? "Suspend" : "Activate"}
                    </Action>
                  </>
                )}
              </span>
            )}
          </li>
        ))}
      </ul>
      <div className="buttons">
        <button disabled={page === 0} onClick={() => setPage(page - 1)}>
          Previous
        </button>
        <button
          disabled={(page + 1) * PAGE >= (users.data?.total ?? 0)}
          onClick={() => setPage(page + 1)}
        >
          Next
        </button>
      </div>
    </Section>
  );
}

export function AdminRoles() {
  const me = useMe();
  const cache = useQueryClient();
  const roles = useRoles();
  const reload = () => cache.invalidateQueries({ queryKey: ["roles"] });
  const canManage = me.permissions.includes("roles:manage");
  if (roles.isPending) return <Loading />;
  return (
    <>
      <Section title="Roles" intro="A role is a named set of permissions.">
        <Problem error={roles.error} />
        <ul className="list">
          {roles.data?.map((role) => (
            <li key={role.id}>
              <div>
                <strong>{role.name}</strong> {role.is_system && <Badge>built in</Badge>}
                <small>
                  {role.description} · {role.permissions.join(", ") || "no permissions"}
                </small>
              </div>
              {canManage && !role.is_system && (
                <Action
                  danger
                  confirm="Delete it?"
                  onClick={() => api("DELETE", `/admin/roles/${role.id}`).then(reload)}
                >
                  Delete
                </Action>
              )}
            </li>
          ))}
        </ul>
      </Section>
      {canManage && (
        <Section title="New role">
          <Form
            submit="Create role"
            onSubmit={async ({ name, description, ...checked }, form) => {
              const permissions = Object.keys(checked);
              await api("POST", "/admin/roles", { name, description, permissions });
              form.reset();
              await reload();
            }}
          >
            <Field
              label="Role name"
              name="name"
              pattern="[a-z][a-z0-9\-]{1,39}"
              hint="Small letters, digits and dashes"
              required
            />
            <Field label="Description" name="description" maxLength={200} />
            <fieldset>
              <legend>Permissions</legend>
              {PERMISSIONS.map((permission) => (
                <label key={permission} className="check">
                  <input
                    type="checkbox"
                    name={permission}
                    disabled={!me.permissions.includes(permission)}
                  />{" "}
                  <code>{permission}</code>
                </label>
              ))}
            </fieldset>
          </Form>
        </Section>
      )}
    </>
  );
}

export function AdminAudit() {
  const [action, setAction] = useState("");
  const events = useQuery({
    queryKey: ["audit", action],
    queryFn: () => api<AuditEvent[]>("GET", `/admin/audit?${new URLSearchParams({ action })}`),
    placeholderData: keepPreviousData,
  });
  if (events.isPending) return <Loading />;
  return (
    <Section title="Audit log" intro="The 50 newest events.">
      <Problem error={events.error} />
      <Field
        label="Filter by event"
        type="search"
        placeholder="login."
        value={action}
        onChange={(event) => setAction(event.target.value)}
      />
      <EventTable events={events.data ?? []} />
    </Section>
  );
}
