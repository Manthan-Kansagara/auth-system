export type Me = {
  id: string;
  email: string;
  name: string;
  created_at: string;
  has_password: boolean;
  totp_enabled: boolean;
  session_mfa: boolean;
  admin_needs_mfa: boolean;
  permissions: string[];
};

export type LoginResult = {
  status: "ok" | "mfa_required";
  access_token: string | null;
  mfa_token: string | null;
};

export type Session = {
  id: string;
  method: string;
  mfa: boolean;
  ip: string;
  user_agent: string;
  created_at: string;
  last_used_at: string;
  current: boolean;
};

export type Passkey = { id: string; name: string; created_at: string; last_used_at: string | null };
export type Identity = { id: string; provider: string; email: string; created_at: string };
export type Security = { backup_codes_left: number; passkeys: Passkey[]; identities: Identity[] };
export type Provider = { name: string; label: string };

export type AuditEvent = {
  id: string;
  created_at: string;
  action: string;
  actor_email: string | null;
  ip: string;
  user_agent: string;
  detail: Record<string, unknown>;
};

export type OrgRole = "owner" | "admin" | "member" | "viewer";
export type Org = { id: string; name: string; require_mfa: boolean; role: OrgRole };
export type OrgDetail = Org & { permissions: string[] };
export type Member = { user_id: string; name: string; email: string; role: OrgRole };
export type Invite = { id: string; email: string; role: OrgRole; expires_at: string };
export type Project = { id: string; name: string; created_by: string | null };
export type ApiKey = {
  id: string;
  name: string;
  prefix: string;
  scopes: string[];
  expires_at: string;
  last_used_at: string | null;
};

export type AdminUser = {
  id: string;
  email: string;
  name: string;
  is_active: boolean;
  totp_enabled: boolean;
  created_at: string;
  roles: string[];
};
export type Role = {
  id: string;
  name: string;
  description: string;
  is_system: boolean;
  permissions: string[];
};
