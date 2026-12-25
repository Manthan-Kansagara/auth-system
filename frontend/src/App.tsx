import { Link, NavLink, Navigate, Outlet, Route, Routes } from "react-router-dom";
import { Home, RequireAuth, useAuth, useMe } from "./components/auth";
import { ProveDialog } from "./components/ProveDialog";
import { Action } from "./components/ui";
import { Admin, AdminAudit, AdminRoles, AdminUsers } from "./pages/Admin";
import {
  ConfirmEmailChange,
  ForgotPassword,
  MagicLink,
  ResetPassword,
  VerifyEmail,
} from "./pages/EmailLinks";
import { Login, LoginVerify } from "./pages/Login";
import { AcceptInvite, Organization, Organizations } from "./pages/Organizations";
import { Activity, Profile, Sessions, Settings } from "./pages/Settings";
import { Security } from "./pages/Security";
import { Signup } from "./pages/Signup";

function Layout() {
  const me = useMe();
  const { logout } = useAuth();
  const canAdmin = me.permissions.some((p) => p === "users:read" || p === "audit:read");
  return (
    <>
      <header className="top">
        <Link to="/" className="brand">
          <img src="/icon.svg" alt="" width="24" height="24" /> AuthKit
        </Link>
        <nav aria-label="Main">
          <NavLink to="/organizations">Organizations</NavLink>
          <NavLink to="/settings">Settings</NavLink>
          {canAdmin && <NavLink to="/admin">Admin</NavLink>}
        </nav>
        <span className="who">{me.email}</span>
        <Action onClick={logout}>Sign out</Action>
      </header>
      <main>
        <Outlet />
      </main>
      <ProveDialog />
    </>
  );
}

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/login/verify" element={<LoginVerify />} />
      <Route path="/signup" element={<Signup />} />
      <Route path="/verify-email" element={<VerifyEmail />} />
      <Route path="/magic-link" element={<MagicLink />} />
      <Route path="/forgot-password" element={<ForgotPassword />} />
      <Route path="/reset-password" element={<ResetPassword />} />
      <Route path="/confirm-email-change" element={<ConfirmEmailChange />} />
      <Route
        element={
          <RequireAuth>
            <Layout />
          </RequireAuth>
        }
      >
        <Route path="/" element={<Home />} />
        <Route path="/invite" element={<AcceptInvite />} />
        <Route path="/organizations" element={<Organizations />} />
        <Route path="/organizations/:id" element={<Organization />} />
        <Route path="/settings" element={<Settings />}>
          <Route index element={<Profile />} />
          <Route path="security" element={<Security />} />
          <Route path="sessions" element={<Sessions />} />
          <Route path="activity" element={<Activity />} />
        </Route>
        <Route path="/admin" element={<Admin />}>
          <Route index element={<AdminUsers />} />
          <Route path="roles" element={<AdminRoles />} />
          <Route path="audit" element={<AdminAudit />} />
        </Route>
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
