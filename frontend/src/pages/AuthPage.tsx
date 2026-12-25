import type { ReactNode } from "react";

export function AuthPage({
  title,
  intro,
  children,
  footer,
}: {
  title: string;
  intro?: ReactNode;
  children?: ReactNode;
  footer?: ReactNode;
}) {
  return (
    <main className="narrow">
      <div className="brand">
        <img src="/icon.svg" alt="" width="32" height="32" /> AuthKit
      </div>
      <div className="card">
        <h1>{title}</h1>
        {intro && <p className="muted">{intro}</p>}
        {children}
      </div>
      {footer && <p className="footer">{footer}</p>}
    </main>
  );
}
