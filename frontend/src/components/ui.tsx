import { useId, useState, type ComponentProps, type FormEvent, type ReactNode } from "react";

export function Loading() {
  return (
    <p className="loading" role="status">
      Loading…
    </p>
  );
}

export function Problem({ error }: { error: Error | null | undefined }) {
  return error ? (
    <p className="alert bad" role="alert">
      {error.message}
    </p>
  ) : null;
}

export function Notice({ children }: { children: ReactNode }) {
  return (
    <p className="alert good" role="status">
      {children}
    </p>
  );
}

type FieldProps = ComponentProps<"input"> & { label: string; hint?: string };

export function Field({ label, hint, ...input }: FieldProps) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <input id={id} aria-describedby={hint ? `${id}-hint` : undefined} {...input} />
      {hint && <small id={`${id}-hint`}>{hint}</small>}
    </div>
  );
}

export function SelectField({ label, ...select }: ComponentProps<"select"> & { label: string }) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <select id={id} {...select} />
    </div>
  );
}

export function CodeField({ label = "6-digit code", ...input }: Partial<FieldProps>) {
  return (
    <Field
      label={label}
      name="code"
      required
      autoComplete="one-time-code"
      inputMode="numeric"
      className="code"
      {...input}
    />
  );
}

/** A form that gives its values as an object and shows progress and errors. */
export function Form({
  submit,
  children,
  onSubmit,
  danger = false,
  inline = false,
}: {
  submit: string;
  children?: ReactNode;
  onSubmit: (values: Record<string, string>, form: HTMLFormElement) => Promise<unknown>;
  danger?: boolean;
  inline?: boolean;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);

  async function handle(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    setBusy(true);
    setError(null);
    try {
      await onSubmit(Object.fromEntries(new FormData(form)) as Record<string, string>, form);
    } catch (reason) {
      setError(reason as Error);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={handle} className={inline ? "inline" : undefined}>
      <Problem error={error} />
      {children}
      <button className={danger ? "danger" : "primary"} disabled={busy}>
        {busy ? "Please wait…" : submit}
      </button>
    </form>
  );
}

/** A button for one action. With `confirm`, the first click only asks. */
export function Action({
  children,
  onClick,
  confirm,
  danger = false,
}: {
  children: ReactNode;
  onClick: () => Promise<unknown>;
  confirm?: string;
  danger?: boolean;
}) {
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);

  async function run() {
    setBusy(true);
    setError(null);
    try {
      await onClick();
    } catch (reason) {
      setError(reason as Error);
    } finally {
      setBusy(false);
      setAsking(false);
    }
  }

  return (
    <span className="action">
      {asking ? (
        <>
          <span>{confirm}</span>
          <button type="button" className="danger" disabled={busy} onClick={run}>
            Yes, continue
          </button>
          <button type="button" disabled={busy} onClick={() => setAsking(false)}>
            Cancel
          </button>
        </>
      ) : (
        <button
          type="button"
          className={danger ? "danger" : undefined}
          disabled={busy}
          onClick={confirm ? () => setAsking(true) : run}
        >
          {busy ? "Please wait…" : children}
        </button>
      )}
      <Problem error={error} />
    </span>
  );
}

export function Section({
  title,
  intro,
  children,
}: {
  title: string;
  intro?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <section className="card">
      <h2>{title}</h2>
      {intro && <p className="muted">{intro}</p>}
      {children}
    </section>
  );
}

export function Badge({ tone, children }: { tone?: "good" | "bad"; children: ReactNode }) {
  return <span className={`badge ${tone ?? ""}`}>{children}</span>;
}

/** Shows a secret that will not be shown again. */
export function Secret({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="secret">
      <pre aria-label={label}>{text}</pre>
      <button
        type="button"
        onClick={() => navigator.clipboard.writeText(text).then(() => setCopied(true))}
      >
        {copied ? "Copied" : "Copy"}
      </button>
    </div>
  );
}
