import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { outlineButtonClass, primaryButtonClass } from '@shared/components/ui';
import { ACCESS_PRESETS, PERMISSIONS } from './adminApi';

const inputClass =
  'h-11 w-full rounded-[10px] border border-base-content/20 bg-base-100 px-3.5 text-sm text-base-content placeholder:text-base-content/45 focus:border-primary focus:outline-2 focus:outline-offset-0 focus:outline-primary/20';

export function Field({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: ReactNode;
  children: (props: {
    id: string;
    className: string;
    'aria-describedby'?: string;
  }) => ReactNode;
}) {
  const id = useId();
  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={id} className="text-[13px] font-semibold">
        {label}
      </label>
      {children({
        id,
        className: inputClass,
        'aria-describedby': hint ? `${id}-hint` : undefined,
      })}
      {hint && (
        <p id={`${id}-hint`} className="m-0 text-xs text-base-content/65">
          {hint}
        </p>
      )}
    </div>
  );
}

export function ErrorNote({ children }: { children: ReactNode }) {
  return (
    <div
      role="alert"
      className="animate-alert-enter rounded-[10px] bg-error/10 px-3.5 py-3 text-sm font-medium text-error"
    >
      {children}
    </div>
  );
}

const pillTones = {
  good: 'bg-success/10 text-success',
  bad: 'bg-error/10 text-error',
  quiet: 'bg-base-200 text-base-content/70',
};

export function Pill({
  tone,
  children,
}: {
  tone: keyof typeof pillTones;
  children: ReactNode;
}) {
  return (
    <span
      className={`inline-flex h-6 flex-none items-center rounded-full px-2.5 text-xs font-semibold ${pillTones[tone]}`}
    >
      {children}
    </span>
  );
}

// A native modal dialog: the browser provides the focus trap and Escape key.
// Without onClose it can only be left through its own buttons.
export function Dialog({
  title,
  onClose,
  children,
}: {
  title: string;
  onClose?: () => void;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useEffect(() => {
    const dialog = ref.current;
    if (dialog && !dialog.open) dialog.showModal();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      onCancel={event => {
        event.preventDefault();
        onClose?.();
      }}
      className="m-auto max-h-[calc(100dvh-2rem)] w-[min(560px,calc(100vw-2rem))] overflow-y-auto rounded-2xl border border-base-300 bg-base-100 p-6 text-base-content shadow-xl backdrop:bg-black/45"
    >
      <h3
        id={titleId}
        className="m-0 mb-5 text-xl font-semibold tracking-[-0.02em]"
      >
        {title}
      </h3>
      {children}
    </dialog>
  );
}

// Runs an async form action, tracking its pending and error state.
export function DialogForm({
  submitLabel,
  destructive = false,
  onSubmit,
  onCancel,
  children,
}: {
  submitLabel: string;
  destructive?: boolean;
  onSubmit: () => Promise<void>;
  onCancel: () => void;
  children: ReactNode;
}) {
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  return (
    <form
      className="flex flex-col gap-5"
      onSubmit={async event => {
        event.preventDefault();
        setError('');
        setBusy(true);
        try {
          await onSubmit();
        } catch (e) {
          setError(e instanceof Error ? e.message : String(e));
          setBusy(false);
        }
      }}
    >
      {children}
      {error && <ErrorNote>{error}</ErrorNote>}
      <div className="flex flex-wrap justify-end gap-2.5 max-sm:flex-col-reverse">
        <button type="button" className={outlineButtonClass} onClick={onCancel}>
          Cancel
        </button>
        <button
          type="submit"
          disabled={busy}
          className={`${primaryButtonClass} !h-11 ${destructive ? '!bg-error !text-error-content' : ''}`}
        >
          {submitLabel}
        </button>
      </div>
    </form>
  );
}

export function PermissionPicker({
  value,
  available,
  onChange,
}: {
  value: string[];
  available: string[];
  onChange: (value: string[]) => void;
}) {
  const options = PERMISSIONS.filter(p => available.includes(p.id));
  return (
    <fieldset className="m-0 flex flex-col gap-2.5 border-0 p-0">
      <legend className="mb-2 p-0 text-[13px] font-semibold">
        Access level
      </legend>
      <div className="flex flex-wrap gap-2">
        {ACCESS_PRESETS.map(preset => {
          const permissions = preset.permissions.filter(p =>
            available.includes(p),
          );
          if (permissions.length === 0) return null;
          const active =
            permissions.length === value.length &&
            permissions.every(p => value.includes(p));
          return (
            <button
              key={preset.label}
              type="button"
              aria-pressed={active}
              onClick={() => onChange(permissions)}
              className={`h-9 cursor-pointer rounded-lg border px-3 text-[13px] font-semibold transition-colors duration-150 ${
                active
                  ? 'border-secondary bg-secondary text-secondary-content'
                  : 'border-base-content/20 hover:bg-base-200'
              }`}
            >
              {preset.label}
            </button>
          );
        })}
      </div>
      <div className="grid gap-x-4 gap-y-2 sm:grid-cols-2">
        {options.map(p => (
          <label
            key={p.id}
            className="flex cursor-pointer items-center gap-2.5 text-sm"
          >
            <input
              type="checkbox"
              className="checkbox checkbox-sm"
              checked={value.includes(p.id)}
              onChange={e =>
                onChange(
                  e.target.checked
                    ? [...value, p.id]
                    : value.filter(v => v !== p.id),
                )
              }
            />
            {p.label}
          </label>
        ))}
      </div>
    </fieldset>
  );
}
