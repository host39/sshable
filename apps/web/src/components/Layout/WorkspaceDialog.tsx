import { type ReactNode, useEffect, useRef } from "react";

type DialogProps = {
  title: string;
  onDismiss: () => void;
  children: ReactNode;
};

export function WorkspaceDialog({ title, onDismiss, children }: DialogProps) {
  const ref = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const dialog = ref.current;
    const previousFocus = document.activeElement;
    if (!dialog) return;
    dialog.showModal();
    dialog.querySelector<HTMLElement>("[data-dialog-focus]")?.focus();
    return () => {
      dialog.close();
      queueMicrotask(() => {
        if (document.querySelector("dialog[open]")) return;
        if (previousFocus instanceof HTMLElement && previousFocus.isConnected) {
          previousFocus.focus();
        } else {
          document.querySelector<HTMLElement>("[data-workspace-focus]")?.focus();
        }
      });
    };
  }, []);

  return (
    <dialog
      ref={ref}
      className="workspace-dialog"
      aria-label={title}
      onCancel={(event) => {
        event.preventDefault();
        onDismiss();
      }}
    >
      {children}
    </dialog>
  );
}
