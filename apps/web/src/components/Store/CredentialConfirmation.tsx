import { api, type CredentialChange } from "@web/api";
import { KeyRequest } from "@web/components/Store/KeyRequest";
import type { FC } from "react";

export const CredentialConfirmation: FC<{
  change: CredentialChange;
  onConfirmed: () => void;
  label?: string;
}> = ({ change, onConfirmed, label = "Verify an Existing Security Key" }) => (
  <KeyRequest
    request={async (pin, device) => {
      await api.authorizeStoreChange(change, pin, device);
      onConfirmed();
    }}
    label={label}
    touch="Touch an existing store security key when it blinks."
  />
);
