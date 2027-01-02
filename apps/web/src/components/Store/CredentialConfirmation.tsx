import { api, type CredentialChange } from "@web/api";
import { KeyRequest } from "@web/components/Store/KeyRequest";
import type { FC } from "react";

export const CredentialConfirmation: FC<{
  change: CredentialChange;
  onConfirmed: () => void;
}> = ({ change, onConfirmed }) => (
  <KeyRequest
    request={async (pin, device) => {
      await api.authorizeStoreChange(change, pin, device);
      onConfirmed();
    }}
    label="Verify an Existing Security Key"
    touch="Touch an existing store security key when it blinks."
  />
);
