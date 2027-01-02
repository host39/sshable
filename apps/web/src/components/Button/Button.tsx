import type { ComponentPropsWithRef, FC, PropsWithChildren } from "react";

type ButtonVariant = "blue" | "red" | "white";

type ButtonProps = {
  variant?: ButtonVariant;
} & ComponentPropsWithRef<"button">;

const BASE_CLASSES =
  "inline-flex min-h-8 items-center justify-center rounded px-2.5 py-1 text-sm font-medium disabled:cursor-not-allowed disabled:opacity-60";

const VARIANT_CLASSES: Record<ButtonVariant, string> = {
  blue: "button-primary",
  red: "button-danger",
  white: "button-neutral",
};

const Button: FC<PropsWithChildren<ButtonProps>> = ({
  children,
  className,
  variant = "blue",
  type = "button",
  ...rest
}) => (
  <button
    type={type}
    className={`${BASE_CLASSES} ${VARIANT_CLASSES[variant]} ${className ?? ""}`}
    {...rest}
  >
    {children}
  </button>
);

export default Button;
