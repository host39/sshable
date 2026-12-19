import type { ButtonHTMLAttributes, FC, PropsWithChildren } from "react";

type ButtonVariant = "blue" | "red" | "white";

type ButtonProps = {
  variant?: ButtonVariant;
} & ButtonHTMLAttributes<HTMLButtonElement>;

const BASE_CLASSES =
  "inline-flex items-center justify-center rounded-md px-3 py-1.5 text-sm font-medium shadow-sm transition focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-500 disabled:cursor-not-allowed disabled:opacity-60";

const VARIANT_CLASSES: Record<ButtonVariant, string> = {
  blue: "bg-blue-600 text-white hover:bg-blue-700",
  red: "bg-red-600 text-white hover:bg-red-700",
  white:
    "border border-gray-300 bg-white text-slate-900 hover:bg-slate-50 dark:border-gray-600 dark:bg-gray-800 dark:text-slate-100 dark:hover:bg-gray-700",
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
