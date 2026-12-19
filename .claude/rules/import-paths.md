---
paths:
  - "**/*.{ts,tsx,js,mjs}"
---

# Import Paths (TypeScript)

Never use `./` or `../` in imports or re-exports. Biome enforces this.

**Cross-package**: use the published name `@sshable/<package>`.

**Within-package**: use `@<short-name>/<path-from-src>`, for example `@web/`.

```typescript
// BAD
import { Layout } from "./Base";
import { log } from "../../logging";

// GOOD
import { Layout } from "@web/components/Layout/Base";
import { log } from "@web/logging";
```

New packages: add `"@<short-name>/*"` to the **root** `tsconfig.json` `paths`, plus an alias in `apps/web/rsbuild.config.ts` and `apps/web/tsconfig.json` when the web app needs it. Cross-package imports use workspace `dependencies` and `package.json` `exports`, not tsconfig paths alone. Does not apply to `package.json` exports or `node_modules`.

Rust has its own rule: `rust-imports`.

## No Inline Import Type Queries

Do not use TypeScript import type queries (`import("module").Type` or `typeof import("module")`) in type positions. Import types at the top of the file instead. Indexed access on imported types (for example `Props["children"]`) is fine.

```typescript
// BAD
type Props = {
  children: import("react").ReactNode;
};

// GOOD
import type { ReactNode } from "react";

type Props = {
  children: ReactNode;
};
```
