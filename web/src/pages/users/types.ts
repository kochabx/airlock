
import type { User, UserOptions } from "../../lib/types.ts";

export type Kind = "user" | "service";

export interface Editing {
  user: User | null;
  kind: Kind;
  options: UserOptions;
}
