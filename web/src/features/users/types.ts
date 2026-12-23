import type { User, UserOptions } from "@/shared/lib/types.ts";

export type Kind = "user" | "service";

export interface Editing {
	user: User | null;
	kind: Kind;
	options: UserOptions;
}
