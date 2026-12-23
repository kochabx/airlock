import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useDeleteRoleMutation } from "@/features/roles/queries.ts";
import { RoleEditor } from "@/features/roles/RoleEditorModal.tsx";
import { RoleList } from "@/features/roles/RoleList.tsx";
import { API, get } from "@/shared/api/client.ts";
import type { RegistryView, RoleView, Snapshot } from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { useConsoleQuery } from "@/shared/query/useConsoleQuery.ts";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import { PageHead, RefreshButton } from "@/shared/ui/ui.tsx";

export function Roles({ readOnly }: { readOnly: boolean }) {
	const [editing, setEditing] = useState<RoleView | "new" | null>(null);
	const [upstreams, setUpstreams] = useState<string[]>([]);
	const { confirm, askTOTP, fail } = useFeedback();
	const {
		data,
		isFetching: busy,
		isError,
		refetch: load,
	} = useConsoleQuery({
		queryKey: queryKeys.roles,
		queryFn: ({ signal }) => get<{ roles: RoleView[] }>(API.roles, { signal }),
	});

	useEffect(() => {
		if (!editing || readOnly) return;
		const request = new AbortController();
		void get<Snapshot>(API.snapshot, { signal: request.signal }).then(
			(s) => setUpstreams((s.upstreams ?? []).map((u) => u.name).sort()),
			() => {
				if (!request.signal.aborted) setUpstreams([]);
			},
		);
		return () => request.abort();
	}, [editing, readOnly]);

	const { data: registryData } = useQuery({
		queryKey: queryKeys.registry,
		queryFn: ({ signal }) => get<RegistryView>(API.registry, { signal }),
		enabled: Boolean(editing) && !readOnly,
		retry: false,
	});

	const deleteMutation = useDeleteRoleMutation();
	const remove = async (role: RoleView) => {
		if (!(await confirm("删除角色", `确认删除「${role.name}」？`, "删除")))
			return;
		const done = await askTOTP(
			"删除角色",
			`输入验证码以删除「${role.name}」。`,
			(totp) => deleteMutation.mutateAsync({ name: role.name, totp }),
			"删除",
		).catch((err) => {
			fail(err);
			return null;
		});
		if (!done) return;
		await load();
	};

	return (
		<section className="tab">
			<PageHead title="角色管理">
				<RefreshButton busy={busy} onClick={() => void load()} />
				{!readOnly && (
					<button type="button" onClick={() => setEditing("new")}>
						新建角色
					</button>
				)}
			</PageHead>
			<RoleList
				roles={data?.roles ?? null}
				isError={isError}
				readOnly={readOnly}
				onOpen={setEditing}
				onDelete={(role) => void remove(role)}
			/>
			{editing && (
				<RoleEditor
					role={editing === "new" ? null : editing}
					readOnly={
						readOnly ||
						(editing !== "new" &&
							(editing.source === "yaml" || !!editing.shadowed))
					}
					upstreams={upstreams}
					tools={registryData?.tools ?? []}
					close={() => setEditing(null)}
					saved={async () => {
						setEditing(null);
						await load();
					}}
				/>
			)}
		</section>
	);
}
