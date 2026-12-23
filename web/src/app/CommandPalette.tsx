import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import { type Tab, tabs } from "@/shared/lib/tabs.ts";
import type { Plan } from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { Icon, icons } from "@/shared/ui/Icon.tsx";

interface CommandItem {
	id: string;
	group: "pending" | "nav";
	title: string;
	subtitle?: string;
	badge?: string;
	keywords: string;
	onSelect: () => void;
}

const navOrder: Tab[] = [
	"status",
	"approvals",
	"grants",
	"audit",
	"config",
	"governance",
	"registry",
	"exports",
	"roles",
	"users",
	"account",
];

export function CommandPalette({
	open,
	onClose,
	allowed,
	onNavigate,
	onSelectPlan,
}: {
	open: boolean;
	onClose: () => void;
	allowed: (tab: Tab) => boolean;
	onNavigate: (tab: Tab) => void;
	onSelectPlan: (query: string) => void;
}) {
	const [query, setQuery] = useState("");
	const [activeIndex, setActiveIndex] = useState(0);
	const inputRef = useRef<HTMLInputElement>(null);
	const queryClient = useQueryClient();

	useEffect(() => {
		if (!open) return;
		setQuery("");
		setActiveIndex(0);
		const raf = window.requestAnimationFrame(() => {
			inputRef.current?.focus();
		});
		return () => window.cancelAnimationFrame(raf);
	}, [open]);

	const items = useMemo<CommandItem[]>(() => {
		if (!open) return [];
		const list: CommandItem[] = [];

		if (allowed("approvals")) {
			const cached = queryClient.getQueryData<{ plans?: Plan[] }>(
				queryKeys.approvals,
			);
			const pending = (cached?.plans ?? [])
				.filter((p) => p.state === "planned")
				.slice(0, 5);
			for (const plan of pending) {
				list.push({
					id: `plan-${plan.id}`,
					group: "pending",
					title: plan.tool || plan.id,
					subtitle: `${plan.owner || "未知主体"} · ${plan.impact || "默认环境"}`,
					badge: "待审批",
					keywords: `${plan.id} ${plan.tool ?? ""} ${plan.owner ?? ""} ${plan.traceId ?? ""}`,
					onSelect: () => {
						onSelectPlan(plan.id);
						onClose();
					},
				});
			}
		}

		for (const tab of navOrder) {
			if (!allowed(tab)) continue;
			list.push({
				id: `nav-${tab}`,
				group: "nav",
				title: tabs[tab].title,
				subtitle: `前往 /${tab}`,
				keywords: `${tabs[tab].title} ${tab}`,
				onSelect: () => {
					onNavigate(tab);
					onClose();
				},
			});
		}

		return list;
	}, [open, allowed, queryClient, onSelectPlan, onNavigate, onClose]);

	const filtered = useMemo(() => {
		const q = query.trim().toLowerCase();
		if (!q) return items;
		return items.filter(
			(item) =>
				item.title.toLowerCase().includes(q) ||
				(item.subtitle?.toLowerCase().includes(q) ?? false) ||
				item.keywords.toLowerCase().includes(q),
		);
	}, [items, query]);

	useEffect(() => {
		if (!open) return;
		const onKeyDown = (e: KeyboardEvent) => {
			if (e.key === "Escape") {
				e.preventDefault();
				onClose();
				return;
			}
			if (e.key === "ArrowDown") {
				e.preventDefault();
				setActiveIndex((i) =>
					filtered.length ? (i + 1) % filtered.length : 0,
				);
			} else if (e.key === "ArrowUp") {
				e.preventDefault();
				setActiveIndex((i) =>
					filtered.length ? (i - 1 + filtered.length) % filtered.length : 0,
				);
			} else if (e.key === "Enter" && filtered[activeIndex]) {
				e.preventDefault();
				filtered[activeIndex].onSelect();
			}
		};
		document.addEventListener("keydown", onKeyDown);
		return () => document.removeEventListener("keydown", onKeyDown);
	}, [open, filtered, activeIndex, onClose]);

	if (!open) return null;

	const groups: { key: CommandItem["group"]; label: string }[] = [
		{ key: "pending", label: "待处理审批" },
		{ key: "nav", label: "页面导航" },
	];

	let runningIndex = 0;

	return (
		<div className="palette-backdrop">
			<button
				type="button"
				className="palette-backdrop-scrim"
				aria-label="关闭快速检索"
				tabIndex={-1}
				onClick={onClose}
			/>
			<div
				className="palette-modal"
				role="dialog"
				aria-modal="true"
				aria-label="快速检索"
			>
				<div className="palette-input-wrap">
					<Icon d={icons.search} className="palette-search-icon" />
					<input
						ref={inputRef}
						type="search"
						className="palette-input"
						value={query}
						onChange={(e) => {
							setQuery(e.target.value);
							setActiveIndex(0);
						}}
						placeholder="搜索视图或待审批计划…"
						aria-label="快速检索输入"
						autoComplete="off"
					/>
					<span className="kbd-chip">ESC</span>
				</div>
				<div className="palette-results">
					{filtered.length === 0 ? (
						<div className="palette-empty">未找到匹配的项目</div>
					) : (
						groups.map((group) => {
							const groupItems = filtered.filter((i) => i.group === group.key);
							if (!groupItems.length) return null;
							return (
								<div key={group.key}>
									<div className="palette-section">{group.label}</div>
									{groupItems.map((item) => {
										const idx = runningIndex++;
										const isActive = idx === activeIndex;
										return (
											<button
												key={item.id}
												type="button"
												className={
													"palette-item" + (isActive ? " selected" : "")
												}
												onMouseEnter={() => setActiveIndex(idx)}
												onClick={item.onSelect}
											>
												<span className="palette-item-main">
													<span className="palette-item-title">
														{item.title}
													</span>
													{item.subtitle && (
														<span className="palette-item-sub">
															{item.subtitle}
														</span>
													)}
												</span>
												{item.badge && (
													<span className="mode-pill approve">
														{item.badge}
													</span>
												)}
											</button>
										);
									})}
								</div>
							);
						})
					)}
				</div>
			</div>
		</div>
	);
}
