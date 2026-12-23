import { type ReactNode, useMemo, useRef } from "react";
import { useFeedback } from "@/shared/ui/feedback.tsx";

export type CodeLanguage = "text" | "json" | "yaml" | "rego";

function tokenizeLine(line: string, lang: CodeLanguage): ReactNode[] {
	if (!line) return [" "];
	if (lang === "text") {
		return [line];
	}
	if (lang === "rego") {
		const out: ReactNode[] = [];
		const pattern =
			/(#.*$)|("(?:\\.|[^"])*"|`[^`]*`)|(\b(?:package|import|default|allow|deny|if|in|not|some|every|contains|as|else|with)\b)|(\b(?:true|false|null)\b)|(-?\b\d+(?:\.\d+)?\b)|([{}[\](),.:;=<>!+\-*/])/g;
		let last = 0;
		let keyIdx = 0;
		for (const m of line.matchAll(pattern)) {
			const idx = m.index ?? 0;
			if (idx > last) out.push(line.slice(last, idx));
			const token = m[0];
			let cls = "";
			if (m[1]) cls = "tok-comment";
			else if (m[2]) cls = "tok-str";
			else if (m[3]) cls = "tok-key";
			else if (m[4]) cls = "tok-bool";
			else if (m[5]) cls = "tok-num";
			else if (m[6]) cls = "tok-punct";
			out.push(
				<span key={keyIdx++} className={cls}>
					{token}
				</span>,
			);
			last = idx + token.length;
		}
		if (last < line.length) out.push(line.slice(last));
		return out.length ? out : [line];
	}
	if (lang === "yaml") {
		const out: ReactNode[] = [];
		const trimmed = line.trimStart();
		if (trimmed.startsWith("#")) {
			return [
				<span key={0} className="tok-comment">
					{line}
				</span>,
			];
		}
		let rest = line;
		let keyIdx = 0;

		const leadMatch = /^(\s*(?:-\s+)?)([A-Za-z0-9_.-]+)(\s*:)(.*)$/.exec(rest);
		if (leadMatch) {
			if (leadMatch[1]) {
				out.push(
					<span key={keyIdx++} className="tok-punct">
						{leadMatch[1]}
					</span>,
				);
			}
			out.push(
				<span key={keyIdx++} className="tok-key">
					{leadMatch[2]}
				</span>,
			);
			out.push(
				<span key={keyIdx++} className="tok-punct">
					{leadMatch[3]}
				</span>,
			);
			rest = leadMatch[4];
		}

		const pattern =
			/(#.*$)|("(?:\\.|[^"])*"|'(?:''|[^'])*')|([&*][A-Za-z0-9_-]+)|(\b(?:true|false|null|yes|no)\b)|(-?\b\d+(?:\.\d+)?\b)/g;
		let last = 0;
		for (const m of rest.matchAll(pattern)) {
			const idx = m.index ?? 0;
			if (idx > last) out.push(rest.slice(last, idx));
			const token = m[0];
			let cls = "";
			if (m[1]) cls = "tok-comment";
			else if (m[2]) cls = "tok-str";
			else if (m[3]) cls = "tok-anchor";
			else if (m[4]) cls = "tok-bool";
			else if (m[5]) cls = "tok-num";
			out.push(
				<span key={keyIdx++} className={cls}>
					{token}
				</span>,
			);
			last = idx + token.length;
		}
		if (last < rest.length) out.push(rest.slice(last));
		return out.length ? out : [line];
	}

	// JSON tokenizer
	const out: ReactNode[] = [];
	const pattern =
		/("(?:\\.|[^"])*")(\s*:)?|(\b(?:true|false|null)\b)|(-?\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b)|([{}[\],:])/g;
	let last = 0;
	let keyIdx = 0;
	for (const m of line.matchAll(pattern)) {
		const idx = m.index ?? 0;
		if (idx > last) out.push(line.slice(last, idx));
		if (m[1]) {
			out.push(
				<span key={keyIdx++} className={m[2] ? "tok-key" : "tok-str"}>
					{m[1]}
				</span>,
			);
			if (m[2]) {
				out.push(
					<span key={keyIdx++} className="tok-punct">
						{m[2]}
					</span>,
				);
			}
		} else if (m[3]) {
			out.push(
				<span key={keyIdx++} className="tok-bool">
					{m[3]}
				</span>,
			);
		} else if (m[4]) {
			out.push(
				<span key={keyIdx++} className="tok-num">
					{m[4]}
				</span>,
			);
		} else if (m[5]) {
			out.push(
				<span key={keyIdx++} className="tok-punct">
					{m[5]}
				</span>,
			);
		}
		last = idx + m[0].length;
	}
	if (last < line.length) out.push(line.slice(last));
	return out.length ? out : [line];
}

export function CodeEditor({
	value,
	onChange,
	language,
	languages,
	onLanguageChange,
	label,
	placeholder,
	rows = 8,
	error,
	ariaLabel,
	disabled,
	readOnly,
}: {
	value: string;
	onChange: (next: string) => void;
	language: CodeLanguage;
	languages?: CodeLanguage[];
	onLanguageChange?: (next: CodeLanguage) => void;
	label?: string;
	placeholder?: string;
	rows?: number;
	error?: string;
	ariaLabel?: string;
	disabled?: boolean;
	readOnly?: boolean;
}) {
	const { copy } = useFeedback();
	const textareaRef = useRef<HTMLTextAreaElement>(null);
	const preRef = useRef<HTMLPreElement>(null);
	const gutterRef = useRef<HTMLDivElement>(null);

	const lines = useMemo(() => value.split("\n"), [value]);
	const highlighted = useMemo(
		() =>
			lines.map((line, i) => {
				const lineKey = `L${i + 1}`;
				return (
					<div key={lineKey} className="code-editor-line">
						{tokenizeLine(line, language)}
					</div>
				);
			}),
		[lines, language],
	);

	const syncScroll = () => {
		const ta = textareaRef.current;
		if (!ta) return;
		if (preRef.current) {
			preRef.current.scrollTop = ta.scrollTop;
			preRef.current.scrollLeft = ta.scrollLeft;
		}
		if (gutterRef.current) {
			gutterRef.current.scrollTop = ta.scrollTop;
		}
	};

	const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
		if (disabled || readOnly || language === "text") return;
		const ta = e.currentTarget;
		const start = ta.selectionStart;
		const end = ta.selectionEnd;

		if (e.key === "Tab") {
			e.preventDefault();
			if (e.shiftKey) {
				const lineStart = value.lastIndexOf("\n", start - 1) + 1;
				const line = value.slice(lineStart, end);
				if (line.startsWith("  ")) {
					const next = value.slice(0, lineStart) + value.slice(lineStart + 2);
					onChange(next);
					requestAnimationFrame(() => {
						ta.setSelectionRange(
							Math.max(lineStart, start - 2),
							Math.max(lineStart, end - 2),
						);
					});
				}
				return;
			}
			const next = `${value.slice(0, start)}  ${value.slice(end)}`;
			onChange(next);
			requestAnimationFrame(() => {
				ta.setSelectionRange(start + 2, start + 2);
			});
			return;
		}

		if (e.key === "Enter") {
			e.preventDefault();
			const lineStart = value.lastIndexOf("\n", start - 1) + 1;
			const currentLine = value.slice(lineStart, start);
			const indentMatch = /^\s*/.exec(currentLine);
			let indent = indentMatch ? indentMatch[0] : "";
			const trimmedRight = currentLine.trimEnd();
			if (
				trimmedRight.endsWith(":") ||
				trimmedRight.endsWith("{") ||
				trimmedRight.endsWith("[")
			) {
				indent += "  ";
			}
			const insert = `\n${indent}`;
			const next = `${value.slice(0, start)}${insert}${value.slice(end)}`;
			onChange(next);
			requestAnimationFrame(() => {
				const pos = start + insert.length;
				ta.setSelectionRange(pos, pos);
			});
		}
	};

	const formatJSON = () => {
		if (!value.trim()) return;
		try {
			const parsed = JSON.parse(value) as unknown;
			onChange(JSON.stringify(parsed, null, 2));
		} catch {
			// Invalid JSON is already surfaced via error prop.
		}
	};

	const sizeClass = rows <= 4 ? "sm" : rows >= 10 ? "lg" : "md";
	const langOptions: CodeLanguage[] = languages?.length
		? languages
		: ["text", "json", "yaml", "rego"];

	return (
		<div
			className={`code-editor code-editor-${sizeClass}${error ? " invalid" : ""}`}
		>
			<div className="code-editor-bar">
				{onLanguageChange ? (
					<div className="code-editor-lang-group">
						{langOptions.map((lang) => (
							<button
								key={lang}
								type="button"
								className={`code-editor-lang-btn${language === lang ? " active" : ""}`}
								aria-pressed={language === lang}
								disabled={disabled}
								onClick={() => onLanguageChange(lang)}
							>
								{lang.toUpperCase()}
							</button>
						))}
					</div>
				) : (
					<span className="code-editor-lang">
						{label ?? language.toUpperCase()}
					</span>
				)}
				<span className="dim small">{lines.length} 行</span>
				<span className="code-editor-actions">
					{language === "json" && value.trim() && !readOnly && (
						<button
							type="button"
							className="ghost small"
							disabled={disabled}
							onClick={formatJSON}
						>
							格式化
						</button>
					)}
				</span>
			</div>
			<div className="code-editor-body">
				{value.trim() && (
					<button
						type="button"
						className="code-copy-btn"
						onClick={() => void copy(value)}
					>
						复制
					</button>
				)}
				<div ref={gutterRef} className="code-editor-gutter" aria-hidden="true">
					{lines.map((_, i) => {
						const lineNum = i + 1;
						return <div key={`G${lineNum}`}>{lineNum}</div>;
					})}
				</div>
				<div className="code-editor-stage">
					<pre
						ref={preRef}
						className="code-editor-highlight"
						aria-hidden="true"
					>
						{highlighted}
					</pre>
					<textarea
						ref={textareaRef}
						className="code-editor-input"
						aria-label={ariaLabel}
						spellCheck={false}
						autoCapitalize="off"
						autoComplete="off"
						autoCorrect="off"
						disabled={disabled}
						readOnly={readOnly}
						placeholder={placeholder}
						value={value}
						onChange={(e) => onChange(e.target.value)}
						onScroll={syncScroll}
						onKeyDown={handleKeyDown}
					/>
				</div>
			</div>
			{error && <div className="code-editor-err">{error}</div>}
		</div>
	);
}
