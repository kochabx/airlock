import { Component, type ErrorInfo, type ReactNode } from "react";

// ErrorBoundary keeps a rendering error in one part of the console from
// blanking the whole page; the user can retry that part or reload.
interface Props {
	children: ReactNode;
	// resetKey changes (for example the tab) clear a caught error.
	resetKey?: string;
	// full marks the root boundary: there is no surrounding layout to keep.
	full?: boolean;
}

interface State {
	error: Error | null;
	key?: string;
}

export class ErrorBoundary extends Component<Props, State> {
	state: State = { error: null, key: this.props.resetKey };

	static getDerivedStateFromError(error: Error): Partial<State> {
		return { error };
	}

	static getDerivedStateFromProps(
		props: Props,
		state: State,
	): Partial<State> | null {
		return props.resetKey !== state.key
			? { error: null, key: props.resetKey }
			: null;
	}

	componentDidCatch(error: Error, info: ErrorInfo) {
		console.error("console view failed", error, info.componentStack);
	}

	render() {
		const { error } = this.state;
		if (!error) return this.props.children;
		return (
			<div
				className={this.props.full ? "boot-error" : "card view-error"}
				role="alert"
			>
				<h2>页面出错了</h2>
				<p>{error.message || "未知错误"}</p>
				<div className="view-error-actions">
					<button
						type="button"
						className="btn btn-secondary"
						onClick={() => this.setState({ error: null })}
					>
						重试
					</button>
					<button
						type="button"
						className="btn btn-ghost"
						onClick={() => location.reload()}
					>
						刷新页面
					</button>
				</div>
			</div>
		);
	}
}
