import {
	createContext,
	type ReactNode,
	useCallback,
	useContext,
	useEffect,
	useMemo,
	useState,
} from "react";

export type Theme = "porcelain" | "titanium";
export type Density = "breathing" | "compact";

const THEME_KEY = "airlock.theme";
const DENSITY_KEY = "airlock.density";

function readStorage<T extends string>(
	key: string,
	allowed: readonly T[],
	fallback: T,
): T {
	try {
		const raw = window.sessionStorage.getItem(key);
		if (raw && (allowed as readonly string[]).includes(raw)) {
			return raw as T;
		}
	} catch {
		// Ignore storage access errors in restricted environments.
	}
	return fallback;
}

function writeStorage(key: string, value: string): void {
	try {
		window.sessionStorage.setItem(key, value);
	} catch {
		// Ignore storage access errors in restricted environments.
	}
}

export interface PreferencesContextValue {
	theme: Theme;
	setTheme: (theme: Theme) => void;
	toggleTheme: () => void;
	density: Density;
	setDensity: (density: Density) => void;
	toggleDensity: () => void;
	liveTelemetry: boolean;
	setLiveTelemetry: (live: boolean) => void;
	toggleLiveTelemetry: () => void;
}

const noop = () => {};

const defaultPreferences: PreferencesContextValue = {
	theme: "porcelain",
	setTheme: noop,
	toggleTheme: noop,
	density: "breathing",
	setDensity: noop,
	toggleDensity: noop,
	liveTelemetry: true,
	setLiveTelemetry: noop,
	toggleLiveTelemetry: noop,
};

const PreferencesContext =
	createContext<PreferencesContextValue>(defaultPreferences);

export function PreferencesProvider({ children }: { children: ReactNode }) {
	const [theme, setThemeState] = useState<Theme>(() =>
		readStorage<Theme>(THEME_KEY, ["porcelain", "titanium"], "porcelain"),
	);
	const [density, setDensityState] = useState<Density>(() =>
		readStorage<Density>(DENSITY_KEY, ["breathing", "compact"], "breathing"),
	);
	const [liveTelemetry, setLiveTelemetry] = useState(true);

	useEffect(() => {
		document.documentElement.dataset.theme = theme;
		writeStorage(THEME_KEY, theme);
	}, [theme]);

	useEffect(() => {
		document.documentElement.dataset.density = density;
		writeStorage(DENSITY_KEY, density);
	}, [density]);

	const setTheme = useCallback((next: Theme) => {
		setThemeState(next);
	}, []);

	const toggleTheme = useCallback(() => {
		setThemeState((prev) => (prev === "porcelain" ? "titanium" : "porcelain"));
	}, []);

	const setDensity = useCallback((next: Density) => {
		setDensityState(next);
	}, []);

	const toggleDensity = useCallback(() => {
		setDensityState((prev) => (prev === "breathing" ? "compact" : "breathing"));
	}, []);

	const toggleLiveTelemetry = useCallback(() => {
		setLiveTelemetry((prev) => !prev);
	}, []);

	const value = useMemo<PreferencesContextValue>(
		() => ({
			theme,
			setTheme,
			toggleTheme,
			density,
			setDensity,
			toggleDensity,
			liveTelemetry,
			setLiveTelemetry,
			toggleLiveTelemetry,
		}),
		[
			theme,
			setTheme,
			toggleTheme,
			density,
			setDensity,
			toggleDensity,
			liveTelemetry,
			toggleLiveTelemetry,
		],
	);

	return (
		<PreferencesContext.Provider value={value}>
			{children}
		</PreferencesContext.Provider>
	);
}

export function usePreferences(): PreferencesContextValue {
	return useContext(PreferencesContext);
}
