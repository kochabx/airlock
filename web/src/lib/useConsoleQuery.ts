import {
	type UseQueryOptions,
	useQuery,
	useQueryClient,
} from "@tanstack/react-query";
import { useEffect } from "react";
import { useFeedback } from "../components/feedback.tsx";

const notified = new WeakMap<object, number>();

export function useConsoleQuery<T>(options: UseQueryOptions<T>) {
	const query = useQuery({ initialDataUpdatedAt: 0, ...options });
	const client = useQueryClient();
	const entry = client
		.getQueryCache()
		.find({ queryKey: options.queryKey, exact: true });
	const { fail } = useFeedback();
	const { error, errorUpdatedAt } = query;
	useEffect(() => {
		if (
			!error ||
			!entry ||
			!errorUpdatedAt ||
			notified.get(entry) === errorUpdatedAt
		)
			return;
		notified.set(entry, errorUpdatedAt);
		fail(error);
	}, [entry, error, errorUpdatedAt, fail]);
	return query;
}
