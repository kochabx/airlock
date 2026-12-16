import { type UseQueryOptions, useQuery } from "@tanstack/react-query";
import { useEffect } from "react";
import { useFeedback } from "../components/feedback.tsx";

export function useConsoleQuery<T>(options: UseQueryOptions<T>) {
	const query = useQuery({ initialDataUpdatedAt: 0, ...options });
	const { fail } = useFeedback();
	const { error, errorUpdatedAt } = query;
	useEffect(() => {
		if (error && errorUpdatedAt >= 0) fail(error);
	}, [error, errorUpdatedAt, fail]);
	return query;
}
