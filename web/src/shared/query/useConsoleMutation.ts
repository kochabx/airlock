import { useMutation, useQueryClient } from "@tanstack/react-query";
import { isAbort } from "@/shared/api/client.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { useFeedback } from "@/shared/ui/feedback.tsx";

export interface ConsoleMutationOptions<TData, TVariables> {
	mutationFn: (variables: TVariables, iamSignature?: string) => Promise<TData>;
	invalidateKeys?: readonly (readonly unknown[])[];
	invalidateAudit?: boolean;
	invalidateStatus?: boolean;
	iamSign?: boolean;
	successMessage?: string | ((data: TData, variables: TVariables) => string);
	silentError?: boolean;
	onSuccess?: (data: TData, variables: TVariables) => void | Promise<void>;
	onError?: (error: unknown, variables: TVariables) => void;
	onSettled?: (
		data: TData | undefined,
		error: unknown,
		variables: TVariables,
	) => void;
}

const iamCancelled = Symbol("iamCancelled");

export function useConsoleMutation<TData = unknown, TVariables = void>({
	mutationFn,
	invalidateKeys = [],
	invalidateAudit = true,
	invalidateStatus = false,
	iamSign = false,
	successMessage,
	silentError = false,
	onSuccess,
	onError,
	onSettled,
}: ConsoleMutationOptions<TData, TVariables>) {
	const qc = useQueryClient();
	const { notify, fail, withIAMSign } = useFeedback();

	return useMutation<TData | typeof iamCancelled, unknown, TVariables>({
		mutationFn: async (variables) => {
			if (!iamSign) return mutationFn(variables);
			const result = await withIAMSign((sig) => mutationFn(variables, sig));
			return result === null ? iamCancelled : result;
		},
		onSuccess: async (data, variables) => {
			if (data === iamCancelled) return;
			for (const queryKey of invalidateKeys) {
				void qc.invalidateQueries({ queryKey });
			}
			if (invalidateAudit) {
				void qc.invalidateQueries({ queryKey: queryKeys.audit });
			}
			if (invalidateStatus) {
				void qc.invalidateQueries({ queryKey: queryKeys.status });
			}
			if (successMessage) {
				const msg =
					typeof successMessage === "function"
						? successMessage(data, variables)
						: successMessage;
				if (msg) notify(msg);
			}
			await onSuccess?.(data, variables);
		},
		onError: (error, variables) => {
			if (!silentError && !isAbort(error)) {
				fail(error);
			}
			onError?.(error, variables);
		},
		onSettled: (data, error, variables) => {
			onSettled?.(data === iamCancelled ? undefined : data, error, variables);
		},
	});
}
