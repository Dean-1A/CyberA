import { useCallback } from "react";
import { useSearchParams } from "react-router-dom";

export type UrlParamValues = Record<string, string | null | undefined>;

export interface UrlParamOptions {
  /** Replace the history entry instead of pushing one (typing, resets). */
  replace?: boolean;
  /** Keys dropped alongside the update, e.g. a page cursor or a selection. */
  clear?: string[];
}

/**
 * The URL is the state of every filterable view. Empty values delete their
 * key; updates read the latest params, so two calls in one tick both apply.
 */
export function useUrlParams() {
  const [params, setParams] = useSearchParams();
  const update = useCallback(
    (values: UrlParamValues, options: UrlParamOptions = {}) => {
      setParams(
        (previous) => {
          const next = new URLSearchParams(previous);
          for (const [key, value] of Object.entries(values)) {
            if (value) next.set(key, value);
            else next.delete(key);
          }
          options.clear?.forEach((key) => next.delete(key));
          return next;
        },
        { replace: options.replace },
      );
    },
    [setParams],
  );
  return [params, update] as const;
}
