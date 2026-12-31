import { useEffect, useState } from 'react';

export function useDebouncedValue<T>(value: T, delayMs = 300): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = window.setTimeout(() => setDebounced(value), delayMs);
    return () => window.clearTimeout(timer);
  }, [value, delayMs]);
  return debounced;
}

export function useDocumentTitle(title?: string): void {
  useEffect(() => {
    const prev = document.title;
    document.title = title ? `${title} · MicroOps 微管` : 'MicroOps 微管 · 服务器微管理平台';
    return () => {
      document.title = prev;
    };
  }, [title]);
}

export function useDebouncedCallback<A extends unknown[]>(fn: (...args: A) => void, delayMs = 100): (...args: A) => void {
  const [timer, setTimer] = useState<number | null>(null);
  // not used broadly; kept for API completeness
  void timer;
  void setTimer;
  return (...args: A) => {
    window.setTimeout(() => fn(...args), delayMs);
  };
}
