import { useEffect, useRef, useState } from "react";

/**
 * Counts the leading number of a label up from 0 ("11.4%", "20.0 pts",
 * "3 of 5"), keeping its decimals and the rest of the text. Skipped when the
 * user prefers reduced motion.
 */
export function CountUp({ text, duration = 700 }: { text: string; duration?: number }) {
  const match = /^(\D*)(\d+(?:\.\d+)?)(.*)$/s.exec(text);
  const [shown, setShown] = useState(text);
  const last = useRef<string | null>(null);
  useEffect(() => {
    if (!match || last.current === text) {
      setShown(text);
      return;
    }
    const reduce = typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    last.current = text;
    if (reduce) {
      setShown(text);
      return;
    }
    const [, pre, num, post] = match;
    const target = Number(num);
    const decimals = num!.includes(".") ? num!.split(".")[1]!.length : 0;
    const start = performance.now();
    let frame = 0;
    const tick = (now: number) => {
      const t = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - t, 3);
      setShown(`${pre}${(target * eased).toFixed(decimals)}${post}`);
      if (t < 1) frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [text]);
  return <>{shown}</>;
}
