import { act, waitFor } from '@testing-library/react';
import { vi } from 'vitest';

/** Model classic script evaluation in jsdom, which does not fetch the bundle. */
export async function evaluateExtensionScript(src: string, evaluate?: () => void) {
  const script = await waitFor(() => {
    const match = Array.from(document.scripts).find(item => item.src === new URL(src, location.origin).href);
    if (!match) throw new Error(`Waiting for extension script ${src}`);
    return match;
  });
  act(() => {
    if (evaluate) {
      const current = vi.spyOn(document, 'currentScript', 'get').mockReturnValue(script);
      try {
        evaluate();
      } finally {
        current.mockRestore();
      }
    }
    script.dispatchEvent(new Event(evaluate ? 'load' : 'error'));
  });
}
