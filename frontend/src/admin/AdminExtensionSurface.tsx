import { useEffect, useRef } from 'react';
import { useAdminTabExtensions, type AdminTabExtensionConfig } from './extensions';

/**
 * Generic surface for one registered extension. Mounts the extension's
 * rendered content when available (calling the optional render disposer and
 * the registration's unmount hook when the operator navigates away, logs
 * out, or the surface otherwise unmounts) and shows an explicit unavailable
 * panel while the extension is loading or unreachable. The tab itself stays
 * visible in both cases; re-entering the route mounts cleanly again.
 */
export function AdminExtensionSurface({ config, placement, orgId, contract, contractName, onRequestClose }: {
  config: AdminTabExtensionConfig;
  placement?: 'contract-wizard' | 'contract-manage';
  orgId?: string;
  contract?: string;
  contractName?: string;
  onRequestClose?: () => void;
}) {
  const extensions = useAdminTabExtensions();
  const extension = extensions.find((item) => item.config.id === config.id);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const disposeRef = useRef<(() => void) | null>(null);
  const mountedRef = useRef(false);
  const closeRef = useRef(onRequestClose);
  closeRef.current = onRequestClose;
  const latest = useRef({
    render: extension?.render,
    unmount: extension?.unmount,
  });
  latest.current = {
    render: extension?.render,
    unmount: extension?.unmount,
  };

  useEffect(() => {
    const container = containerRef.current;
    const close = () => closeRef.current?.();
    container?.addEventListener('admin-extension-close', close);
    // Mount exactly once per entered route, into the stable container.
    if (extension?.status === 'available' && containerRef.current && !mountedRef.current) {
      const dispose = latest.current.render?.(containerRef.current);
      disposeRef.current = typeof dispose === 'function' ? dispose : null;
      mountedRef.current = true;
    }
    return () => {
      container?.removeEventListener('admin-extension-close', close);
      // Only a surface that was actually mounted is torn down: status
      // transitions while loading must not fire the extension unmount hook.
      if (mountedRef.current) {
        if (disposeRef.current !== null) {
          disposeRef.current();
          disposeRef.current = null;
        }
        latest.current.unmount?.();
        mountedRef.current = false;
      }
    };
  }, [extension?.status]);

  if (extension?.status === 'available') {
    return (
      <div data-testid={`admin-extension-surface-${config.id}`}
        data-extension-placement={placement} data-extension-org={orgId} data-extension-contract={contract}
        data-extension-contract-name={contractName}>
        <div ref={containerRef} data-extension-id={config.id} />
      </div>
    );
  }

  return (
    <div
      className="rounded-xl border border-neutral-200 bg-white p-8 text-center"
      data-testid={`admin-extension-unavailable-${config.id}`}
    >
      <h2 className="text-lg font-semibold text-neutral-900 mb-2">
        {config.label} is unavailable
      </h2>
      <p className="text-sm text-neutral-500">
        {extension?.status === 'loading'
          ? 'Connecting to the extension surface…'
          : 'The extension surface could not be loaded. The tab stays available; try again later.'}
      </p>
    </div>
  );
}
