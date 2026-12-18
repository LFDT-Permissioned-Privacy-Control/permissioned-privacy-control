import { AdminExtensionSurface } from '@/admin/AdminExtensionSurface';
import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { createRoot, type Root } from 'react-dom/client';
import { X } from 'lucide-react';
import { useAdminTabExtensions, type AdminTabExtensionConfig, type ContractShareInfo } from '@/admin/extensions';
import { Button } from '@/components/ui/button';

export function ContractShareButton({ info, open, disabled, onToggle }: {
  info: ContractShareInfo; open: boolean; disabled?: boolean; onToggle(anchor: HTMLButtonElement): void;
}) {
  const activeShare = info.status === 'shared';
  return <Button size="sm" variant="secondary" data-contract-control=""
    className="h-auto min-h-9 flex-col items-stretch gap-1 rounded-lg border-neutral-200 px-3 py-2 text-left leading-tight"
    aria-haspopup="dialog" aria-expanded={open} aria-controls={open ? 'contract-sharing-popover' : undefined}
    disabled={disabled} onClick={event => onToggle(event.currentTarget)}>
    <span className="flex items-center justify-between gap-3">
      <span className="flex items-center gap-1.5 font-semibold">
        <span aria-hidden="true" className={`h-2 w-2 rounded-full ${activeShare ? 'bg-emerald-600' : info.status === 'pending' ? 'bg-amber-500' : 'bg-neutral-400'}`} />
        {info.stateLabel || (activeShare ? 'Sharing active' : info.status === 'pending' ? 'Sharing pending' : 'Sharing revoked')}
      </span>
      <span className="text-xs font-normal text-neutral-600">{info.recipients} {info.recipients === 1 ? 'org' : 'orgs'}</span>
    </span>
    {(info.schemas?.length ? info.schemas : [{ name: '', wallets: info.wallets }]).map(schema =>
      <span key={schema.name} className="flex items-baseline justify-between gap-3 text-xs font-normal text-neutral-600">
        {schema.name && <span>{schema.name}</span>}
        <span className="tabular-nums">{schema.wallets} {schema.wallets === 1 ? 'wallet' : 'wallets'}</span>
      </span>
    )}
  </Button>;
}

export function ContractSharePopover({ config, openingAnchor, orgId, address, name, closeSharing }: {
  config: AdminTabExtensionConfig; openingAnchor: HTMLButtonElement; orgId: string; address: string;
  name?: string; closeSharing(): void;
}) {
  const close = useRef(closeSharing);
  close.current = closeSharing;
  const sharingPopover = useRef<HTMLDivElement>(null);


  useEffect(() => {
    const panel = sharingPopover.current;
    if (!panel || !openingAnchor) return;
    const anchor = openingAnchor;
    const position = () => {
      const rect = anchor.getBoundingClientRect();
      const width = Math.min(440, window.innerWidth - 24);
      const roomBelow = window.innerHeight - rect.bottom - 16;
      const roomAbove = rect.top - 16;
      const above = roomBelow < 320 && roomAbove > roomBelow;
      panel.style.width = width + 'px';
      panel.style.left = Math.max(12, Math.min(rect.right - width, window.innerWidth - width - 12)) + 'px';
      panel.style.top = above ? 'auto' : (rect.bottom + 5) + 'px';
      panel.style.bottom = above ? (window.innerHeight - rect.top + 5) + 'px' : 'auto';
      panel.style.maxHeight = Math.max(90, above ? roomAbove : roomBelow) + 'px';
    };
    const onToggle = (event: Event) => {
      if ((event as Event & {newState?: string}).newState === 'closed') close.current();
    };
    panel.setAttribute('popover', 'auto');
    panel.addEventListener('toggle', onToggle);
    position();
    panel.showPopover?.();
    panel.querySelector('button')?.focus({ preventScroll: true });
    window.addEventListener('resize', position);
    window.addEventListener('scroll', position, true);
    return () => {
      panel.removeEventListener('toggle', onToggle);
      window.removeEventListener('resize', position);
      window.removeEventListener('scroll', position, true);
      anchor.focus({ preventScroll: true });
    };
  }, [openingAnchor]);
  return createPortal(
    <div ref={sharingPopover} id="contract-sharing-popover" role="dialog" aria-labelledby="contract-sharing-title"
      className="fixed z-50 overflow-auto rounded-xl border border-neutral-200 bg-white p-4 text-neutral-900 shadow-xl"
      style={{ margin: 0, inset: 'auto' }}
      onKeyDown={event => { if (event.key === 'Escape') closeSharing(); }}>
      <div className="mb-2 flex items-start justify-between gap-3">
        <div>
          <h3 id="contract-sharing-title" className="text-sm font-semibold">Inlay Sharing</h3>
          <p className="mt-0.5 break-all text-xs text-neutral-500">{name || address}</p>
        </div>
        <Button size="sm" variant="ghost" aria-label="Close Inlay Sharing" onClick={closeSharing}>
          <X className="h-4 w-4" />
        </Button>
      </div>
      <AdminExtensionSurface config={config} placement="contract-manage" orgId={orgId}
        contract={address} contractName={name} onRequestClose={closeSharing} />
    </div>, document.body);
}

// Extensions can put this same host control beside a contract in their own inventory.
function EmbeddedShare({ host }: { host: HTMLElement }) {
  const extensions = useAdminTabExtensions();
  const [anchor, setAnchor] = useState<HTMLButtonElement>();
  const extension = extensions.find(item => item.config.id === host.dataset.extension && item.config.placement === 'contracts');
  const { org, address, name } = host.dataset;
  if (!extension || !org || !address) return null;
  const info: ContractShareInfo = JSON.parse(host.dataset.summary || 'null');
  if (!info) return null;
  return <>
    <ContractShareButton info={info} open={!!anchor} disabled={extension.status !== 'available'}
      onToggle={button => setAnchor(anchor ? undefined : button)} />
    {anchor && <ContractSharePopover config={extension.config} openingAnchor={anchor}
      orgId={org} address={address} name={name} closeSharing={() => setAnchor(undefined)} />}
  </>;
}

if (!customElements.get('ops-contract-share')) {
  customElements.define('ops-contract-share', class extends HTMLElement {
    private root?: Root;
    connectedCallback() {
      if (!this.root) this.root = createRoot(this);
      this.root.render(<EmbeddedShare host={this} />);
    }
    disconnectedCallback() {
      queueMicrotask(() => {
        if (this.isConnected) return;
        this.root?.unmount();
        this.root = undefined;
      });
    }
  });
}
