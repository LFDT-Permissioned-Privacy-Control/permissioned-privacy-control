import { useState, type ReactNode } from 'react'
import { ExternalLink, Loader2 } from 'lucide-react'
import { QRCodeSVG } from 'qrcode.react'
import { Button } from '../../components/ui/button'
import type { Controller, State } from './controller'
import { walletLinks } from './protocol'

// Non-blocking notice while a fresh wallet proof is pending beside a still-valid
// token. The console stays mounted; at real expiry the sign-in screen replaces it.
export function RenewalNotice({ controller, state, demoSlot }: { controller: Controller; state: State; demoSlot?: ReactNode }) {
  const renewal = state.renewal, self = state.self, [sent, setSent] = useState<string | null>(null)
  if (!renewal || !self) return null
  let links: { mobile: string; web: string } | null = null
  try { links = walletLinks(renewal.requestUri) } catch { links = null }
  // The console gives way to the fresh-proof screen five seconds before expiry.
  const until = new Date((self.expiresAt - 5) * 1000).toLocaleTimeString()
  const chosen = state.candidate ? state.candidate.requestId + state.candidate.proofDigest : null
  return <section aria-label="Identity re-verification" className="mb-4 rounded-lg border border-primary/20 bg-primary-50 p-3 text-sm text-neutral-700">
    <p role="status" className="flex items-center gap-2 font-medium"><Loader2 className="h-4 w-4 animate-spin text-primary" />Re-verifying your identity…</p>
    <p className="mt-1 text-xs text-neutral-600">You can keep working until {until}. Approve the new verification in your Privado ID wallet to stay signed in.</p>
    {state.candidate ? <div className="mt-3 space-y-2">
      <p className="text-xs">Verified holder: <code data-field="holderDid" className="break-all">{state.candidate.holderDid}</code></p>
      <Button size="sm" disabled={state.busy || sent === chosen} onClick={() => { setSent(chosen); void controller.confirm() }}>{sent === chosen && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}Use this identity</Button>
    </div> : <>
      {demoSlot && <div className="mt-3">{demoSlot}</div>}
      {links && <details className="mt-2 text-xs"><summary className="cursor-pointer text-primary">Verify with your wallet</summary>
        <div className="mt-3 flex flex-wrap items-start gap-4">
          <div className="rounded-lg bg-white p-2" role="img" aria-label="QR code for Privado ID re-verification"><QRCodeSVG value={links.mobile} size={140} level="M" aria-hidden="true" /></div>
          <div className="space-y-2">
            <Button asChild variant="outline" size="sm"><a href={links.mobile} rel="noreferrer"><ExternalLink className="mr-2 h-4 w-4" />Open Wallet App</a></Button>
            <a className="block text-primary underline underline-offset-2" href={links.web} target="_blank" rel="noreferrer noopener">Open Privado web wallet</a>
          </div>
        </div>
      </details>}
    </>}
  </section>
}
