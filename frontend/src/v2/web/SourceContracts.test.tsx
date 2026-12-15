import '@testing-library/jest-dom/vitest'
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import { SourceContracts } from './SourceContracts'
import { fixtureDocuments, fixtureProject, org, contractID, address, group, reader } from './configurationFixtures.test-support'
afterEach(() => { cleanup(); vi.unstubAllGlobals() })
it('retains dedicated readonly columns, address copy, ABI signatures and collapsed raw source', async () => {
 const project=await fixtureProject(); render(<SourceContracts project={project} root="source" organization={org} />)
 for(const name of ['Address','Name','ABI','Read groups','Execution rules']) expect(screen.getByRole('columnheader',{name})).toBeInTheDocument()
 expect(screen.getByRole('button',{name:'Copy address '+address})).toBeInTheDocument()
 await userEvent.click(screen.getByRole('button',{name:/^ABI ·/})); const dialog=screen.getByRole('dialog')
 expect(within(dialog).getByText('transfer(address,uint256)')).toBeInTheDocument(); expect(within(dialog).getByText('0xa9059cbb')).toBeInTheDocument()
 const details=within(dialog).getByText('Advanced public ABI JSON').closest('details')!; expect(details).not.toHaveAttribute('open')
 expect(within(dialog).queryByRole('textbox')).not.toBeInTheDocument(); expect(screen.queryByRole('button',{name:/Register contract|Edit contract|Save/})).not.toBeInTheDocument()
})
it('filters contracts by name/address and retains named linkage and read group metadata', async () => {
 const project=await fixtureProject(); render(<SourceContracts project={project} root="source" organization={org} />)
 expect(screen.getByRole('link',{name:'1 source rules'})).toHaveAttribute('href','/admin/rbac/execution-policy?org='+org)
 fireEvent.change(screen.getByLabelText('Search contracts'),{target:{value:'missing'}}); expect(screen.getByText('No matching contracts')).toBeInTheDocument()
 await userEvent.click(screen.getByRole('button',{name:'Clear search'})); await userEvent.click(screen.getByRole('button',{name:'Group access'}))
 expect(screen.getByRole('dialog')).toHaveTextContent('Reader'); expect(screen.getByRole('dialog')).toHaveTextContent("Each group's functions and events for this contract")
})
it('shows org-admin groups alongside explicit read grants and links to their execution rules', async () => {
 const groups = fixtureDocuments()['groups.json']
 const project = await fixtureProject({
   'groups.json': {
     ...groups,
     spec: {
       groups: groups.spec.groups.map(group => group.slug === 'deployer'
         ? { ...group, name: 'Org Admins', isOrgAdmin: true, claims: [] }
         : group),
     },
   },
 })
 render(<SourceContracts project={project} root="source" organization={org} />)

 await userEvent.click(screen.getByRole('button', { name: 'Group access' }))
 const dialog = within(screen.getByRole('dialog'))
 expect(dialog.queryByRole('region', { name: 'Org-admin groups' })).not.toBeInTheDocument()
 const admin = dialog.getByRole('heading', { name: 'Org Admins' }).closest('article')!
 expect(admin).toHaveTextContent('Events · Readable through the organization admin role')
 expect(dialog.getByRole('button', { name: 'Reader' })).toBeInTheDocument()
 await userEvent.click(dialog.getByRole('button', { name: 'Close group access' }))
 await userEvent.click(screen.getByRole('button', { name: 'Vault' }))
 const roleSection = within(within(screen.getByRole('dialog')).getByRole('region', { name: 'Org-admin groups' }))
 expect(roleSection.getByText('Org Admins')).toBeInTheDocument()
 expect(roleSection.getByRole('link', { name: 'Execution Policy' })).toHaveAttribute('href', '/admin/rbac/execution-policy?org=' + org)
})
it('rederives an open inspector by stable contract ID, and never reopens a removed inspector', async () => {
 const first=await fixtureProject(), docs=fixtureDocuments(), registry=docs['registry.json']
 const pane=render(<SourceContracts project={first} root="source" organization={org} />)
 await userEvent.click(screen.getByRole('button',{name:'Vault'}))
 const updated=await fixtureProject({'registry.json':{...registry,spec:{contracts:registry.spec.contracts.map(c=>({...c,name:'Vault refreshed'}))}}})
 pane.rerender(<SourceContracts project={updated} root="source" organization={org} />); expect(screen.getByRole('dialog')).toHaveTextContent('Vault refreshed')
 const removed=await fixtureProject({'registry.json':{...registry,spec:{contracts:[]}}}); pane.rerender(<SourceContracts project={removed} root="source" organization={org} />)
 expect(screen.queryByRole('dialog')).not.toBeInTheDocument(); pane.rerender(<SourceContracts project={first} root="source" organization={org} />); expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
 expect(first.roots[0].files.find(f=>f.path==='registry.json')?.originalText).toContain(contractID)
})
it('retains contract keyset-free local paging and resets filtered pages without revealing unrelated fields',async()=>{
 const docs=fixtureDocuments(),registry=docs['registry.json'],contracts=Array.from({length:28},(_,i)=>({...registry.spec.contracts[0],id:i.toString(16).padStart(8,'0')+'-aaaa-4aaa-8aaa-aaaaaaaaaaaa',name:'Vault '+String(i).padStart(2,'0'),address:'0x'+i.toString(16).padStart(40,'0'),privateNote:'do not search note'}))
 const project=await fixtureProject({'registry.json':{...registry,spec:{contracts}}});render(<SourceContracts project={project} root="source" organization={org} />)
 expect(screen.getByText('Showing 1–25 of 28')).toBeInTheDocument();await userEvent.click(screen.getByRole('button',{name:'Next'}));expect(screen.getByText('Showing 26–28 of 28')).toBeInTheDocument();expect(screen.getByRole('button',{name:'Vault 27'})).toBeInTheDocument()
 fireEvent.change(screen.getByLabelText('Search contracts'),{target:{value:'do not search note'}});expect(screen.getByText('No matching contracts')).toBeInTheDocument();await userEvent.click(screen.getByRole('button',{name:'Clear search'}));expect(screen.getByText('Showing 1–25 of 28')).toBeInTheDocument();expect(screen.getByRole('button',{name:'Vault 00'})).toBeInTheDocument()
})
it('shows each contract\'s nested-call setting and refuses a contract without one', async () => {
 const registry=structuredClone(fixtureDocuments()['registry.json']) as { spec: { contracts: Record<string, unknown>[] } }
 for(const [value,text] of [[true,'Checked'],[false,'Not checked']] as const){
  registry.spec.contracts[0].checkNestedCalls=value
  const project=await fixtureProject({'registry.json':registry}); render(<SourceContracts project={project} root="source" organization={org} />)
  await userEvent.click(screen.getByRole('button',{name:'Vault'}))
  expect(within(screen.getByRole('dialog')).getByTestId('nested-calls')).toHaveTextContent(new RegExp('^Nested calls'+text))
  cleanup()
 }
 delete registry.spec.contracts[0].checkNestedCalls
 const project=await fixtureProject({'registry.json':registry}); vi.spyOn(console,'error').mockImplementation(()=>{})
 expect(()=>render(<SourceContracts project={project} root="source" organization={org} />)).toThrow('checkNestedCalls must be true or false')
})
it('shows each group\'s functions and events together, V1-style, and links to that group', async () => {
 const project=await fixtureProject(); render(<SourceContracts project={project} root="source" organization={org} />)
 await userEvent.click(screen.getByRole('button',{name:'Group access'}))
 const dialog=within(screen.getByRole('dialog'))
 const deployer=dialog.getByRole('heading',{name:'Deployer'}).closest('article')!, reader=dialog.getByRole('button',{name:'Reader'}).closest('article')!
 expect(within(deployer).getByLabelText('Functions')).toHaveTextContent('Functions · 1 rule'); expect(deployer).toHaveTextContent('transfer(address,uint256)'); expect(deployer).toHaveTextContent('Events · No events visible')
 expect(within(reader).getByLabelText('Functions')).toHaveTextContent('Functions · No functions (events only)'); expect(reader).toHaveTextContent('Events · All events visible')
 expect(within(deployer).getByRole('link',{name:'View group permissions'})).toHaveAttribute('href','/admin/rbac/groups?org='+org+'&group='+group)
})
it('shows org-wide rules, matches addresses in any case and keeps an empty search recoverable', async () => {
 const docs=fixtureDocuments() as unknown as Record<string, { spec: { policy: { bindings: { group: string; allow: Record<string, unknown>[] }[] } } }>
 const execution=structuredClone(docs['execution.json'])
 const rule=execution.spec.policy.bindings[0].allow[0]; rule.storageAddress=String(rule.storageAddress).toUpperCase().replace('0X','0x')
 execution.spec.policy.bindings.push({ group: reader, allow: [{ targetClass: 'org', storageAddress: '', selector: '*', abiDigest: '', minDepth: 1 }, { targetClass: 'org', storageAddress: '', selector: '0x', abiDigest: '' }] })
 const project=await fixtureProject({'execution.json':execution}); render(<SourceContracts project={project} root="source" organization={org} />)
 expect(screen.getByRole('link',{name:'1 source rules'})).toBeInTheDocument()
 await userEvent.click(screen.getByRole('button',{name:'Group access'}))
 const dialog=within(screen.getByRole('dialog'))
 expect(dialog.getByRole('heading',{name:'Deployer'}).closest('article')).toHaveTextContent('transfer(address,uint256)')
 const readerCard=dialog.getByRole('button',{name:'Reader'}).closest('article')!
 expect(readerCard).toHaveTextContent('Any function on any contract of this organization · nested calls only'); expect(readerCard).toHaveTextContent('Empty input on any contract of this organization')
 fireEvent.change(dialog.getByLabelText('Search groups with access'),{target:{value:'nobody'}})
 expect(dialog.getByText('No matching groups')).toBeInTheDocument()
})
