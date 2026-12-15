import '@testing-library/jest-dom/vitest'
import { cleanup, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it } from 'vitest'
import { SourceOrganizations } from './SourceOrganizations'
import { fixtureProject, org, reader } from './configurationFixtures.test-support'
afterEach(() => { cleanup(); window.history.replaceState({}, '', '/') })
it('opens the group named in the link instead of only the group list', async () => {
 window.history.replaceState({}, '', '/admin/rbac/groups?org=' + org + '&group=' + reader)
 const project = await fixtureProject(); render(<SourceOrganizations project={project} root="source" organization={org} groupsPage onOrganization={() => {}} />)
 expect(screen.getByRole('dialog')).toHaveTextContent('Reader — declared permissions')
})
it('opens no group without a group in the link', async () => {
 window.history.replaceState({}, '', '/admin/rbac/groups?org=' + org)
 const project = await fixtureProject(); render(<SourceOrganizations project={project} root="source" organization={org} groupsPage onOrganization={() => {}} />)
 expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
})
it('forgets the linked group once its dialog is closed', async () => {
 window.history.replaceState({ idx: 3 }, '', '/admin/rbac/groups?org=' + org + '&group=' + reader)
 const project = await fixtureProject(); render(<SourceOrganizations project={project} root="source" organization={org} groupsPage onOrganization={() => {}} />)
 for (const close of within(screen.getByRole('dialog')).getAllByRole('button', { name: 'Close' }).slice(-1)) await userEvent.click(close)
 expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
 expect(window.location.search).toBe('?org=' + org)
 expect(window.history.state).toEqual({ idx: 3 })
})
