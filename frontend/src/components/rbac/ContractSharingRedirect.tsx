import { Navigate, useLocation } from 'react-router-dom';

export function ContractSharingRedirect() {
  const { search } = useLocation();
  const params = new URLSearchParams(search);
  params.delete('contract');
  params.delete('flow');
  params.set('shared', '1');
  return <Navigate replace to={'/admin/rbac/contracts?' + params} />;
}
