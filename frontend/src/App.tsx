import { Outlet } from 'react-router-dom';
import { AdminLayout } from './components/AdminLayout';
import { AccountDropdown } from './components/auth/AccountDropdown';
import { useAdminTabExtensions } from './admin/extensions';

export default function App() {
  const extensions = useAdminTabExtensions();
  return <AdminLayout accountMenu={<AccountDropdown />} extensions={extensions}><Outlet /></AdminLayout>;
}
