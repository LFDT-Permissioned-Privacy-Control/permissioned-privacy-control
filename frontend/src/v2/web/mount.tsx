import React from 'react'
import ReactDOM from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import type { Controller } from './controller'
import { NativeAdminApp } from './AdminApp'

export function mount(controller: Controller) {
  ReactDOM.createRoot(document.getElementById('root')!).render(<React.StrictMode><BrowserRouter><NativeAdminApp controller={controller} /></BrowserRouter></React.StrictMode>)
}
