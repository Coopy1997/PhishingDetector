import { useState } from 'react'
import { Layout } from './components/Layout'
import { About } from './pages/About'
import { Analyzer } from './pages/Analyzer'
import { Dashboard } from './pages/Dashboard'
import { Home } from './pages/Home'
import { Model } from './pages/Model'

export default function App() {
  const [page, setPage] = useState('home')

  return (
    <Layout page={page} onNavigate={setPage}>
      {page === 'home' && <Home onNavigate={setPage} />}
      {page === 'analyzer' && <Analyzer />}
      {page === 'dashboard' && <Dashboard />}
      {page === 'model' && <Model />}
      {page === 'about' && <About />}
    </Layout>
  )
}
