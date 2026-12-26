import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import '@fontsource/inter/300.css'
import '@fontsource/inter/400.css'
import '@fontsource/inter/500.css'
import '@fontsource/inter/600.css'
import '@fontsource/inter/700.css'
import './index.css'
import App from './App.jsx'
import { FeedbackProvider } from './components/FeedbackContext.jsx'
import { STORAGE_KEYS, getStorageItem } from './utils/storage.js'

const savedTheme = getStorageItem(STORAGE_KEYS.THEME, 'slate');
if (savedTheme !== 'slate') {
  document.documentElement.setAttribute('data-theme', savedTheme);
}

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <FeedbackProvider>
      <App />
    </FeedbackProvider>
  </StrictMode>,
)
