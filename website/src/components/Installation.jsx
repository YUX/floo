import { useState } from 'react'
import './Installation.css'

const platforms = { source: 'Build from source', ...__TARGETS__ }

const sourceCommand = `# Use Zig ${__ZIG_VERSION__}
git clone https://github.com/YUX/floo.git &&
cd floo &&
zig build -Doptimize=fast &&
./zig-out/bin/flooc --version &&
./zig-out/bin/floos --version`

function installFromRelease(target) {
  const file = `floo-${target}.tar.gz`
  return `# Download the latest stable release
curl -fLO https://github.com/YUX/floo/releases/latest/download/${file} &&
mkdir floo-bin &&
tar xzf ${file} --strip-components=1 -C floo-bin &&
cd floo-bin &&
./flooc --version &&
./floos --version`
}

export default function Installation() {
  const [selected, setSelected] = useState('source')
  const [copyResult, setCopyResult] = useState(null)
  const command = selected === 'source' ? sourceCommand : installFromRelease(selected)

  async function copyToClipboard() {
    try {
      await navigator.clipboard.writeText(command)
      setCopyResult({ selected, message: 'Copied!' })
    } catch {
      setCopyResult({ selected, message: 'Select and copy manually' })
    }
  }

  return (
    <section id="installation" className="installation section">
      <div className="container">
        <h2 className="section-title">Installation</h2>

        <div className="installation-content">
          <div className="platform-selector">
            <h3 className="selector-title">Build locally or choose a release archive</h3>
            <p>
              Build with Zig {__ZIG_VERSION__} for the current source. Stable archives may
              use an older protocol. Follow the README in your archive and upgrade both
              peers from the same revision.
            </p>
            <div className="platform-grid">
              {Object.entries(platforms).map(([target, name]) => (
                <button
                  key={target}
                  className={`platform-btn ${selected === target ? 'active' : ''}`}
                  aria-pressed={selected === target}
                  onClick={() => { setSelected(target); setCopyResult(null) }}
                >
                  {name}
                </button>
              ))}
            </div>
          </div>

          <div className="code-block-container">
            <div className="code-block-header">
              <span className="code-block-title">Installation commands</span>
              <button onClick={copyToClipboard} className="copy-btn" aria-live="polite">
                {copyResult?.selected === selected ? copyResult.message : 'Copy'}
              </button>
            </div>
            <pre><code>{command}</code></pre>
          </div>

          <div className="docs-links">
            <a href="https://github.com/YUX/floo/tree/main/configs" target="_blank" rel="noopener noreferrer" className="doc-link">
              <svg width="20" height="20" viewBox="0 0 20 20" fill="currentColor">
                <path fillRule="evenodd" d="M4 4a2 2 0 012-2h4.586A2 2 0 0112 2.586L15.414 6A2 2 0 0116 7.414V16a2 2 0 01-2 2H6a2 2 0 01-2-2V4z" clipRule="evenodd"/>
              </svg>
              Configuration Guide
            </a>
            <a href="https://github.com/YUX/floo#readme" target="_blank" rel="noopener noreferrer" className="doc-link">
              <svg width="20" height="20" viewBox="0 0 20 20" fill="currentColor">
                <path fillRule="evenodd" d="M2 5a2 2 0 012-2h12a2 2 0 012 2v10a2 2 0 01-2 2H4a2 2 0 01-2-2V5zm3.293 1.293a1 1 0 011.414 0l3 3a1 1 0 010 1.414l-3 3a1 1 0 01-1.414-1.414L7.586 10 5.293 7.707a1 1 0 010-1.414zM11 12a1 1 0 100 2h3a1 1 0 100-2h-3z" clipRule="evenodd"/>
              </svg>
              Quick start
            </a>
            <a href="https://github.com/YUX/floo/tree/main/examples" target="_blank" rel="noopener noreferrer" className="doc-link">
              <svg width="20" height="20" viewBox="0 0 20 20" fill="currentColor">
                <path fillRule="evenodd" d="M18 10a8 8 0 11-16 0 8 8 0 0116 0zm-8-3a1 1 0 00-.867.5 1 1 0 11-1.731-1A3 3 0 0113 8a3.001 3.001 0 01-2 2.83V11a1 1 0 11-2 0v-1a1 1 0 011-1 1 1 0 100-2zm0 8a1 1 0 100-2 1 1 0 000 2z" clipRule="evenodd"/>
              </svg>
              Examples
            </a>
          </div>
        </div>
      </div>
    </section>
  )
}
