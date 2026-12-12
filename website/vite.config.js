import { readFileSync } from 'node:fs'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

function read(path) {
  return readFileSync(new URL(path, import.meta.url), 'utf8')
}

const manifest = read('../build.zig.zon')
const baseline = JSON.parse(read('../bench/baseline.json'))
// Only ship this comparable slice, without local paths, hostname or raw trials.
const rows = baseline.cells
  .filter(cell => cell.kind === 'forward' && cell.protocol === 'tcp' &&
    cell.streams === 1 && cell.tunnels === 1 && cell.length === '128K')
  .map(({ cipher, repeats, ok_repeats, gbps_mean }) => ({
    cipher,
    repeats,
    completed: ok_repeats,
    mean: ok_repeats === repeats ? gbps_mean : null,
  }))

export default defineConfig({
  plugins: [react()],
  base: '/floo/',
  define: {
    __ZIG_VERSION__: JSON.stringify(manifest.match(/\.minimum_zig_version\s*=\s*"([^"]+)"/)[1]),
    __FLOO_VERSION__: JSON.stringify(manifest.match(/\.version\s*=\s*"([^"]+)"/)[1]),
    __TARGETS__: JSON.stringify(JSON.parse(read('../packaging/targets.json'))),
    __BASELINE__: JSON.stringify({
      date: baseline.created_at.slice(0, 10),
      system: baseline.meta.uname,
      seconds: baseline.meta.duration_s,
      rows,
    }),
  },
})
