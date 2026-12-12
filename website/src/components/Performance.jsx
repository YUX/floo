import './Performance.css'

export default function Performance() {
  const { date, system, seconds, rows } = __BASELINE__
  const max = Math.max(1, ...rows.map(row => row.mean ?? 0))
  return (
    <section className="performance section">
      <div className="container">
        <h2 className="section-title">Historical benchmark</h2>
        <p className="performance-subtitle">
          {date} · {system} · One TCP stream through one forward tunnel · 128 KiB writes
        </p>
        <div className="benchmark-chart">
          {rows.map(({ cipher, completed, repeats, mean }) => (
            <div key={cipher} className="benchmark-row">
              <div className="benchmark-label">
                <span className="benchmark-name">{cipher === 'none' ? 'Plaintext' : cipher}</span>
                <span className="benchmark-value">
                  {mean == null ? 'Incomplete' : `${mean.toFixed(2)} Gbps`}
                </span>
              </div>
              <div className="benchmark-bar-container" aria-hidden="true">
                <div className="benchmark-bar" style={{ width: `${100 * (mean ?? 0) / max}%` }} />
              </div>
              <span>{completed} of {repeats} trials completed</span>
            </div>
          ))}
          <p>
            Each figure averages receiver throughput over all {seconds}-second trials for that cipher.
            Incomplete runs have no score. These local measurements predate the Zig {__ZIG_VERSION__} migration.
          </p>
          <a href="https://github.com/YUX/floo/blob/main/bench/baseline.json">View the original data</a>
          {' · '}
          <a href="https://github.com/YUX/floo/blob/main/bench/README.md">Benchmark guide</a>
        </div>
      </div>
    </section>
  )
}
