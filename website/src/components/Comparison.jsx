import './Comparison.css'

export default function Comparison() {
  return (
    <section className="comparison section">
      <div className="container">
        <h2 className="section-title">Which direction?</h2>
        <p className="comparison-subtitle">
          The client always connects to the server. Choose where users connect to the service.
        </p>
        <div className="comparison-table-wrapper">
          <table className="comparison-table">
            <thead>
              <tr>
                <th scope="col">Mode</th>
                <th scope="col">Listener</th>
                <th scope="col">Destination</th>
                <th scope="col">Example</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <th scope="row">Forward TCP or UDP</th>
                <td>Client</td>
                <td>Server side</td>
                <td>Reach a private database from your laptop.</td>
              </tr>
              <tr>
                <th scope="row">Reverse TCP</th>
                <td>Server</td>
                <td>Client side</td>
                <td>Expose a home web server through a VPS.</td>
              </tr>
            </tbody>
          </table>
        </div>
        <p className="comparison-note">
          Treat a reverse listener as public if it binds to a public interface.
          The tunnel authenticates peers. Your service must control who can use it.
        </p>
      </div>
    </section>
  )
}
