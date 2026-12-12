import './Features.css'

export default function Features() {
  const features = [
    {
      icon: '⭐',
      title: 'Build from source',
      description: `Build both executables with Zig ${__ZIG_VERSION__}, the standard library and libc.`
    },
    {
      icon: '🔐',
      title: 'Encrypted by default',
      description: 'Use a shared secret to authenticate the tunnel. The default transport cipher is AEGIS-128L.'
    },
    {
      icon: '🚀',
      title: 'Multiplexing',
      description: 'Route connections to several named services over one tunnel.'
    },
    {
      icon: '⚡',
      title: 'Parallel tunnels',
      description: 'Set a tunnel count or let the client choose based on CPU count.'
    },
    {
      icon: '🌐',
      title: 'Proxy support',
      description: 'Connect through SOCKS5 or HTTP CONNECT proxies for network flexibility.'
    },
    {
      icon: '💓',
      title: 'Automatic reconnection',
      description: 'Heartbeats help the client detect a stalled connection and reconnect.'
    },
    {
      icon: '📝',
      title: 'Configuration',
      description: 'Give each service a name and address on both peers. Restart the programs to apply changes.'
    },
    {
      icon: '📊',
      title: 'Built-in diagnostics',
      description: 'Validate files offline with --check. Use --doctor to check ports and targets, or flooc --ping to time a relay handshake.'
    },
    {
      icon: '🎯',
      title: 'Service tokens',
      description: 'Use a default token or assign separate tokens to forward TCP and UDP services.'
    }
  ]

  return (
    <section className="features section">
      <div className="container">
        <h2 className="section-title">Features</h2>

        <div className="features-grid">
          {features.map((feature, index) => (
            <div key={feature.title} className="feature-card" style={{ animationDelay: `${index * 0.1}s` }}>
              <div className="feature-icon">{feature.icon}</div>
              <h3 className="feature-title">{feature.title}</h3>
              <p className="feature-description">{feature.description}</p>
            </div>
          ))}
        </div>
      </div>
    </section>
  )
}
