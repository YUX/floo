# Reach a home media server through HTTPS

The home client connects to the relay and establishes an encrypted tunnel.
An HTTPS frontend on the relay sends requests to its loopback listener,
which forwards them to Jellyfin at home.

```text
Browser → HTTPS frontend on relay → 127.0.0.1:8096 → floos
                                                       ↕ encrypted tunnel
                                  Jellyfin :8096 ← flooc at home
```

## Verify the tunnel

1. Prepare the configuration files using the [shared setup](../).
2. At home, verify that `curl -I http://127.0.0.1:8096` reaches Jellyfin.
3. Start `./floos floos.toml` on the relay. Allow TCP port 8443 from home.
4. Start `./flooc flooc.toml` at home.
5. Run `curl -I http://127.0.0.1:8096` **on the relay**. A response from
   Jellyfin confirms that the tunnel also reaches the target.

## Configure the public endpoint

Point a DNS name at the relay and install a certificate for it. Enable
authentication in the media server. For nginx, adapt the following server
block to your certificate paths and DNS name.

```nginx
server {
    listen 443 ssl;
    server_name media.example.com;
    ssl_certificate /etc/letsencrypt/live/media.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/media.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8096;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

Verify the nginx configuration before reloading and allow inbound TCP on
443. Keep port 8096 private. Test the HTTPS address from another network.
Floo protects the relay-to-home connection. HTTPS covers the browser-to-relay
connection. A reverse visitor never presents the tunnel PSK or a service token.

## Troubleshooting

| Symptom | Checks |
|---|---|
| Handshake fails | Verify that both binaries, cipher and PSK match |
| Relay receives no media response | Check the home client, matching service names and Jellyfin's local port |
| Public HTTPS endpoint fails | Test the loopback listener on the relay, then DNS, certificate, firewall and frontend logs |
| Playback stalls | Measure the home uplink and check both endpoints before tuning buffers |
