# IGF behind Caddy

This example is for a trusted LAN with a wireless test device. Caddy is
the only service publishing a port (HTTPS on 443). IGF runs as the Node
image's unprivileged user. The two containers share a filesystem Unix socket
on a named volume. Project data and Caddy's certificate authority live in
separate volumes.

## Start the example

Use a DNS name that resolves to the Docker host. From the repository root,
build the application assets once, then build the image for the host.
The Dockerfile installs the Linux dependencies inside the image. Native
Frida packages must support the target architecture.

```sh
npm run setup
npm run build:npm
export IGF_DOMAIN=igf.home.arpa
docker run --rm -it caddy:2-alpine caddy hash-password
```

Enter a unique password when prompted. Copy just the resulting bcrypt hash
into the variable below, keeping the single quotes around it. The example
uses one shared account named `operator`. Everyone with access has the
same control over devices and project data.

```sh
export IGF_PASSWORD_HASH='replace-with-the-bcrypt-hash'
docker compose -f docker/compose.yaml up -d --build
docker compose -f docker/compose.yaml cp caddy:/data/caddy/pki/authorities/local/root.crt ./igf-root.crt
```

Caddy uses a private CA. Verify the root certificate through a trusted
channel and trust it only on intended clients, or configure a certificate
from an existing trusted CA. Protect the Caddy data volume, which holds
private keys. Open `https://igf.home.arpa` and sign in. Restrict access to
trusted clients at the firewall. The example grants no privileged container
access and mounts no USB devices.

## Wireless devices

Choose **Add device**. Use an address reachable from the IGF container.
The container's loopback address belongs to the container. USB forwarding,
pairing and discovery are platform-dependent and outside this example.

For a secured frida-server, select the public PEM certificate, enter the
exact origin expected by the device, and enter its token. These settings
protect the IGF-to-device connection. Caddy separately protects the
browser-to-IGF connection. Use TLS on both links when sending credentials.
See [the CLI guide](../docs/cli.md#wireless-device-security).

## Running without Docker

```sh
igf serve --socket /run/igf/web.sock --origin https://igf.home.arpa
```

Use a dedicated directory writable only by the IGF user. Give the proxy
access to traverse that directory and connect to the socket (mode 0660).
The socket must be on a filesystem shared by both processes. Configure the
proxy to preserve Host, Origin and Fetch Metadata and support WebSocket
upgrades. Authenticate every route, including `/socket.io/`.

IGF never unlinks an occupied path at startup. After an unclean shutdown,
verify the old process has stopped before removing a stale socket. Stop
the example with `docker compose -f docker/compose.yaml down`. Keep the
volumes if you want to retain projects and certificate trust.
