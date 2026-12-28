# Website Tracker

A lightweight, locally hosted website diagnostics tool. Enter an HTTP or HTTPS
URL (https:// is assumed if omitted) to inspect availability, redirects, DNS, connection timings, TLS
certificate details, response headers, and basic HTML metadata.

## Requirements

- Node.js 20 or newer
- The system `ping` utility for optional ICMP measurements

## Run locally

```sh
npm start
```

Open [http://localhost:3000](http://localhost:3000). Set `PORT` or `HOST` to
change the listening address; the default is `127.0.0.1`.

Run the test suite with `npm test`.
GitHub Actions runs the suite on Windows, Linux, and macOS with Node.js 20 and 22.

## Safety and limitations

The API accepts only HTTP(S) URLs and blocks loopback, private, link-local,
reserved, and otherwise non-public IP addresses. DNS answers are checked before
connecting, each request is pinned to a checked address, and every redirect is
validated again. If one public address is unreachable, the HTTP check tries the
other validated DNS answers within its time budget. ICMP targets the first
resolved address and is reported independently from HTTP availability.
Responses are time-limited, HTML downloads are capped, and response cookies
are redacted from the displayed headers.
Do not expose this service to untrusted users without adding authentication,
rate limiting, and deployment-specific network controls.

The API also checks the local Host and Origin and accepts JSON requests only,
to reduce browser-based cross-site requests to the local diagnostics service.

ICMP is best-effort: it is marked unavailable when the platform does not
provide a usable `ping` utility or permission. A failed ping does not mean the
website itself is offline. TLS certificate validation details are reported
separately from HTTP availability so expired or untrusted certificates can be
inspected.

The application has no database, accounts, telemetry, or third-party
dependencies.
