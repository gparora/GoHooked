# GoHooked

A lightweight, zero-dependency Go library for handling webhooks.

## Features

- HMAC-SHA256 signature verification (GitHub-compatible)
- Event-based listener registration
- Wildcard (`"*"`) listener for all events
- Implements `http.Handler` — drop it straight into any Go HTTP server

## Installation

```bash
go get github.com/gparora/GoHooked
```

## Quick start

```go
package main

import (
    "fmt"
    "log"
    "net/http"

    "github.com/gparora/GoHooked"
)

func main() {
    h := gohooked.New("your-webhook-secret")

    h.On("push", func(event string, payload []byte) error {
        fmt.Printf("push event received: %s\n", payload)
        return nil
    })

    h.On("*", func(event string, payload []byte) error {
        fmt.Printf("event: %s\n", event)
        return nil
    })

    log.Fatal(http.ListenAndServe(":8080", h))
}
```

## Signature verification

When a secret is provided to `New`, GoHooked verifies every incoming request
against the `X-Hub-Signature-256` header. Requests with a missing or invalid
signature receive a `401 Unauthorized` response.

Pass an empty string to disable verification (useful in development).

## Event headers

GoHooked reads the event type from `X-GitHub-Event` first, falling back to
`X-Event-Type` for non-GitHub webhook sources.

## CI/CD

| Workflow | Trigger |
|----------|---------|
| CI (test + lint) | Push / PR to `main` |
| Release | Push of a `v*.*.*` tag |

Releases are automated via [GoReleaser](https://goreleaser.com). To cut a
release:

```bash
git tag v1.0.0
git push origin v1.0.0
```

## License

MIT
