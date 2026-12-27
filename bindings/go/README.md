# Strig for Go

The [Strig](https://github.com/The-Hades-Organization/Strig) authorization engine for Go: the same engine and the same JSON `EngineSpec` as the other APIs, compiled to WebAssembly and run on [wazero](https://wazero.io) (pure Go, no cgo). Go 1.25 or later.

> [!WARNING]
> Experimental: this binding has no semver guarantee yet and can change in a minor version. See [what 1.0 guarantees](https://github.com/The-Hades-Organization/Strig/blob/main/docs/versioning.md#what-10-guarantees-and-what-is-experimental).

```sh
go get github.com/The-Hades-Organization/Strig/bindings/go@v1.1.0
```

The module lives in a subdirectory of the repository, so Go resolves its versions from tags prefixed with that path: each release creates `bindings/go/vX.Y.Z` next to `vX.Y.Z`. Use the same `X.Y.Z` as the other packages; `@latest` finds the newest tag.

See the [guide](https://github.com/The-Hades-Organization/Strig/blob/main/docs/guide/bindings.md#go) for the API.
