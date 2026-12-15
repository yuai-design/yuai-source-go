# `yuai-source-go`

Pure Go source runtime (cgo bindings to `libyuai`) and typed `ContractSpec` codegen plugin (`yuai-codegen-go`) for [Yuai](https://github.com/yuai-design/yuai).

Zero UI toolkit dependencies — bind your Go queries, streams, and commands once and drive web SSR, terminal TUIs, or native desktop targets.

## Codegen

```bash
yuai spec ./Main.yuai | go run ./cmd/yuai-codegen-go --package app > contracts.go
```

## Running Tests

```bash
CGO_LDFLAGS="-L../yuai/target/debug -Wl,-rpath,$(cd ../yuai/target/debug && pwd) -lyuai" go test -v ./...
```
