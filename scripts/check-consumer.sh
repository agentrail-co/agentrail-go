#!/usr/bin/env bash
# Prove a separate consumer installs the unpublished module without replace.
set -euo pipefail
sdk_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/agentrail-go-consumer.XXXXXXXX")"
cleanup() {
  chmod -R u+w "$scratch"
  rm -rf "$scratch"
}
trap cleanup EXIT
python3 - "$sdk_dir" "$scratch" <<'PY'
import json, pathlib, re, sys, zipfile
root, scratch = map(pathlib.Path, sys.argv[1:])
module = 'github.com/agentrail-co/agentrail-go'
version = 'v' + re.search(r'const Version = "([^"]+)"', (root/'options.go').read_text()).group(1)
base = scratch/'proxy'/module/'@v'
base.mkdir(parents=True)
(base/f'{version}.mod').write_bytes((root/'go.mod').read_bytes())
(base/f'{version}.info').write_text(json.dumps({'Version':version,'Time':'2026-11-09T00:00:00Z'}))
(base/'list').write_text(version+'\n')
# A directory with its own go.mod (coexistence/) is another module, which a
# real module zip leaves out too.
nested = [m.parent.relative_to(root) for m in root.rglob('go.mod') if m.parent != root]
with zipfile.ZipFile(base/f'{version}.zip','w',zipfile.ZIP_DEFLATED) as z:
    for p in root.rglob('*'):
        rel=p.relative_to(root)
        if any(x in {'.git','.build','.github'} for x in rel.parts) or not p.is_file(): continue
        if any(rel.is_relative_to(n) for n in nested): continue
        z.write(p, f'{module}@{version}/{rel.as_posix()}')
(scratch/'version').write_text(version)
PY
mkdir "$scratch/consumer"
cd "$scratch/consumer"
export GOPROXY="file://$scratch/proxy,https://proxy.golang.org"
export GONOSUMDB="github.com/agentrail-co/agentrail-go"
# Isolate the SDK's module cache entry from any public version with the same tag.
export GOMODCACHE="$scratch/modcache"
go mod init example.com/agentrail-consumer
go mod edit -go=1.26.0 -toolchain=go1.26.11
go get "github.com/agentrail-co/agentrail-go@$(cat "$scratch/version")"
cat > main_test.go <<'GO'
package consumer
import (
 "context"
 "net/http"
 "testing"
 agentrail "github.com/agentrail-co/agentrail-go"
 "github.com/agentrail-co/agentrail-go/gateway"
 capturemcp "github.com/agentrail-co/agentrail-go/mcp"
 captureslog "github.com/agentrail-co/agentrail-go/slog"
 "log/slog"
 sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)
func TestPublicInstallation(t *testing.T){
 c,err:=agentrail.New(context.Background(),agentrail.Options{Collector:agentrail.CollectorOptions{Endpoint:"http://127.0.0.1:1/ingest/otlp",Secret:"synthetic-source"},HashKey:"synthetic-key",ServiceName:"consumer",IncomingLocation:func(*http.Request)(agentrail.IPLocation,error){return agentrail.IPLocation{Country:"US",Source:agentrail.LocationConfigured},nil}});if err!=nil{t.Fatal(err)}
 _ = c.Middleware(http.HandlerFunc(func(http.ResponseWriter,*http.Request){}))
 _ = c.Transport(nil)
 c.Milestone(context.Background(),"plugin.invoked",agentrail.MilestoneContext{Surface:agentrail.SurfaceMCP,Kind:"mcp.tool",Performance:&agentrail.PerformanceContext{Environment:agentrail.EnvironmentTest,Plugin:&agentrail.PluginInvocation{BindingID:"22222222-2222-4222-8222-222222222222",InvocationID:"consumer"}}})
 _ = captureslog.NewHandler(c,slog.Default().Handler())
 _ = capturemcp.ToolHandler(c,"operation",func(context.Context,*sdk.CallToolRequest)(*sdk.CallToolResult,error){return &sdk.CallToolResult{},nil})
 _ = capturemcp.Handler(c,http.NotFoundHandler())
 st,_ := sdk.NewInMemoryTransports()
 _ = capturemcp.Transport(c,st)
 _ = agentrail.MCPOptions{CapturePayloads:true,Redact:func(p agentrail.MCPPayload)(agentrail.MCPPayload,bool){return p,false}}
 gv,err := gateway.NewVerifier(gateway.Config{Issuer:"https://acme.agents.example.test",Audience:"https://api.example.com"}); if err!=nil { t.Fatal(err) }
 _ = gv
 gctx := gateway.Attach(context.Background(), gateway.Read(nil, nil, nil))
 _ = gateway.OutboundHeaders(gctx)
 _ = gateway.OutboundMeta(gctx)
 if err:=c.Shutdown(context.Background());err!=nil{t.Fatal(err)}
}
GO
go mod tidy
go test -race ./...
if grep -q '^replace' go.mod; then
  printf '%s\n' 'consumer unexpectedly uses replace' >&2
  exit 1
fi
printf '%s\n' 'Consumer installed and tested without replace directives.'
