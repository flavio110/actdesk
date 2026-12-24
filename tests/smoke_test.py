import asyncio, json, os, sys
sys.path.insert(0, "/home/hatch/workspace/produto-agente/core")
os.environ.update({
    "ACTDESK_TRANSPORT": "streamable-http",
    "ACTDESK_HOST": "127.0.0.1",
    "ACTDESK_PORT": "8877",
    "ACTDESK_TOKEN": "smoke-test-token-123",
    "ACTDESK_ROOTS": "/tmp/actdesk-smoke",
    "ACTDESK_AUDIT_LOG": "/tmp/actdesk-smoke/audit.log",
})
import threading, time, urllib.request, urllib.error
import actdesk_agent

t = threading.Thread(target=actdesk_agent.main, daemon=True)
t.start()
time.sleep(3)

def req(path, headers=None, data=None, method=None):
    r = urllib.request.Request("http://127.0.0.1:8877" + path, headers=headers or {}, data=data, method=method)
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            return resp.status, resp.read().decode()[:400]
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()[:400]

print("health no-auth:", req("/health"))
print("mcp no-token:", req("/mcp", method="POST", data=b"{}"))
print("health/ready:", req("/health/ready"))

async def mcp_calls():
    from mcp.client.streamable_http import streamablehttp_client
    from mcp import ClientSession
    import httpx
    def factory(headers=None, timeout=None, auth=None):
        return httpx.AsyncClient(headers=headers, timeout=timeout, auth=auth, trust_env=False)
    hdr = {"Authorization": "Bearer " + os.environ["ACTDESK_TOKEN"]}
    async with streamablehttp_client("http://127.0.0.1:8877/mcp", headers=hdr, httpx_client_factory=factory) as (r, w, _):
        async with ClientSession(r, w) as s:
            await s.initialize()
            tools = await s.list_tools()
            names = [t.name for t in tools.tools]
            print("tools:", len(names), names[:8], "...")
            info = await s.call_tool("server_info", {})
            print("server_info:", info.content[0].text[:300])
            wr = await s.call_tool("write_file", {"path": "hello.txt", "content": "ActDesk smoke test — transfer payload 12345"})
            print("write_file:", wr.content[0].text[:200])
            rd = await s.call_tool("read_file", {"path": "hello.txt"})
            print("read_file:", rd.content[0].text[:200])
            vf = await s.call_tool("verify_file", {"path": "hello.txt", "sha256": json.loads(wr.content[0].text)["sha256"]})
            print("verify_file:", vf.content[0].text[:200])
            rc = await s.call_tool("run_command", {"command": "echo actdesk-ok"})
            print("run_command:", rc.content[0].text[:200])
asyncio.run(mcp_calls())
print("audit lines:", sum(1 for _ in open("/tmp/actdesk-smoke/audit.log")))
sys.stdout.flush(); sys.exit(0)
