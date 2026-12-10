--
-- mcp-discover.nse -- detect MCP (Model Context Protocol) servers on HTTP ports
--
-- Lightweight detector intended for mass discovery: it performs the JSON-RPC
-- `initialize` handshake against the Streamable HTTP transport (POST /mcp),
-- checks the legacy HTTP+SSE transport (GET /sse) and fingerprints REST-style
-- tool API bridges (/health + /api/command).
--
-- It never calls a tool (`tools/call`). Deep enumeration is delegated to
-- mcpscan.py, which understands sessions, SSE and tool schemas.
--
-- Usage:
--   nmap -p 3000,5000,8000,8080 --script mcp-discover 192.168.1.0/24
--   nmap -sV -p- --script mcp-discover 192.168.1.142
--
-- Author: mcpscan
-- License: same as Nmap (https://nmap.org/book/man-legal.html)
--

local http = require "http"
local nmap = require "nmap"
local shortport = require "shortport"
local stdnse = require "stdnse"
local string = require "string"

description = [[
Detects servers speaking the Model Context Protocol (MCP) over HTTP.

The script sends a JSON-RPC `initialize` request to /mcp (Streamable HTTP
transport, MCP 2025-03-26+), checks /sse for the legacy HTTP+SSE transport
(`event: endpoint`), and recognises REST wrappers that expose MCP tool
servers (`/health` with a tool inventory, POST /api/command).

No tool is ever invoked: only `initialize` is sent.
]]

author = "mcpscan"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

local is_http = shortport.http
local is_mcp_port = shortport.port_or_service(
  { 3000, 3001, 4000, 5000, 5001, 7000, 7860, 8000, 8001,
    8080, 8081, 8443, 8888, 9000, 9090, 9999 },
  { "http", "https", "http-alt", "http-proxy", "ssl/http" }
)

-- NOTE: `or` cannot combine two rule functions, they must be wrapped.
portrule = function(host, port)
  return is_http(host, port) or is_mcp_port(host, port)
end

local PROTO = "2025-06-18"

local INIT_BODY = '{"jsonrpc":"2.0","id":1,"method":"initialize",' ..
  '"params":{"protocolVersion":"' .. PROTO .. '","capabilities":{},' ..
  '"clientInfo":{"name":"nmap-nse","version":"1.0"}}}'

local HEADERS = {
  ["Content-Type"] = "application/json",
  ["Accept"] = "application/json, text/event-stream",
  ["MCP-Protocol-Version"] = PROTO,
}

local function json_field(body, field)
  -- best-effort extraction without a JSON parser
  local pattern = '"' .. field .. '%s*":%s*"([^"]*)"'
  return body:match(pattern)
end

local function try_streamable(host, port, path)
  local r = http.post(host, port, path, {
    header = HEADERS,
    timeout = 4000,
    bypass_cache = true,
  }, nil, INIT_BODY)
  if not r or not r.status then
    return nil
  end
  if r.status ~= 200 and r.status ~= 202 then
    return nil
  end
  local body = r.body or ""
  local ctype = (r.header and r.header["content-type"]) or ""
  local score = 0
  if body:find('"jsonrpc"', 1, true) then score = score + 1 end
  if body:find('"serverInfo"', 1, true) then score = score + 2 end
  if body:find('"protocolVersion"', 1, true) then score = score + 2 end
  if ctype:find("event%-stream") then score = score + 1 end
  if score < 3 then
    return nil
  end
  return {
    path = path,
    status = r.status,
    server = json_field(body, "name") or "",
    version = json_field(body, "version") or "",
    protocol = json_field(body, "protocolVersion") or "",
    session = (r.header and (r.header["mcp-session-id"] or r.header["Mcp-Session-Id"])) or "",
  }
end

local function try_sse(host, port)
  local r = http.get(host, port, "/sse", {
    header = { ["Accept"] = "text/event-stream", ["Cache-Control"] = "no-cache" },
    timeout = 2500,
    bypass_cache = true,
  })
  if not r or not r.status or r.status ~= 200 then
    return nil
  end
  local ctype = (r.header and r.header["content-type"]) or ""
  local body = r.body or ""
  if not ctype:find("event%-stream") and not body:find("event:%s*endpoint") then
    return nil
  end
  return {
    endpoint = body:match("event:%s*endpoint%s*\r?\n%s*data:%s*([^\r\n]+)") or "",
  }
end

local function try_rest_bridge(host, port)
  local r = http.get(host, port, "/health", { timeout = 4000, bypass_cache = true })
  if not r or not r.status or r.status ~= 200 then
    return nil
  end
  local body = r.body or ""
  if not (body:find("tools", 1, true) or body:find("healthy", 1, true)) then
    return nil
  end
  local out = { message = json_field(body, "message") }
  local opt = http.generic_request(host, port, "OPTIONS", "/api/command", {
    timeout = 3000,
    bypass_cache = true,
  })
  if opt and opt.status and opt.header and opt.header["allow"]
     and opt.header["allow"]:upper():find("POST", 1, true) then
    out.command_endpoint = "/api/command"
  end
  return out
end

action = function(host, port)
  local out = {}

  local stream = try_streamable(host, port, "/mcp")
  if stream then
    table.insert(out, ("Streamable HTTP on %s (protocol %s)"):format(
      stream.path, stream.protocol ~= "" and stream.protocol or "unknown"))
    if stream.server ~= "" then
      table.insert(out, ("server: %s %s"):format(stream.server, stream.version))
    end
    if stream.session ~= "" then
      table.insert(out, "session: issued without authentication")
    end
    port.version.name = "mcp"
    port.version.product = "Model Context Protocol (Streamable HTTP)"
    if stream.protocol ~= "" then
      port.version.version = stream.protocol
    end
    nmap.set_port_version(host, port)
    return stdnse.format_output(true, out)
  end

  local sse = try_sse(host, port)
  if sse then
    table.insert(out, "Legacy HTTP+SSE transport")
    if sse.endpoint ~= "" then
      table.insert(out, "endpoint: " .. sse.endpoint)
    end
    port.version.name = "mcp"
    port.version.product = "Model Context Protocol (HTTP+SSE)"
    nmap.set_port_version(host, port)
    return stdnse.format_output(true, out)
  end

  local bridge = try_rest_bridge(host, port)
  if bridge then
    table.insert(out, "REST tool API bridge (MCP-adjacent)")
    if bridge.message then
      table.insert(out, "server: " .. bridge.message)
    end
    if bridge.command_endpoint then
      table.insert(out, "WARNING: unauthenticated POST " .. bridge.command_endpoint)
    end
    port.version.name = "mcp"
    port.version.product = "MCP tool API bridge"
    nmap.set_port_version(host, port)
    return stdnse.format_output(true, out)
  end

  return nil
end
