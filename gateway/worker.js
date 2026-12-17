/// <reference types="node" />
/**
 * Cloudflare Worker for Verispec API gateway.
 * Provides:
 *   GET /v1/registry          -> returns the verified registry JSON
 *   GET /v1/verify/<id>       -> returns trust status for a given artifact ID
 *   POST /v1/invoke           -> proxy endpoint with API-key auth and usage counting
 */
addEventListener('fetch', event => {
  event.respondWith(handleRequest(event.request))
})

const REGISTRY_JSON = {
  // Placeholder - in production this would be the actual registry content
  "schema_version": "1.0.0",
  "generated_at_utc": "2026-12-17T00:00:00Z",
  "summary": {
    "total_records": 0,
    "mcp_servers": 0,
    "agent_skills": 0,
    "average_security_score": 0.0
  },
  "records": []
}

const API_KEY = "super-secret-key" // In production, use a secret binding

async function handleRequest(request: Request) {
  const url = new URL(request.url)
  const path = url.pathname

  // Serve registry
  if (path === '/v1/registry') {
    return new Response(JSON.stringify(REGISTRY_JSON), {
      headers: { 'Content-Type': 'application/json' }
    })
  }

  // Verify artifact
  if (path.startsWith('/v1/verify/')) {
    const id = path.split('/').pop()
    const record = REGISTRY_JSON.records.find(r => r.id === id)
    if (!record) {
      return new Response(JSON.stringify({ verified: false }), {
        headers: { 'Content-Type': 'application/json' }
      })
    }
    return new Response(JSON.stringify({
      verified: true,
      score: record.security_score,
      sha256: record.attestation_sha256
    }), {
      headers: { 'Content-Type': 'application/json' }
    })
  }

  // Proxy invocation (stub)
  if (path === '/v1/invoke' && request.method === 'POST') {
    const apiKey = request.headers.get('X-VeriSpec-Key')
    if (apiKey !== API_KEY) {
      return new Response('Unauthorized', { status: 401 })
    }

    // Increment usage counter (mock)
    const usage = request.headers.get('X-VeriSpec-Usage') || '0'
    const newUsage = (parseInt(usage) + 1).toString()

    return new Response(null, {
      headers: {
        'Content-Type': 'application/json',
        'X-VeriSpec-Usage': newUsage,
        'Access-Control-Allow-Origin': '*'
      }
    })
  }

  return new Response('Not Found', { status: 404 })
}