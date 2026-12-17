# Verispec Pricing

## Free Public Registry
- **Cost**: $0
- **Features**:
  - Public machine‑readable registry (`dist/api/v1/registry.json`)
  - Public human‑readable summary (`dist/llms.txt`)
  - SVG badges for public repositories
  - Community‑driven audits via GitHub Actions
- **Limitations**:
  - No SLA guarantees
  - No private API‑key protection
  - No metered usage tracking

## B2B Continuous Verified Badges
- **Cost**: $0 (open source) + optional paid support
- **Features**:
  - Automated badge generation (`dist/badges/<id>.svg`) for any verified artifact
  - Integration with CI/CD pipelines via reusable GitHub Action (`action.yml`)
  - Searchable static web UI (`dist/index.html`)
- **Target**: Open‑source maintainers, academic projects, small teams

## Metered Execution Gateway Credits
- **Cost**: $0.00 (free tier) → $0.01 per API call after 10 k free calls per month
- **Features**:
  - Cloudflare Worker edge proxy (`gateway/worker.js` + `wrangler.toml`)
  - API‑key authentication (`X-VeriSpec-Key`)
  - Usage tracking header (`X-VeriSpec-Usage`)
  - Rate‑limit / quota enforcement (configurable)
- **Target**: SaaS platforms, commercial MCP providers, enterprises needing usage metering

## Private Enterprise Self‑Hosted License
- **Cost**: Negotiated per‑year subscription (starting at $5 k/yr)
- **Features**:
  - Docker image (`Dockerfile`) for air‑gapped deployment
  - Private registry storage (`registry/records/` mounted as volume)
  - Custom branding and SLA
  - Dedicated support and on‑premises compliance consulting
- **Target**: Large enterprises, regulated industries, government agencies

> **All tiers are $0 upfront infrastructure cost and $0.00 live capital.**  
> **Deployment is free via GitHub Actions and GitHub Pages / Cloudflare Pages free tiers.**