# Vendor Outreach Template

**Subject**: Secure Your MCP Server with Verispec – Zero‑Cost, Zero‑Risk Auditing

Hi {VendorName},

I’m {YourName}, the maintainer of **Verispec**, an open‑source, zero‑dependency framework that automatically audits MCP servers and AI agent skills for security compliance, secret leakage, and injection risks.

**What Verispec does for you**
- Scans your repository for hard‑coded secrets, unsafe patterns, and insecure transports.
- Generates a security score (0‑100) and a signed attestation record.
- Publishes a public, tamper‑evident registry that can be embedded in your documentation or CI pipeline.
- Provides a free “VeriSpec Verified” badge you can display on your README or website.

**Why it matters**
- **Trust**: Demonstrates to users and partners that your MCP server meets rigorous security standards.
- **Compliance**: Aligns with emerging MCP security best‑practices without any external dependencies.
- **Cost‑effective**: Fully self‑hosted, runs on GitHub Actions + GitHub Pages (free tier) or Cloudflare Workers (free tier).

**Next steps**
1. Run the audit locally: `python -m core.auditor <your‑repo‑path> …`
2. Review the generated `registry/records/<id>.json` and the SVG badge in `dist/badges/<id>.svg`.
3. Share the badge on your project page to signal “Verified”.

If you’re interested in a deeper integration (e.g., automated weekly re‑audits, private gateway, or enterprise support), let’s schedule a quick call.

Looking forward to helping you secure your MCP ecosystem!

Best regards,  
{YourName}  
{YourContactInfo}