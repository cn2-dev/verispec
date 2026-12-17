# Enterprise Self‑Hosted Verispec Guide

## Overview
Verispec can be run in a fully air‑gapped, private environment using Docker. This guide shows how to:

1. **Prepare** a private `registry/records/` directory.
2. **Build** the Docker image.
3. **Run** the container to generate the registry and serve static files.
4. **Integrate** with existing internal tooling.

---

## 1. Prepare Private Registry Storage

- Create a directory on your internal file server or artifact repository (e.g., NFS, S3‑compatible storage, or a private Git LFS bucket) and mount it at a path of your choice, e.g.:

```bash
mkdir -p /opt/verispec/registry/records
```

- Ensure the directory is writable by the container process.

---

## 2. Build the Docker Image

```bash
# From the repository root:
docker build -t verispec-enterprise .
```

The Dockerfile uses `python:3.12-slim`, copies the source, and runs `core.build_registry` which:

- Reads `registry/records/*.json` (you will mount your private records here).
- Writes the verified registry to `dist/api/v1/registry.json`.
- Writes the human‑readable summary to `dist/llms.txt`.
- Generates SVG badges in `dist/badges/`.
- Emits a static web UI at `dist/index.html`.

---

## 3. Run the Container

```bash
docker run -d \\
  --name verispec-enterprise \\
  -v /opt/verispec/registry/records:/app/registry/records \\
  -v /opt/verispec/dist:/app/dist \\
  -p 8080:8080 \\
  verispec-enterprise
```

- **`-v /opt/verispec/registry/records:/app/registry/records`** mounts your private record store.
- **`-v /opt/verispec/dist:/app/dist`** mounts a host directory where the generated `dist/` files will be stored for easy access (e.g., via an internal web server).
- **`-p 8080:8080`** exposes the built‑in static file server (optional – you can also serve the files via your own web server).

The container will:

1. Build the registry from the mounted records.
2. Keep the generated files in `/app/dist` (visible at the mounted host path).
3. Exit after the build (the process ends, but you can wrap it in a cron job or CI step if you need periodic re‑generation).

---

## 3. Serve the Generated Files

You have several options:

| Option | Description |
|--------|-------------|
| **Built‑in static server** (default) | The container runs `python -m core.build_registry` then exits. To keep the server alive, you can replace the CMD with a lightweight HTTP server (e.g., `python -m http.server 8080`) after the build. |
| **External web server** | Copy the `dist/` directory to your internal web server (NGINX, Apache, Caddy, etc.) and point users to `/api/v1/registry.json` and `/index.html`. |
| **GitHub Pages / Cloudflare Pages** | Push the `dist/` folder to a private repo and enable Pages; the same static files work in a public or private CDN. |

---

## 4. Automation & CI Integration

- **Weekly re‑audit**: Add a cron job on your internal CI runner that runs `docker run ...` nightly.
- **Webhook integration**: After the container finishes, trigger a webhook that notifies your internal dashboard of the new security scores.
- **Private registry sync**: If you store records in a private Git repository, you can clone it inside the container (using `git` in the Dockerfile) before running the audit.

---

## 5. Security & Compliance

- The container runs entirely with the Python standard library – no external binaries or third‑party services.
- All data stays within your own infrastructure; the registry files are signed with SHA‑256 hashes and can be independently verified.
- API‑key authentication for the edge gateway (`gateway/worker.js`) can be configured with your internal secret manager.

---

## 6. FAQ

**Q: Do I need to modify the Dockerfile for my environment?**  
A: Only if you need additional OS packages (e.g., `git` for cloning private repos). The default image is sufficient for most air‑gapped setups.

**Q: How do I verify the integrity of the generated registry?**  
A: Each record contains an `attestation_sha256` field. You can recompute the hash over the canonical JSON payload and compare it to the stored value.

**Q: Can I customize the badge colors?**  
A: Yes – edit the `_write_badge` function in `core/build_registry.py` to use your brand colors.

---

*For support, contact the Verispec maintainers via the repository’s issue tracker or email {YourContactInfo}.*