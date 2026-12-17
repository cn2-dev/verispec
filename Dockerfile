# Verispec Docker image – lightweight self‑hosted registry

FROM python:3.12-slim

# Set working directory
WORKDIR /app

# Copy the entire repository (including source and tests)
COPY . /app

# Install any Python dependencies (none required – stdlib only)
# If you add third‑party packages, uncomment the following line:
# RUN pip install --no-cache-dir -r requirements.txt

# Expose the port that will serve the static files (optional)
EXPOSE 8080

# Default command – build the registry and exit
CMD ["python", "-m", "core.build_registry"]