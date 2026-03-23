# --------------------------------------------------------------------------
# Password Strength Analyzer – Docker image (CLI)
# --------------------------------------------------------------------------
# Build:  docker build -t password-analyzer .
# Run:    docker run --rm password-analyzer analyze -p "MySecret1!"
#         docker run --rm password-analyzer generate --name Alice --pet Fluffy -o /data/wordlist.txt
#         docker run --rm -v "$PWD":/data password-analyzer generate \
#                   --name Alice --dob 1990-05-20 --pet Fluffy -o /data/wordlist.txt
# --------------------------------------------------------------------------

FROM python:3.12-slim

# Non-root user for safety
RUN useradd --create-home --shell /bin/bash analyzer
WORKDIR /home/analyzer

# Install Python dependencies first (layer cache)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy project files
COPY pyproject.toml .
COPY password_strength_analyzer.py .

# Install the package so the entry-point is available
RUN pip install --no-cache-dir .

# Drop to non-root
USER analyzer

# Default: print help
ENTRYPOINT ["password-analyzer"]
CMD ["--help"]
