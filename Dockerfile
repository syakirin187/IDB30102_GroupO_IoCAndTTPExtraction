FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Install minimal system dependencies for curl fallback & building wheels if needed
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/*

COPY requirements.txt pyproject.toml README.md ./
RUN pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu \
    && pip install --no-cache-dir -r requirements.txt

COPY 04_Source_Code ./04_Source_Code
COPY 05_Data_or_Sample_Input ./05_Data_or_Sample_Input
COPY 06_Results_or_Expected_Output ./06_Results_or_Expected_Output
COPY .streamlit ./.streamlit

RUN pip install --no-cache-dir --no-deps -e .

EXPOSE 8000 8501

CMD ["cti-verify", "serve", "--host", "0.0.0.0", "--port", "8000"]
