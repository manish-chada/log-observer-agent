"""
Azure Function: Log Analyzer
Analyzes Azure Monitor logs using Azure OpenAI.
Returns only HIGH and MEDIUM priority logs with full log data.
"""

import azure.functions as func
import json
import logging
import os
from pathlib import Path
from openai import AzureOpenAI
from dotenv import load_dotenv

load_dotenv()

app = func.FunctionApp(http_auth_level=func.AuthLevel.FUNCTION)

# Configuration
CHUNK_SIZE = 10
OUTPUT_FILE = "analysis_output.json"

# Optimized system prompt - focused on HIGH and MED only
SYSTEM_PROMPT = """You are an Azure Log Analyst. Analyze logs and identify only HIGH and MEDIUM priority issues.

## HIGH Priority (Immediate action)
- Critical/Fatal errors, crashes, unhandled exceptions
- Security: unauthorized access, auth failures, suspicious activity
- Service outages, database failures, data corruption
- Resource exhaustion (CPU/Memory/Disk >95%)

## MEDIUM Priority (Investigate soon)
- Repeated warnings (3+ times), performance degradation
- Partial failures, retries, recoverable timeouts
- Resource warnings (70-95%), auth anomalies
- Deprecated API usage, configuration issues

## SKIP (Do not include)
- Informational, debug, successful operations
- Health checks, routine maintenance, scheduled jobs

## Output Format
Return JSON object with ONLY high/med logs:
{
  "<log_id>": "high" | "med"
}

Rules:
1. ONLY include logs that are HIGH or MEDIUM priority
2. Use log_id field as the key
3. Skip all LOW priority logs entirely
4. Return empty {} if no high/med logs found"""


def get_client() -> AzureOpenAI:
    """Initialize Azure OpenAI client."""
    return AzureOpenAI(
        api_key=os.getenv("AZURE_OPENAI_API_KEY"),
        api_version=os.getenv("AZURE_OPENAI_API_VERSION", "2024-02-15-preview"),
        azure_endpoint=os.getenv("AZURE_OPENAI_ENDPOINT")
    )


def analyze_chunk(client: AzureOpenAI, logs: list[dict]) -> dict[str, str]:
    """Analyze a chunk of logs and return priority assignments."""
    deployment = os.getenv("AZURE_OPENAI_DEPLOYMENT_NAME", "gpt-4o")
    
    response = client.chat.completions.create(
        model=deployment,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": f"Analyze these logs:\n{json.dumps(logs, indent=2)}"}
        ],
        temperature=0.1,
        response_format={"type": "json_object"}
    )
    
    return json.loads(response.choices[0].message.content)


def chunk_list(items: list, size: int) -> list[list]:
    """Split list into chunks."""
    return [items[i:i + size] for i in range(0, len(items), size)]


def save_results(results: list, output_file: str):
    """Save results to JSON file."""
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2)


@app.function_name(name="analyze")
@app.route(route="analyze", methods=["POST"])
def analyze_logs(req: func.HttpRequest) -> func.HttpResponse:
    """
    Analyze logs and return only HIGH + MED priority logs with full data.
    
    Input: JSON array of logs or {"logs": [...]}
    Output: Array of full log objects with priority field added
    """
    logging.info("Log analysis request received")
    
    try:
        # Parse input
        body = req.get_json()
        logs = body if isinstance(body, list) else body.get("logs", [])
        
        if not logs:
            return func.HttpResponse(
                json.dumps({"error": "No logs provided"}),
                status_code=400,
                mimetype="application/json"
            )
        
        total = len(logs)
        logging.info(f"Processing {total} logs")
        
        # Get optional params
        output_file = req.params.get("output_file", OUTPUT_FILE)
        chunk_size = int(req.params.get("chunk_size", CHUNK_SIZE))
        
        # Create log lookup by ID
        log_lookup = {}
        for log in logs:
            log_id = log.get("log_id") or log.get("LogId") or log.get("id")
            if log_id:
                log_lookup[str(log_id)] = log
        
        # Process in chunks
        client = get_client()
        chunks = chunk_list(logs, chunk_size)
        all_priorities = {}
        
        for i, chunk in enumerate(chunks, 1):
            logging.info(f"Processing chunk {i}/{len(chunks)}")
            try:
                result = analyze_chunk(client, chunk)
                all_priorities.update(result)
            except Exception as e:
                logging.error(f"Chunk {i} failed: {e}")
                continue
        
        # Build output with full logs + priority (HIGH and MED only)
        output_logs = []
        for log_id, priority in all_priorities.items():
            if priority in ("high", "med"):
                full_log = log_lookup.get(log_id, {"log_id": log_id})
                full_log["priority"] = priority
                output_logs.append(full_log)
        
        # Sort: high first, then med
        output_logs.sort(key=lambda x: 0 if x.get("priority") == "high" else 1)
        
        # Save to file
        save_results(output_logs, output_file)
        
        # Summary
        high_count = sum(1 for log in output_logs if log.get("priority") == "high")
        med_count = sum(1 for log in output_logs if log.get("priority") == "med")
        
        response = {
            "status": "complete",
            "total_input": total,
            "high_priority": high_count,
            "med_priority": med_count,
            "output_file": output_file
        }
        
        logging.info(f"Done: {high_count} high, {med_count} med")
        
        return func.HttpResponse(
            json.dumps(response, indent=2),
            status_code=200,
            mimetype="application/json"
        )
        
    except json.JSONDecodeError:
        return func.HttpResponse(
            json.dumps({"error": "Invalid JSON"}),
            status_code=400,
            mimetype="application/json"
        )
    except Exception as e:
        logging.error(f"Error: {e}")
        return func.HttpResponse(
            json.dumps({"error": str(e)}),
            status_code=500,
            mimetype="application/json"
        )


@app.function_name(name="health")
@app.route(route="health", methods=["GET"], auth_level=func.AuthLevel.ANONYMOUS)
def health(req: func.HttpRequest) -> func.HttpResponse:
    """Health check endpoint."""
    return func.HttpResponse(
        json.dumps({"status": "healthy"}),
        mimetype="application/json"
    )
