import os
import json
import time
import logging
from datetime import datetime, timezone
from typing import Dict, Any, Optional
from schemas import NormalizedFinding, TriageOutput

logger = logging.getLogger("ai-agent-triage")

class TriageEngine:
    def __init__(self, api_key: Optional[str] = None, model: Optional[str] = None):
        self.api_key = api_key or os.getenv("LLM_API_KEY") or os.getenv("GEMINI_API_KEY")
        self.model = model or os.getenv("LLM_MODEL", "gemini-2.5-flash")
        self.max_tokens = int(os.getenv("MAX_TOKENS_LIMIT", "2048"))
        self.timeout = int(os.getenv("API_TIMEOUT_SECONDS", "30"))

    def _call_llm(self, prompt: str) -> str:
        """Calls Google GenAI API or OpenAI API depending on available client."""
        if not self.api_key:
            raise ValueError("No LLM API key configured in environment variables.")

        # Try google-genai SDK first
        try:
            from google import genai
            client = genai.Client(api_key=self.api_key)
            response = client.models.generate_content(
                model=self.model,
                contents=prompt,
            )
            if response and response.text:
                return response.text
        except ImportError:
            pass
        except Exception as e:
            logger.warning(f"Google GenAI SDK call failed: {e}. Trying HTTP/fallback.")

        # Fallback to direct requests or OpenAI client if installed
        try:
            import openai
            client = openai.OpenAI(api_key=self.api_key)
            resp = client.chat.completions.create(
                model=self.model if "gpt" in self.model else "gpt-4o-mini",
                messages=[{"role": "user", "content": prompt}],
                max_tokens=self.max_tokens
            )
            return resp.choices[0].message.content
        except Exception as e:
            raise RuntimeError(f"All LLM API invocation methods failed: {e}")

    def run_batch_triage(self, findings: List[NormalizedFinding], output_file: str = "triage-summary.json"):
        results = []
        for finding in findings:
            triage_result = self.triage_finding(finding)
            results.append(triage_result.__dict__)
        
        with open(output_file, 'w') as f:
            json.dump(results, f, indent=2)
        logger.info(f"Batch triage complete. Summary saved to {output_file}")
