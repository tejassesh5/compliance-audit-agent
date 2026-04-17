from google import genai
from google.genai import errors as genai_errors
from config import GEMINI_API_KEY
from rules.base_rule import Finding

MODELS_TO_TRY = [
    "gemini-2.0-flash",
    "gemini-2.0-flash-lite",
    "gemini-1.5-flash",
    "gemini-1.5-flash-latest",
]


def assess_findings(findings: list[Finding]) -> str:
    """Send all findings to Gemini for a concise risk summary. Returns empty string on any failure."""
    if not GEMINI_API_KEY or not findings:
        return ""

    client = genai.Client(api_key=GEMINI_API_KEY)

    findings_text = "\n".join(
        f"- [{f.severity.value.upper()}] {f.rule_id}: {f.title}\n  Evidence: {f.evidence}\n  Recommendation: {f.recommendation}"
        for f in findings
    )

    prompt = f"""You are a security compliance expert. A compliance audit found the following violations:

{findings_text}

Provide a concise executive summary (3-5 sentences) covering:
1. Overall risk level (Critical / High / Medium / Low)
2. The most urgent issues to fix first
3. Business impact if left unresolved

Be direct and actionable. No fluff."""

    for model in MODELS_TO_TRY:
        try:
            response = client.models.generate_content(model=model, contents=prompt)
            return response.text.strip()
        except genai_errors.ClientError as e:
            if "404" in str(e):
                continue  # model not available, try next
            return f"[AI assessment unavailable: {e}]"
        except Exception as e:
            return f"[AI assessment unavailable: {e}]"

    return "[AI assessment unavailable: no supported model found for this API key]"
