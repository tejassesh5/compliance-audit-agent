from google import genai
from config import GEMINI_API_KEY
from rules.base_rule import Finding


def assess_findings(findings: list[Finding]) -> str:
    """Send all findings to Gemini for a concise risk summary."""
    if not GEMINI_API_KEY or not findings:
        return ""

    client = genai.Client(api_key=GEMINI_API_KEY)

    findings_text = "\n".join(
        f"- [{f.severity.upper()}] {f.rule_id}: {f.title}\n  Evidence: {f.evidence}\n  Recommendation: {f.recommendation}"
        for f in findings
    )

    prompt = f"""You are a security compliance expert. A compliance audit found the following violations:

{findings_text}

Provide a concise executive summary (3-5 sentences) covering:
1. Overall risk level (Critical / High / Medium / Low)
2. The most urgent issues to fix first
3. Business impact if left unresolved

Be direct and actionable. No fluff."""

    response = client.models.generate_content(
        model="gemini-1.5-flash",
        contents=prompt,
    )
    return response.text.strip()
