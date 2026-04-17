import os
from dotenv import load_dotenv

load_dotenv()

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
DEFAULT_FRAMEWORK = os.getenv("AUDIT_FRAMEWORK", "cis")
REPORT_FORMAT = os.getenv("REPORT_FORMAT", "markdown")
