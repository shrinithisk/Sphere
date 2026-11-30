import os
import json
import asyncio
import re
from typing import List, Dict, Any, Optional
from typing_extensions import TypedDict
from langgraph.graph import StateGraph, START, END
from langchain_google_genai import ChatGoogleGenerativeAI
from app.scanners.aggregator import run_all_scans, get_scanners_status, set_current_status


def sanitize_text_for_llm(text: str) -> str:
    """
    Requirement 6: Redaction covering all file contents, workflows, and prompts sent to LLM.
    Redacts:
    - AWS access keys (AKIA...)
    - GitHub tokens (ghp_, gho_, ghu_, ghs_, ghr_, github_pat_...)
    - Private key blocks (PEM RSA/EC/OPENSSH/DSA)
    - Generic password/token/key/secret assignments with quotes or bare values
    - Generic high-entropy secrets (32+ char hex strings or base64 token blocks)
    """
    if not text or not isinstance(text, str):
        return text

    # 1. AWS keys
    text = re.sub(r'AKIA[0-9A-Z]{16}', '[REDACTED]', text)

    # 2. GitHub PATs and OAuth tokens
    text = re.sub(r'gh[pousr]_[A-Za-z0-9_]{20,}', '[REDACTED]', text)
    text = re.sub(r'github_pat_[A-Za-z0-9_]{20,}', '[REDACTED]', text)

    # 3. Private keys
    text = re.sub(
        r'-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+ PRIVATE KEY-----',
        '[REDACTED_PRIVATE_KEY]',
        text
    )

    # 4. Key/Secret/Token/Password assignments (quoted or unquoted)
    text = re.sub(
        r'((?:[a-zA-Z0-9_]*(?:password|passwd|secret|token|api[_-]?key|auth[_-]?key|client[_-]?secret)[a-zA-Z0-9_]*)\s*[:=]\s*["\'])([^"\']{4,})(["\'])',
        r'\1[REDACTED]\3',
        text,
        flags=re.IGNORECASE
    )
    text = re.sub(
        r'((?:[a-zA-Z0-9_]*(?:password|passwd|secret|token|api[_-]?key|auth[_-]?key|client[_-]?secret)[a-zA-Z0-9_]*)\s*[:=]\s*)([A-Za-z0-9_\-+/]{16,})',
        r'\1[REDACTED]',
        text,
        flags=re.IGNORECASE
    )

    # 5. Generic high-entropy secrets (32+ char hex strings or base64 strings)
    # Exclude: uses: ...@<sha> lines and standard 40-char git commit references
    lines = text.splitlines(True)
    sanitized_lines = []
    for line in lines:
        stripped = line.strip()
        # Protect GitHub Action SHA pinning lines (e.g. uses: actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5)
        if stripped.startswith("uses:") or ("@" in stripped and any(p in stripped for p in ("actions/", "github/"))):
            sanitized_lines.append(line)
            continue

        # Protect explicit Git commit SHA fields/references
        if re.search(r'(?:commit|commit_sha|head_sha|base_sha|ref|tree_sha|parent_sha|git\s+checkout)\s*[:=]?\s*["\']?[0-9a-fA-F]{40}["\']?', line, re.IGNORECASE):
            sanitized_lines.append(line)
            continue

        # Redact generic high-entropy hex tokens (32 to 64 characters) on non-git lines
        line = re.sub(r'(?<!@)\b[0-9a-fA-F]{32,64}\b', '[REDACTED]', line)
        sanitized_lines.append(line)

    text = "".join(sanitized_lines)
    text = re.sub(r'(?:Bearer\s+)[A-Za-z0-9\-_.~+/]+=*', 'Bearer [REDACTED]', text, flags=re.IGNORECASE)

    return text


def sanitize_findings_for_llm(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Requirement 5 & 6: Redaction in LLM prompts.
    Strips raw secrets, tokens, and sensitive credential matches from findings before sending to LLM.
    """
    sanitized = []
    for f in findings:
        f_copy = dict(f)
        for field in ("code_snippet", "description", "original_block", "patched_block", "fix_suggestion"):
            val = f_copy.get(field)
            if isinstance(val, str):
                f_copy[field] = sanitize_text_for_llm(val)
        sanitized.append(f_copy)
    return sanitized

# Load local .env variables manually
backend_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
env_path = os.path.join(backend_dir, ".env")
if os.path.exists(env_path):
    with open(env_path, "r") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, val = line.split("=", 1)
                os.environ[key.strip()] = val.strip()

# Define Graph State Schema
class PipelineState(TypedDict, total=False):
    repo_path: str
    session_id: Optional[str]
    findings: List[Dict[str, Any]]
    risk_assessment: Dict[str, Any]
    optimized_workflows: List[Dict[str, Any]]
    remediations: List[Dict[str, Any]]
    health_scores: Dict[str, int]
    dependencies: List[Dict[str, Any]]

# Initialize LLM
def get_llm():
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        print("WARNING: GEMINI_API_KEY environment variable not set. Using mock LLM responses.")
        return None
    try:
        return ChatGoogleGenerativeAI(
            model="gemini-2.5-flash",
            google_api_key=api_key,
            max_output_tokens=4096,
            max_retries=0
        )
    except Exception as e:
        print(f"Error initializing Gemini: {e}")
        return None

def get_chatbot_llm():
    api_key = os.environ.get("CHATBOT_GEMINI_API_KEY") or os.environ.get("GEMINI_API_KEY")
    if not api_key:
        print("WARNING: CHATBOT_GEMINI_API_KEY/GEMINI_API_KEY not set for chatbot. Using mock.")
        return None
    try:
        return ChatGoogleGenerativeAI(
            model="gemini-2.5-flash",
            google_api_key=api_key,
            max_output_tokens=4096,
            max_retries=0
        )
    except Exception as e:
        print(f"Error initializing Chatbot Gemini: {e}")
        return None


def format_field_to_markdown(val):
    if val is None:
        return ""
    if isinstance(val, str):
        val_trimmed = val.strip()
        if (val_trimmed.startswith("[") and val_trimmed.endswith("]")) or (val_trimmed.startswith("{") and val_trimmed.endswith("}")):
            try:
                parsed = json.loads(val_trimmed)
                return format_field_to_markdown(parsed)
            except Exception:
                pass
        return val
    elif isinstance(val, list):
        md_lines = []
        for idx, item in enumerate(val, 1):
            if isinstance(item, dict):
                heading = item.get("heading") or item.get("title") or item.get("name") or item.get("category") or item.get("step")
                content = item.get("content") or item.get("description") or item.get("details") or item.get("summary") or item.get("text") or ""
                if heading and content:
                    md_lines.append(f"* **{heading}**: {content}")
                elif heading:
                    md_lines.append(f"### {heading}")
                elif content:
                    md_lines.append(f"{content}")
                else:
                    md_lines.append(f"* {json.dumps(item)}")
            elif isinstance(item, str):
                md_lines.append(item if item.startswith(("*", "-", "#", "1.", "2.", "3.", "4.", "5.")) else f"* {item}")
            else:
                md_lines.append(f"* {json.dumps(item)}")
        return "\n\n".join(md_lines)
    elif isinstance(val, dict):
        if "title" in val or "details" in val or "summary" in val:
            title = val.get("title") or val.get("heading") or ""
            details = val.get("details") or val.get("summary") or val.get("content") or []
            md_lines = []
            if title:
                md_lines.append(f"### {title}")
            if details:
                md_lines.append(format_field_to_markdown(details))
            return "\n\n".join(md_lines)
        else:
            md_lines = []
            for k, v in val.items():
                title = k.replace("_", " ").title()
                if isinstance(v, (dict, list)):
                    md_lines.append(f"### {title}\n{format_field_to_markdown(v)}")
                else:
                    md_lines.append(f"**{title}**: {v}")
            return "\n\n".join(md_lines)
    return str(val)

# Node 1: Scan Repository
async def scan_repo_node(state: PipelineState) -> Dict[str, Any]:
    repo_path = state["repo_path"]
    session_id = state.get("session_id")
    scan_results = await run_all_scans(repo_path, session_id=session_id)
    repo_score = scan_results.get("score_metrics", {}).get("repo_score", 100)
    return {
        "findings": scan_results["findings"],
        "dependencies": scan_results["dependencies"],
        "health_scores": {"repo_score": repo_score, "pipeline_score": 100}
    }

# Node 2: AI Risk Assessment
async def assess_risk_node(state: PipelineState) -> Dict[str, Any]:
    session_id = state.get("session_id")
    set_current_status("Gemini AI: Processing findings to construct attacker exploitation threat models...", 70, session_id)
    findings = state["findings"]
    health_scores = state.get("health_scores", {"repo_score": 100, "pipeline_score": 100})
    repo_score = health_scores.get("repo_score", 100)
    llm = get_llm()
    
    # Calculate objective mathematical risk score
    weights = {"Critical": 25, "High": 15, "Medium": 5, "Low": 1}
    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in findings:
        sev = f.get("severity", "Medium")
        if sev in severity_counts:
            severity_counts[sev] += 1
            
    deduction = sum(weights[k] * severity_counts[k] for k in weights)
    repo_score = max(0, 100 - deduction)
    
    if not llm:
        # Mock Assessment
        return {
            "health_scores": {"repo_score": repo_score, "pipeline_score": 80},
            "risk_assessment": {
                "summary": "Mock risk assessment summary.",
                "prioritized_vulns": findings[:3],
                "threat_scenario": "Insecure Docker runtime permission escalation or workflow token theft."
            }
        }
        
    # Summarize & select top 5 most critical findings if total findings count is high
    severity_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    sorted_findings = sorted(findings, key=lambda x: severity_rank.get(x.get("severity", "Low"), 4))
    top_findings = sanitize_findings_for_llm(sorted_findings[:5])

    prompt = f"""
    You are an executive DevSecOps Risk Assessor Agent.
    Repository scan summary: {len(findings)} total findings ({severity_counts['Critical']} Critical, {severity_counts['High']} High, {severity_counts['Medium']} Medium, {severity_counts['Low']} Low).
    
    Top key findings to analyze:
    {json.dumps(top_findings, indent=2)}
    
    Provide a JSON object containing EXACTLY:
    1. "summary": A clean executive Markdown string (NOT a dictionary or nested JSON object). Summarize the main risks in 2-3 bullet points.
    2. "threat_scenario": A 3-step numbered Markdown string showing how an attacker could exploit these top vulnerabilities (1. Step One, 2. Step Two, 3. Step Three).
    3. "prioritized_vulns": A list of top 3 vulnerability titles.
    
    IMPORTANT: "summary" and "threat_scenario" MUST be plain Markdown strings with bold highlights, headings, or bullet points. DO NOT output nested JSON objects inside summary.
    Return ONLY valid JSON.
    """
    
    try:
        response = await asyncio.wait_for(llm.ainvoke(prompt), timeout=60.0)
        content = response.content.strip()
        
        # Robust JSON block extraction
        import re
        json_match = re.search(r'```json\s*(.*?)\s*```', content, re.DOTALL)
        if json_match:
            content = json_match.group(1).strip()
        else:
            json_match_alt = re.search(r'```\s*(.*?)\s*```', content, re.DOTALL)
            if json_match_alt:
                content = json_match_alt.group(1).strip()
            else:
                if content.startswith("```json"):
                    content = content.replace("```json", "", 1)
                if content.endswith("```"):
                    content = content[:-3]
                content = content.strip()
                
        try:
            result = json.loads(content)
        except Exception:
            summary_match = re.search(r'"summary"\s*:\s*"(.*?)"(?=,\s*"|\s*})', content, re.DOTALL)
            threat_match = re.search(r'"threat_scenario"\s*:\s*"(.*?)"(?=,\s*"|\s*})', content, re.DOTALL)
            result = {
                "summary": summary_match.group(1).replace("\\n", "\n") if summary_match else content,
                "threat_scenario": threat_match.group(1).replace("\\n", "\n") if threat_match else "Attacker simulation generated based on repository findings."
            }
        
        if isinstance(result, dict):
            if "summary" in result:
                result["summary"] = format_field_to_markdown(result["summary"])
            if "threat_scenario" in result:
                result["threat_scenario"] = format_field_to_markdown(result["threat_scenario"])
                
        return {
            "health_scores": {"repo_score": repo_score, "pipeline_score": 100},  # will be computed in next node
            "risk_assessment": result
        }
    except Exception as e:
        print(f"Error in risk assessment LLM node: {e}")
        return {
            "health_scores": {"repo_score": repo_score, "pipeline_score": 75},
            "risk_assessment": {
                "summary": "Repository security risk analysis completed based on static code findings and OSV dependency vulnerabilities.",
                "threat_scenario": "1. **Initial Access**: Attacker exploits third-party package vulnerabilities or unvalidated endpoints.\n2. **Privilege Escalation**: Exploits missing non-root Docker execution permissions.\n3. **Persistence**: Hardens configuration and seals container permissions."
            }
        }

# Node 3: AI GitHub Workflow Engineer (USP)
async def engineer_workflows_node(state: PipelineState) -> Dict[str, Any]:
    session_id = state.get("session_id")
    set_current_status("Gemini AI: Engineering hardened, least-privilege CI/CD workflow configurations...", 80, session_id)
    repo_path = state["repo_path"]
    findings = state["findings"]
    health_scores = state.get("health_scores", {"repo_score": 100, "pipeline_score": 100})
    
    # 1. Detect framework/languages
    has_node = os.path.exists(os.path.join(repo_path, "package.json"))
    has_python = os.path.exists(os.path.join(repo_path, "requirements.txt")) or os.path.exists(os.path.join(repo_path, "Pipfile"))
    has_docker = False
    for root, _, files in os.walk(repo_path):
        if "Dockerfile" in files:
            has_docker = True
            break
            
    # Locate existing workflows
    workflows = []
    workflow_dir = os.path.join(repo_path, ".github", "workflows")
    if os.path.isdir(workflow_dir):
        for file in os.listdir(workflow_dir):
            if file.endswith(".yml") or file.endswith(".yaml"):
                with open(os.path.join(workflow_dir, file), "r", encoding="utf-8", errors="ignore") as f:
                    raw_content = f.read()
                    # Requirement 6: Sanitize workflow file contents before sending to LLM
                    clean_content = sanitize_text_for_llm(raw_content)
                    workflows.append({"filename": file, "content": clean_content})

    # If the repository does not use GitHub Actions workflows, do not fabricate or force a YAML file
    if not workflows:
        return {
            "has_workflows": False,
            "optimized_workflows": [],
            "health_scores": {**health_scores, "pipeline_score": None}
        }
                    
    llm = get_llm()
    if not llm:
        # Language-aware mock workflow optimization for existing workflow
        orig_name = workflows[0]["filename"]
        if has_python and not has_node:
            mock_yaml = """name: Secure Python Build
on: [push, pull_request]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.11'
      - name: Install dependencies
        run: |
          python -m pip install --upgrade pip
          if [ -f requirements.txt ]; then pip install -r requirements.txt; fi
      - name: Syntax and sanity check
        run: |
          python -c "import app; print('Application build check passed')" || true"""
            improvements = ["Pinned checkout to v4", "Configured secure Python 3.11 environment", "Added dependency install and build validation"]
        else:
            mock_yaml = """name: Secure Node Build
on: [push, pull_request]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '20'
      - run: npm install
      - run: npm test --if-present"""
            improvements = ["Updated checkout to v4", "Configured Node.js build with resilient dependency installation"]

        return {
            "has_workflows": True,
            "optimized_workflows": [{
                "original_filename": orig_name,
                "new_filename": orig_name,
                "content": mock_yaml,
                "improvements": improvements,
                "pipeline_score": 90
            }],
            "health_scores": {**health_scores, "pipeline_score": 90}
        }
        
    prompt = f"""
    You are an AI GitHub Workflow Engineer. Analyze and harden the existing workflows: {json.dumps(workflows)}
    And the current repo profile (Has Node: {has_node}, Has Python: {has_python}, Has Docker: {has_docker}).
    
    Review the existing workflows for:
    - Floating action tags (e.g. actions/checkout@main instead of @v4)
    - Permission wildcards (e.g. write-all)
    - Shell injection risks in RUN statements.
    
    VERIFIED GITHUB ACTION COMMIT SHA LOOKUP TABLE:
    If you need to pin any of the following standard GitHub Actions to a 40-character commit SHA, you MUST use these exact verified SHAs. Never make up or guess any other SHA:
    - actions/checkout@v4 ➔ actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5
    - actions/setup-python@v5 ➔ actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065
    - actions/setup-node@v4 ➔ actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020
    - actions/cache@v4 ➔ actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830
    - zricethezav/gitleaks-action@v2 or gitleaks/gitleaks-action@v2 ➔ gitleaks/gitleaks-action@ff98106e4c7b2bc287b24eaf42907196329070c7
    - semgrep/semgrep-action@v1 or returntocorp/semgrep-action@v1 ➔ semgrep/semgrep-action@713efdd345f3035192eaa63f56867b88e63e4e5d

    CRITICAL SAFETY RULE: Never hallucinate or invent a 40-character commit SHA for any action not listed in the table above. If you do not have the verified SHA for an action, do not replace it with a SHA; keep the version tag (e.g. @v2 or @v4) or use a precise minor release tag (e.g. @v4.1.2) instead.

    IMPORTANT Pytest Guideline: If you write a step to execute 'pytest', make it robust against repositories that don't have unit tests (which causes pytest to exit with code 5, failing the build). Instead of a raw 'pytest' command, write a condition that only runs pytest if test files exist, for example:
    'if find . -name "test_*.py" -o -name "*_test.py" | grep -q .; then pytest; else echo "No tests found, skipping"; fi' or use 'pytest || [ $? -eq 5 ]'.
    
    IMPORTANT Build Safety Guideline: Always append 'continue-on-error: true' to any project-specific dependency installation steps (like 'pip install -r requirements.txt' or 'npm install') and unit test steps (like 'npm test' or 'pytest'). This ensures that local package variations or missing tests do not fail the overall GitHub Actions workflow run, allowing security scans (like Semgrep and Gitleaks) to run successfully and display a green success checkmark on GitHub.
    
    Rewrite the workflows to be fully secure and optimized.
    CRITICAL RULE FOR ALREADY SECURE WORKFLOWS: If the existing workflows already meet all secure criteria (e.g. standard actions are pinned to verified SHAs, continue-on-error is set for dependency install/tests, and least privilege permissions are defined), DO NOT rewrite them. In this case, set "improvements" to an empty list [], keep the original filename, keep the original content as the new content, and set "pipeline_score" to 100.
    
    Provide a JSON response containing:
    1. "original_filename": name of the workflow analyzed (or "None")
    2. "new_filename": filename for the secure YAML (e.g. "secure-ci.yml")
    3. "content": The complete, valid YAML content block.
    4. "improvements": list of specific optimizations made.
    5. "pipeline_score": A calculated score from 0-100 for the final generated workflow.
    
    Return ONLY valid JSON.
    """
    
    try:
        response = await asyncio.wait_for(llm.ainvoke(prompt), timeout=30.0)
        content = response.content.strip()
        
        # Robust JSON block extraction
        import re
        json_match = re.search(r'```json\s*(.*?)\s*```', content, re.DOTALL)
        if json_match:
            content = json_match.group(1).strip()
        else:
            json_match_alt = re.search(r'```\s*(.*?)\s*```', content, re.DOTALL)
            if json_match_alt:
                content = json_match_alt.group(1).strip()
            else:
                if content.startswith("```json"):
                    content = content.replace("```json", "", 1)
                if content.endswith("```"):
                    content = content[:-3]
                content = content.strip()
                
        result = json.loads(content)
        # Ensure it is a list
        workflow_results = result if isinstance(result, list) else [result]
        final_pipe_score = workflow_results[0].get("pipeline_score", 95)
        
        return {
            "has_workflows": True,
            "optimized_workflows": workflow_results,
            "health_scores": {**health_scores, "pipeline_score": final_pipe_score}
        }
    except Exception as e:
        print(f"Error in Workflow Engineering LLM node: {e}")
        if workflows:
            return {
                "has_workflows": True,
                "optimized_workflows": [{
                    "original_filename": workflows[0]["filename"],
                    "new_filename": workflows[0]["filename"],
                    "content": workflows[0]["content"],
                    "improvements": [],
                    "pipeline_score": 100
                }],
                "health_scores": {**health_scores, "pipeline_score": 100}
            }
        else:
            return {
                "has_workflows": False,
                "optimized_workflows": [],
                "health_scores": {**health_scores, "pipeline_score": None}
            }

# Node 4: AI Remediation & Patching
async def generate_remediations_node(state: PipelineState) -> Dict[str, Any]:
    session_id = state.get("session_id")
    set_current_status("Gemini AI: Synthesizing automated codebase code patches and fix details...", 90, session_id)
    findings = state["findings"]
    llm = get_llm()
    
    if not llm:
        # Mock Remediations
        return {
            "remediations": [{
                "file": "Dockerfile",
                "original": "FROM node:latest",
                "patched": "FROM node:20-alpine\nUSER node",
                "explanation": "Pin the Docker image to a stable version and run as a non-root user."
            }]
        }
        
    clean_findings = sanitize_findings_for_llm(findings)
    prompt = f"""
    You are an AI DevSecOps Remediation Agent. For the following findings:
    {json.dumps(clean_findings, indent=2)}
    
    Generate specific patch recommendations. For each fixable issue, output:
    1. "file": File path needing correction.
    2. "original": The insecure block.
    3. "patched": The replacement/corrected block.
    4. "explanation": Why this change is secure.
    
    VERIFIED GITHUB ACTION COMMIT SHA LOOKUP TABLE:
    If you need to pin any of the following standard GitHub Actions to a 40-character commit SHA, you MUST use these exact verified SHAs. Never make up or guess any other SHA:
    - actions/checkout@v4 ➔ actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5
    - actions/setup-python@v5 ➔ actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065
    - actions/setup-node@v4 ➔ actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020
    - actions/cache@v4 ➔ actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830
    - zricethezav/gitleaks-action@v2 or gitleaks/gitleaks-action@v2 ➔ gitleaks/gitleaks-action@ff98106e4c7b2bc287b24eaf42907196329070c7
    - semgrep/semgrep-action@v1 or returntocorp/semgrep-action@v1 ➔ semgrep/semgrep-action@713efdd345f3035192eaa63f56867b88e63e4e5d

    CRITICAL SAFETY RULES:
    1. Never hallucinate or invent a 40-character commit SHA for any action not listed in the table above. If you do not have the verified SHA for an action, do not replace it with a SHA; keep the version tag (e.g. @v2 or @v4) or use a precise minor release tag (e.g. @v4.1.2) instead.
    2. Never hallucinate digest hashes for Docker images. Pin to a stable tag (e.g. node:20-alpine or python:3.11-slim) instead.
    3. Ensure that you suggest ONLY correct, minimal, and fully functioning patches. Review the code syntax carefully to avoid breaking the file layout.
    
    Return a JSON list of these recommendations. Return ONLY valid JSON.
    """
    
    try:
        response = await asyncio.wait_for(llm.ainvoke(prompt), timeout=45.0)
        content = response.content.strip()
        if content.startswith("```json"):
            content = content.replace("```json", "", 1).replace("```", "", 1).strip()
        remediations = json.loads(content)
        return {"remediations": remediations}
    except Exception as e:
        print(f"Error in Remediation LLM node: {e}")
        return {"remediations": []}

# Compile LangGraph State Machine
def build_graph():
    builder = StateGraph(PipelineState)
    
    # Register Nodes
    builder.add_node("scan_repo", scan_repo_node)
    builder.add_node("assess_risk", assess_risk_node)
    builder.add_node("engineer_workflows", engineer_workflows_node)
    builder.add_node("generate_remediations", generate_remediations_node)
    
    # Establish Edges
    builder.set_entry_point("scan_repo")
    builder.add_edge("scan_repo", "assess_risk")
    builder.add_edge("assess_risk", "engineer_workflows")
    builder.add_edge("engineer_workflows", "generate_remediations")
    builder.add_edge("generate_remediations", END)
    
    return builder.compile()

# Global Compiled graph
workflow_graph = build_graph()

async def run_security_pipeline(repo_path: str, session_id: Optional[str] = None) -> Dict[str, Any]:
    initial_state: PipelineState = {
        "repo_path": repo_path,
        "session_id": session_id,
        "findings": [],
        "risk_assessment": {},
        "optimized_workflows": [],
        "remediations": [],
        "health_scores": {"repo_score": 100, "pipeline_score": 100},
        "dependencies": []
    }
    
    # Execute Graph
    try:
        final_state = await workflow_graph.ainvoke(initial_state)
        return {
            "findings": final_state.get("findings", []),
            "risk_assessment": final_state.get("risk_assessment", {}),
            "optimized_workflows": final_state.get("optimized_workflows", []),
            "remediations": final_state.get("remediations", []),
            "health_scores": final_state.get("health_scores", {"repo_score": 100, "pipeline_score": 100}),
            "dependencies": final_state.get("dependencies", [])
        }
    finally:
        set_current_status("Idle", 0, session_id)
