"""Security vulnerability scanner with AST parsing and language detection."""

import re
from typing import Optional


LANGUAGE_MAP = {
    ".py": "python",
    ".js": "javascript",
    ".ts": "typescript",
    ".jsx": "javascript",
    ".tsx": "typescript",
    ".java": "java",
    ".go": "go",
    ".rb": "ruby",
    ".php": "php",
    ".rs": "rust",
    ".c": "c",
    ".cpp": "cpp",
    ".cs": "csharp",
    ".sh": "shell",
    ".bash": "shell",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".json": "json",
    ".toml": "toml",
    ".xml": "xml",
    ".html": "html",
    ".css": "css",
    ".sql": "sql",
    ".dockerfile": "dockerfile",
    ".tf": "terraform",
    ".hcl": "terraform",
}

DOCKERFILE_NAMES = {"Dockerfile", "dockerfile", "Containerfile"}
COMPOSE_NAMES = {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}
K8S_EXTENSIONS = {".yml", ".yaml"}


def detect_language(code: str, filename: Optional[str] = None) -> str:
    """Detect programming language from filename extension or code content."""
    if filename:
        name = filename.split("/")[-1]
        if name in DOCKERFILE_NAMES:
            return "dockerfile"
        if name in COMPOSE_NAMES:
            return "docker-compose"
        for ext, lang in LANGUAGE_MAP.items():
            if name.endswith(ext):
                return lang

    # Content-based heuristics
    stripped = code.strip()
    if stripped.startswith("FROM ") or "RUN " in stripped[:200]:
        return "dockerfile"
    if "apiVersion:" in stripped[:500] and "kind:" in stripped[:500]:
        return "kubernetes"
    if stripped.startswith("{") and '"dependencies"' in stripped[:500]:
        return "json"
    if "def " in stripped[:1000] and ":" in stripped[:100]:
        return "python"
    if "function " in stripped[:1000] or "=>" in stripped[:500]:
        return "javascript"

    return "unknown"


def extract_imports(code: str, language: str) -> list[str]:
    """Extract import statements from code."""
    imports = []

    if language in ("python",):
        for match in re.finditer(r"^(?:from\s+(\S+)|import\s+(\S+))", code, re.MULTILINE):
            pkg = match.group(1) or match.group(2)
            imports.append(pkg.split(".")[0])

    elif language in ("javascript", "typescript"):
        for match in re.finditer(r"""(?:require\s*\(\s*['"]([^'"]+)['"]\s*\)|from\s+['"]([^'"]+)['"])""", code):
            pkg = match.group(1) or match.group(2)
            if not pkg.startswith("."):
                imports.append(pkg.split("/")[0])

    elif language in ("java",):
        for match in re.finditer(r"^import\s+([\w.]+)", code, re.MULTILINE):
            imports.append(match.group(1))

    elif language == "go":
        for match in re.finditer(r'"([^"]+)"', code[:code.find(")") if ")" in code else len(code)]):
            imports.append(match.group(1))

    return list(set(imports))


def parse_requirements(content: str, language: str) -> list[dict]:
    """Parse dependency files for version info."""
    deps = []

    if language == "python":
        for match in re.finditer(r"^([a-zA-Z0-9_-]+)\s*(?:([><=!~]+)\s*(\S+))?", content, re.MULTILINE):
            deps.append({
                "name": match.group(1).strip(),
                "operator": match.group(2) or "",
                "version": match.group(3) or "latest",
            })

    elif language in ("javascript", "typescript"):
        for match in re.finditer(r'"([^"]+)":\s*"([^"]+)"', content):
            deps.append({
                "name": match.group(1),
                "operator": "",
                "version": match.group(2),
            })

    return deps


def detect_file_type(code: str, filename: Optional[str] = None) -> str:
    """Classify file type for specialized analysis."""
    if filename:
        name = filename.split("/")[-1].lower()
        if name in ("requirements.txt", "pipfile", "pyproject.toml", "setup.py", "setup.cfg"):
            return "dependency"
        if name in ("package.json", "yarn.lock", "pnpm-lock.yaml", "package-lock.json"):
            return "dependency"
        if name in ("go.mod", "go.sum", "cargo.toml", "gemfile"):
            return "dependency"
        if name in DOCKERFILE_NAMES or name in COMPOSE_NAMES:
            return "config"
        if name in ("nginx.conf", ".env", ".env.example"):
            return "config"

    if "apiVersion:" in code[:500] and "kind:" in code[:500]:
        return "config"

    return "source"
