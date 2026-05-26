"""Tests for core/scanner.py — AST parsing and language detection."""

import pytest
from core.scanner import detect_language, extract_imports, parse_requirements, detect_file_type


class TestDetectLanguage:
    def test_python_by_extension(self):
        assert detect_language("print('hi')", "app.py") == "python"

    def test_javascript_by_extension(self):
        assert detect_language("console.log('hi')", "app.js") == "javascript"

    def test_typescript_by_extension(self):
        assert detect_language("const x: number = 1", "app.ts") == "typescript"

    def test_dockerfile_by_name(self):
        assert detect_language("FROM ubuntu:22.04", "Dockerfile") == "dockerfile"

    def test_docker_compose_by_name(self):
        assert detect_language("version: '3'", "docker-compose.yml") == "docker-compose"

    def test_dockerfile_by_content(self):
        assert detect_language("FROM python:3.11\nRUN pip install flask") == "dockerfile"

    def test_kubernetes_by_content(self):
        assert detect_language("apiVersion: v1\nkind: Pod\nmetadata:\n  name: test") == "kubernetes"

    def test_unknown_fallback(self):
        assert detect_language("some random text") == "unknown"

    def test_json_by_extension(self):
        assert detect_language('{"key": "val"}', "package.json") == "json"

    def test_go_by_extension(self):
        assert detect_language('package main', "main.go") == "go"


class TestExtractImports:
    def test_python_imports(self):
        code = "import os\nfrom flask import Flask\nimport requests"
        imports = extract_imports(code, "python")
        assert "os" in imports
        assert "flask" in imports
        assert "requests" in imports

    def test_javascript_imports(self):
        code = """const fs = require('fs');\nimport express from 'express';"""
        imports = extract_imports(code, "javascript")
        assert "fs" in imports
        assert "express" in imports

    def test_empty_imports(self):
        assert extract_imports("x = 1", "python") == []


class TestParseRequirements:
    def test_python_requirements(self):
        content = "flask>=2.0\nrequests==2.28.1\nnumpy"
        deps = parse_requirements(content, "python")
        assert len(deps) == 3
        assert deps[0]["name"] == "flask"
        assert deps[1]["version"] == "2.28.1"
        assert deps[2]["version"] == "latest"


class TestDetectFileType:
    def test_dependency_file(self):
        assert detect_file_type("", "requirements.txt") == "dependency"

    def test_config_file(self):
        assert detect_file_type("", "Dockerfile") == "config"

    def test_source_file(self):
        assert detect_file_type("print('hi')", "app.py") == "source"

    def test_kubernetes_config(self):
        code = "apiVersion: v1\nkind: Deployment"
        assert detect_file_type(code) == "config"
