#!/usr/bin/env python3
"""
LLM-based ecosystem detection.

This detector is a fallback after deterministic package databases, name
patterns, and registry lookups. It uses an OpenAI-compatible chat completions
API and stores cache data in a portable user cache directory by default.
"""

import json
import os
import re
import sys
from pathlib import Path
from typing import Optional

import requests

# Add this utility directory to sys.path for direct script execution.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


class LLMEcosystemDetector:
    """LLM-based package ecosystem detector."""

    SUPPORTED_ECOSYSTEMS = [
        'npm', 'PyPI', 'Maven', 'Go', 'crates.io',
        'RubyGems', 'Packagist', 'NuGet', 'software'
    ]

    cache = {}
    cache_file = None

    def __init__(
        self,
        api_key: str = None,
        quiet: bool = False,
        base_url: str = None,
        model: str = None,
        cache_file: str = None,
    ):
        """
        Initialize the detector.

        Args:
            api_key: LLM API key. If omitted, environment variables are used.
            quiet: Suppress diagnostics when True.
            base_url: OpenAI-compatible chat completions base URL.
            model: LLM model name.
            cache_file: Optional cache file path.
        """
        # Optional dependency; ignore if not installed.
        try:
            from dotenv import load_dotenv
            load_dotenv(os.path.expanduser('~/.openclaw/workspace/.env'))
        except ImportError:
            pass

        self.api_key = (
            api_key or
            os.getenv('CVE_SCANNER_LLM_API_KEY') or
            os.getenv('GLM_API_KEY') or
            os.getenv('INTELLIGENCE_GLM_API_KEY') or
            os.getenv('INTELLIGENCE_LLM_API_KEY')
        )

        self.base_url = (
            base_url or
            os.getenv('CVE_SCANNER_LLM_BASE_URL') or
            os.getenv('GLM_BASE_URL') or
            os.getenv('INTELLIGENCE_LLM_BASE_URL') or
            'https://api.z.ai/api/coding/paas/v4/'
        )
        if not self.base_url.endswith('/'):
            self.base_url += '/'

        self.model = (
            model or
            os.getenv('CVE_SCANNER_LLM_MODEL') or
            os.getenv('GLM_MODEL') or
            os.getenv('INTELLIGENCE_LLM_MODEL') or
            'glm-5'
        )
        self.cache_file = cache_file or os.getenv('CVE_SCANNER_LLM_CACHE_FILE') or self._default_cache_file()
        self.quiet = quiet

        self._load_cache()

    @staticmethod
    def _default_cache_file() -> str:
        """Return a portable cache path instead of an OpenClaw-specific path."""
        cache_root = (
            os.getenv('XDG_CACHE_HOME') or
            os.getenv('LOCALAPPDATA') or
            os.path.join(str(Path.home()), '.cache')
        )
        return os.path.join(cache_root, 'open-cve-scanner', 'ecosystem_cache.json')

    def _warn(self, message: str):
        """Write diagnostics to stderr so JSON/CSV stdout stays parseable."""
        if not self.quiet:
            print(message, file=sys.stderr)

    def _load_cache(self):
        """Load the ecosystem cache."""
        try:
            if os.path.exists(self.cache_file):
                with open(self.cache_file, 'r', encoding='utf-8') as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    LLMEcosystemDetector.cache = loaded
        except Exception as e:
            self._warn(f'[WARNING] Failed to load LLM ecosystem cache: {e}')

    def _save_cache(self):
        """Save the ecosystem cache."""
        try:
            os.makedirs(os.path.dirname(self.cache_file), exist_ok=True)
            with open(self.cache_file, 'w', encoding='utf-8') as f:
                json.dump(LLMEcosystemDetector.cache, f, ensure_ascii=False, indent=2)
        except Exception as e:
            self._warn(f'[WARNING] Failed to save LLM ecosystem cache: {e}')

    def detect(self, package_name: str, description: str = None) -> Optional[str]:
        """Detect the ecosystem for a package name."""
        cached = LLMEcosystemDetector.cache.get(package_name)
        if isinstance(cached, str):
            return cached
        if isinstance(cached, dict):
            return cached.get('ecosystem')

        ecosystem = self._query_llm(package_name, description)

        if ecosystem:
            LLMEcosystemDetector.cache[package_name] = ecosystem
            self._save_cache()

        return ecosystem

    def _query_llm(self, package_name: str, description: str = None) -> Optional[str]:
        """Query the configured LLM endpoint."""
        if not self.api_key:
            self._warn('[WARNING] No LLM API key configured; skipping LLM ecosystem detection.')
            return None

        prompt = self._build_prompt(package_name, description)

        try:
            headers = {
                'Authorization': f'Bearer {self.api_key}',
                'Content-Type': 'application/json',
            }

            payload = {
                'model': self.model,
                'messages': [
                    {
                        'role': 'system',
                        'content': (
                            'You are a package ecosystem classifier. '
                            'Output exactly one allowed ecosystem name and nothing else.'
                        ),
                    },
                    {'role': 'user', 'content': prompt},
                ],
                'temperature': 0.0,
                'max_tokens': 20,
                'top_p': 1.0,
            }

            response = requests.post(
                f'{self.base_url}chat/completions',
                headers=headers,
                json=payload,
                timeout=10,
            )

            self._warn(f'[DEBUG] API Status: {response.status_code}')

            if response.status_code != 200:
                self._warn(f'[ERROR] LLM API call failed: {response.status_code}')
                self._warn(f'[ERROR] Response: {response.text[:200]}')
                return None

            result = response.json()
            choices = result.get('choices', [])
            if not choices:
                self._warn('[WARNING] Empty response from LLM')
                return None

            message = choices[0].get('message', {})
            content = message.get('content', '').strip()
            self._warn(f'[DEBUG] LLM Response: {content}')

            ecosystem = self._parse_response(content)
            self._warn(f'[LLM] {package_name} -> {ecosystem}')
            return ecosystem

        except Exception as e:
            self._warn(f'[ERROR] LLM query failed: {e}')
            return None

    def _build_prompt(self, package_name: str, description: str = None) -> str:
        """Build a deterministic classification prompt."""
        return f"""Classify this package into one ecosystem.

Package: {package_name}
Description: {description or 'N/A'}

Allowed choices: npm, PyPI, Maven, Go, crates.io, RubyGems, Packagist, NuGet, software

Answer with exactly one allowed choice. Do not explain."""

    def _parse_response(self, content: str) -> Optional[str]:
        """Parse and validate an LLM response."""
        content = content.strip().strip('`"\'')

        # Defensively support JSON/object responses.
        try:
            parsed = json.loads(content)
            if isinstance(parsed, dict):
                content = str(parsed.get('ecosystem') or parsed.get('answer') or '').strip()
        except Exception:
            pass

        ecosystem_map = {
            'npm': 'npm',
            'node': 'npm',
            'javascript': 'npm',
            'js': 'npm',
            'pypi': 'PyPI',
            'python': 'PyPI',
            'pip': 'PyPI',
            'maven': 'Maven',
            'java': 'Maven',
            'go': 'Go',
            'golang': 'Go',
            'crates.io': 'crates.io',
            'crates': 'crates.io',
            'cargo': 'crates.io',
            'rust': 'crates.io',
            'rubygems': 'RubyGems',
            'ruby': 'RubyGems',
            'packagist': 'Packagist',
            'composer': 'Packagist',
            'php': 'Packagist',
            'nuget': 'NuGet',
            '.net': 'NuGet',
            'dotnet': 'NuGet',
            'software': 'software',
            'binary': 'software',
            'application': 'software',
        }

        normalized = content.strip().lower()
        if normalized in ecosystem_map:
            return ecosystem_map[normalized]

        # Only accept a short explanatory sentence when exactly one supported
        # ecosystem is mentioned. Reject ambiguous/negated text.
        if len(content) <= 80:
            found = set()
            lowered = content.lower()
            for keyword, ecosystem in ecosystem_map.items():
                boundary_chars = 'a-z0-9_.-' if '.' in keyword else 'a-z0-9_-'
                if re.search(rf'(?<![{boundary_chars}]){re.escape(keyword)}(?![{boundary_chars}])', lowered):
                    found.add(ecosystem)
            if len(found) == 1 and not re.search(r'\b(not|unknown|uncertain|maybe|or)\b', lowered):
                return found.pop()

        return None


if __name__ == '__main__':
    detector = LLMEcosystemDetector()

    test_packages = [
        'django-rest-framework',
        'express-validator',
        'tokio-postgres',
        'spring-boot-starter-web',
        'redis',
        'unknown-package-xyz',
    ]

    print('LLM ecosystem detection smoke test')
    print('=' * 60)

    for package in test_packages:
        ecosystem = detector.detect(package)
        print(f'{package:30} -> {ecosystem or "Unknown"}')
