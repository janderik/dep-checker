"""Core vulnerability checking engine."""
import os
import json
from typing import List, Dict, Optional
from ..models.package import Package
from ..models.vulnerability import Vulnerability


class DepChecker:
    """Main dependency vulnerability checker."""

    def __init__(self, ignore_file: str = None):
        self.packages: List[Package] = []
        self.vulnerabilities: List[Dict] = []
        self.ignore_rules = self._load_ignore_rules(ignore_file)

    def _load_ignore_rules(self, ignore_file: str = None) -> Dict:
        """Load ignore rules from file."""
        rules = {'ignore': [], 'ignore_packages': [], 'ignore_severity': []}

        if ignore_file and os.path.exists(ignore_file):
            try:
                with open(ignore_file, 'r') as f:
                    if ignore_file.endswith('.yaml') or ignore_file.endswith('.yml'):
                        import yaml
                        rules.update(yaml.safe_load(f))
                    else:
                        rules.update(json.load(f))
            except Exception:
                pass

        return rules

    def scan_path(self, path: str) -> List[Dict]:
        """Scan a path for dependency files."""
        self.vulnerabilities = []

        if os.path.isfile(path):
            self._scan_file(path)
        elif os.path.isdir(path):
            self._scan_directory(path)

        return self._filter_vulnerabilities()

    def _scan_file(self, filepath: str):
        """Scan a single file."""
        filename = os.path.basename(filepath)

        if filename == 'package.json':
            self._scan_npm(filepath)
        elif filename == 'requirements.txt':
            self._scan_pypi(filepath)
        elif filename == 'pom.xml':
            self._scan_maven(filepath)
        elif filename in ('go.sum', 'go.mod'):
            self._scan_go(filepath)
        elif filename == 'Cargo.toml':
            self._scan_cargo(filepath)
        elif filename in ('Gemfile', 'Gemfile.lock'):
            self._scan_ruby(filepath)

    def _scan_directory(self, directory: str):
        """Scan a directory for dependency files."""
        for root, dirs, files in os.walk(directory):
            dirs[:] = [d for d in dirs if d not in ('node_modules', '.git', 'venv', '__pycache__')]

            for filename in files:
                filepath = os.path.join(root, filename)
                self._scan_file(filepath)

    def _scan_npm(self, filepath: str):
        """Scan NPM package.json."""
        try:
            with open(filepath, 'r') as f:
                data = json.load(f)

            deps = {}
            deps.update(data.get('dependencies', {}))
            deps.update(data.get('devDependencies', {}))

            for name, version in deps.items():
                package = Package(
                    name=name,
                    version=version,
                    ecosystem='npm',
                    file=filepath
                )
                self.packages.append(package)
                vulns = self._check_npm_vulnerabilities(name, version)
                self.vulnerabilities.extend(vulns)

        except Exception as e:
            print(f"Error scanning {filepath}: {e}")

    def _scan_pypi(self, filepath: str):
        """Scan Python requirements.txt."""
        try:
            with open(filepath, 'r') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#') and not line.startswith('-'):
                        name, version = self._parse_requirement(line)
                        if name:
                            package = Package(
                                name=name,
                                version=version or '*',
                                ecosystem='pypi',
                                file=filepath
                            )
                            self.packages.append(package)
                            vulns = self._check_pypi_vulnerabilities(name, version)
                            self.vulnerabilities.extend(vulns)
        except Exception as e:
            print(f"Error scanning {filepath}: {e}")

    def _parse_requirement(self, line: str):
        """Parse a requirements.txt line."""
        import re
        match = re.match(r'^([a-zA-Z0-9_-]+)\s*([><=!~]+.*)?$', line)
        if match:
            return match.group(1), match.group(2)
        return None, None

    def _scan_maven(self, filepath: str):
        """Scan Maven pom.xml."""
        try:
            import xml.etree.ElementTree as ET
            tree = ET.parse(filepath)
            root = tree.getroot()

            ns = {'m': 'http://maven.apache.org/POM/4.0.0'}

            for dep in root.findall('.//m:dependency', ns):
                group = dep.find('m:groupId', ns)
                artifact = dep.find('m:artifactId', ns)
                version = dep.find('m:version', ns)

                if artifact is not None:
                    name = f"{group.text}:{artifact.text}" if group is not None else artifact.text
                    ver = version.text if version is not None else '*'

                    package = Package(
                        name=name,
                        version=ver,
                        ecosystem='maven',
                        file=filepath
                    )
                    self.packages.append(package)
                    vulns = self._check_maven_vulnerabilities(name, ver)
                    self.vulnerabilities.extend(vulns)

        except Exception as e:
            print(f"Error scanning {filepath}: {e}")

    def _scan_go(self, filepath: str):
        """Scan Go go.sum."""
        try:
            with open(filepath, 'r') as f:
                for line in f:
                    parts = line.strip().split()
                    if len(parts) >= 2:
                        name = parts[0].split('@')[0] if '@' in parts[0] else parts[0]
                        version = parts[1] if len(parts) > 1 else '*'

                        package = Package(
                            name=name,
                            version=version,
                            ecosystem='go',
                            file=filepath
                        )
                        self.packages.append(package)
                        vulns = self._check_go_vulnerabilities(name, version)
                        self.vulnerabilities.extend(vulns)
        except Exception as e:
            print(f"Error scanning {filepath}: {e}")

    def _scan_cargo(self, filepath: str):
        """Scan Rust Cargo.toml."""
        try:
            import tomli
            with open(filepath, 'r') as f:
                data = tomli.load(f)

            deps = data.get('dependencies', {})
            for name, version in deps.items():
                if isinstance(version, str):
                    ver = version
                elif isinstance(version, dict):
                    ver = version.get('version', '*')
                else:
                    ver = '*'

                package = Package(
                    name=name,
                    version=ver,
                    ecosystem='cargo',
                    file=filepath
                )
                self.packages.append(package)
        except Exception as e:
            print(f"Error scanning {filepath}: {e}")

    def _scan_ruby(self, filepath: str):
        """Scan Ruby Gemfile."""
        try:
            with open(filepath, 'r') as f:
                for line in f:
                    line = line.strip()
                    if line.startswith('gem '):
                        import re
                        match = re.match(r"gem\s+['\"]([^'\"]+)['\"](?:,\s*['\"]([^'\"]+)['\"])?", line)
                        if match:
                            name = match.group(1)
                            version = match.group(2) or '*'

                            package = Package(
                                name=name,
                                version=version,
                                ecosystem='rubygems',
                                file=filepath
                            )
                            self.packages.append(package)
        except Exception as e:
            print(f"Error scanning {filepath}: {e}")

    def _check_npm_vulnerabilities(self, name: str, version: str) -> List[Dict]:
        """Check NPM package for vulnerabilities."""
        vulns = []

        # Simulated vulnerability database
        known_vulns = {
            'lodash': [{'id': 'CVE-2021-23337', 'severity': 'high', 'description': 'Command injection', 'fixed': '4.17.21'}],
            'minimist': [{'id': 'CVE-2021-44906', 'severity': 'critical', 'description': 'Prototype pollution', 'fixed': '1.2.6'}],
            'node-fetch': [{'id': 'CVE-2022-0235', 'severity': 'high', 'description': 'Information exposure', 'fixed': '2.6.7'}],
            'axios': [{'id': 'CVE-2023-45857', 'severity': 'medium', 'description': 'CSRF token exposure', 'fixed': '1.6.0'}],
        }

        if name in known_vulns:
            for vuln in known_vulns[name]:
                vulns.append({
                    'package': name,
                    'ecosystem': 'npm',
                    'installed_version': version,
                    'vulnerability': vuln
                })

        return vulns

    def _check_pypi_vulnerabilities(self, name: str, version: str) -> List[Dict]:
        """Check PyPI package for vulnerabilities."""
        vulns = []

        known_vulns = {
            'requests': [{'id': 'CVE-2023-32681', 'severity': 'medium', 'description': 'Header leak on redirect', 'fixed': '2.31.0'}],
            'flask': [{'id': 'CVE-2023-30861', 'severity': 'medium', 'description': 'Cookie handling', 'fixed': '2.3.2'}],
            'django': [{'id': 'CVE-2023-31047', 'severity': 'high', 'description': 'File upload validation', 'fixed': '4.2.4'}],
        }

        if name in known_vulns:
            for vuln in known_vulns[name]:
                vulns.append({
                    'package': name,
                    'ecosystem': 'pypi',
                    'installed_version': version,
                    'vulnerability': vuln
                })

        return vulns

    def _check_maven_vulnerabilities(self, name: str, version: str) -> List[Dict]:
        """Check Maven package for vulnerabilities."""
        return []

    def _check_go_vulnerabilities(self, name: str, version: str) -> List[Dict]:
        """Check Go package for vulnerabilities."""
        return []

    def _filter_vulnerabilities(self) -> List[Dict]:
        """Filter vulnerabilities based on ignore rules."""
        filtered = []

        for vuln in self.vulnerabilities:
            vuln_id = vuln.get('vulnerability', {}).get('id', '')
            package = vuln.get('package', '')
            severity = vuln.get('vulnerability', {}).get('severity', '')

            if vuln_id in self.ignore_rules.get('ignore', []):
                continue
            if package in self.ignore_rules.get('ignore_packages', []):
                continue
            if severity in self.ignore_rules.get('ignore_severity', []):
                continue

            filtered.append(vuln)

        self.vulnerabilities = filtered
        return filtered

    def report(self, format: str = "text", output: str = None) -> str:
        """Generate vulnerability report."""
        if format == 'json':
            return self._json_report()
        elif format == 'sarif':
            return self._sarif_report()
        else:
            return self._table_report()

    def _json_report(self) -> str:
        """Generate JSON report."""
        return json.dumps({
            'total_packages': len(self.packages),
            'total_vulnerabilities': len(self.vulnerabilities),
            'packages': [p.to_dict() for p in self.packages],
            'vulnerabilities': self.vulnerabilities
        }, indent=2)

    def _sarif_report(self) -> str:
        """Generate SARIF report."""
        results = []
        for vuln in self.vulnerabilities:
            v = vuln.get('vulnerability', {})
            results.append({
                'ruleId': v.get('id', 'unknown'),
                'level': 'error' if v.get('severity') in ('critical', 'high') else 'warning',
                'message': {'text': f"{vuln.get('package')}: {v.get('description', '')}"},
                'locations': [{'physicalLocation': {'artifactLocation': {'uri': vuln.get('package', '')}}}]
            })

        sarif = {
            'version': '2.1.0',
            'runs': [{'tool': {'driver': {'name': 'dep-checker'}}, 'results': results}]
        }
        return json.dumps(sarif, indent=2)

    def _table_report(self) -> str:
        """Generate table report."""
        lines = ["Package", "Ecosystem", "Installed", "Vulnerability", "Severity", "Fixed"]
        rows = []

        for vuln in self.vulnerabilities:
            v = vuln.get('vulnerability', {})
            rows.append([
                vuln.get('package', ''),
                vuln.get('ecosystem', ''),
                vuln.get('installed_version', ''),
                v.get('id', ''),
                v.get('severity', ''),
                v.get('fixed', 'N/A')
            ])

        if not rows:
            return "No vulnerabilities found."

        # Simple table formatting
        col_widths = [max(len(str(row[i])) for row in [lines] + rows) for i in range(len(lines))]

        def format_row(row):
            return " | ".join(str(cell).ljust(width) for cell, width in zip(row, col_widths))

        output = [format_row(lines)]
        output.append("-" * len(output[0]))
        for row in rows:
            output.append(format_row(row))

        return "\n".join(output)
