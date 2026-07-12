# dep-checker

[![Python Version](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)
[![Build Status](https://img.shields.io/badge/build-passing-brightgreen)]()
[![PyPI Version](https://img.shields.io/badge/PyPI-v1.0.0-orange)]()
[![Downloads](https://img.shields.io/badge/downloads-8K+-blue)]()

A comprehensive dependency vulnerability checker supporting NPM, PyPI, Maven, Go, and more with detailed vulnerability reports and CI/CD integration.

## Features

- Multi-ecosystem support: NPM, PyPI, Maven, Go, Cargo, RubyGems
- Real-time vulnerability database updates
- CVE and GHSA advisory lookup
- Transitive dependency analysis
- License compliance checking
- Multiple output formats (JSON, SARIF, text, table)
- CI/CD integration with exit codes
- Ignore rules for known vulnerabilities
- Fix recommendations
- SBOM generation

## Supported Ecosystems

| Ecosystem | Package Files | Registry |
|-----------|--------------|----------|
| NPM | package.json, package-lock.json | npmjs.com |
| PyPI | requirements.txt, setup.py, pyproject.toml | pypi.org |
| Maven | pom.xml | maven.org |
| Go | go.sum, go.mod | pkg.go.dev |
| Cargo | Cargo.toml | crates.io |
| RubyGems | Gemfile, Gemfile.lock | rubygems.org |

## Architecture

```
dep-checker/
├── src/
│   ├── checker/          # Core checking engine
│   │   ├── __init__.py
│   │   ├── engine.py     # Main vulnerability checker
│   │   └── analyzer.py   # Dependency analyzer
│   ├── sources/          # Package registry sources
│   │   ├── __init__.py
│   │   ├── npm.py        # NPM registry
│   │   ├── pypi.py       # PyPI registry
│   │   ├── maven.py      # Maven Central
│   │   └── go.py         # Go modules
│   ├── reports/          # Vulnerability reports
│   │   ├── __init__.py
│   │   ├── json_report.py
│   │   ├── sarif_report.py
│   │   └── table_report.py
│   └── models/           # Data models
│       ├── __init__.py
│       ├── package.py
│       └── vulnerability.py
├── cli.py
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── .gitignore
└── README.md
```

## Installation

### From PyPI

```bash
pip install dep-checker
```

### From Source

```bash
git clone https://github.com/janderik/dep-checker.git
cd dep-checker
pip install -e .
```

### Using Docker

```bash
docker pull janderik/dep-checker:latest
docker run -v $(pwd):/app janderik/dep-checker /app
```

## Usage

### Basic Usage

```bash
# Scan current directory
depcheck .

# Scan a specific file
depcheck requirements.txt

# Scan with verbose output
depcheck -v .
```

### Output Formats

```bash
# Table output (default)
depcheck .

# JSON output
depcheck --format json .

# SARIF output (for GitHub Advanced Security)
depcheck --format sarif .

# Output to file
depcheck --format json --output results.json .
```

### Vulnerability Reports

```json
{
  "package": "lodash",
  "ecosystem": "npm",
  "installed_version": "4.17.19",
  "fixed_version": "4.17.21",
  "vulnerabilities": [
    {
      "id": "CVE-2021-23337",
      "severity": "high",
      "description": "Command injection in lodash",
      "cvss_score": 7.2,
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2021-23337"
      ]
    }
  ]
}
```

### Ignore Rules

Create `.depcheckignore`:

```yaml
# Ignore specific CVEs
ignore:
  - CVE-2021-23337  # False positive in our context
  - GHSA-xxxx-xxxx  # Accepted risk

# Ignore packages
ignore_packages:
  - test-package
  - dev-dependency

# Ignore severity levels
ignore_severity:
  - low
  - info
```

### CI/CD Integration

```yaml
# GitHub Actions
- name: Check dependencies
  uses: janderik/dep-checker-action@v1
  with:
    path: '.'
    format: sarif
    fail-on: high

# GitLab CI
dep-check:
  script:
    - depcheck --format gitlab --fail-on high .
```

### Fix Recommendations

```bash
# Show fix recommendations
depcheck --fix .

# Auto-fix (update package.json)
depcheck --fix --auto .
```

## Contributing

Contributions are welcome! Please follow these steps:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
