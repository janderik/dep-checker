#!/usr/bin/env python3
"""Command-line interface for dep-checker."""
import argparse
import sys
from src.checker.engine import DepChecker


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        prog='depcheck',
        description='Check dependencies for known vulnerabilities'
    )

    parser.add_argument(
        'paths',
        nargs='*',
        default=['.'],
        help='Paths to scan'
    )
    parser.add_argument(
        '-f', '--format',
        choices=['text', 'json', 'sarif'],
        default='text',
        help='Output format'
    )
    parser.add_argument(
        '-o', '--output',
        help='Output file path'
    )
    parser.add_argument(
        '--ignore',
        help='Ignore rules file'
    )
    parser.add_argument(
        '--fail-on',
        choices=['critical', 'high', 'medium', 'low'],
        help='Fail if vulnerability at or above this severity'
    )
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Verbose output'
    )

    args = parser.parse_args()

    checker = DepChecker(ignore_file=args.ignore)

    for path in args.paths:
        checker.scan_path(path)

    report = checker.report(format=args.format, output=args.output)

    if not args.output:
        print(report)

    if args.fail_on:
        severity_levels = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}
        threshold = severity_levels.get(args.fail_on, 0)
        for vuln in checker.vulnerabilities:
            sev = vuln.get('vulnerability', {}).get('severity', '')
            if severity_levels.get(sev, 0) >= threshold:
                return 1

    return 0 if not checker.vulnerabilities else 1


if __name__ == '__main__':
    sys.exit(main())
