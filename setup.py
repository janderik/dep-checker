from setuptools import setup, find_packages

setup(
    name="dep-checker",
    version="1.0.0",
    packages=find_packages(),
    install_requires=[
        "click>=8.0.0",
        "pyyaml>=6.0",
    ],
    entry_points={
        "console_scripts": [
            "depcheck=cli:main",
        ],
    },
    author="janderik",
    description="Check dependencies for known vulnerabilities",
    python_requires=">=3.8",
)
