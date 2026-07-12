"""Package data model."""
from dataclasses import dataclass
from typing import Optional


@dataclass
class Package:
    """Represents a software package dependency."""
    name: str
    version: str
    ecosystem: str
    file: str
    description: Optional[str] = None
    homepage: Optional[str] = None
    license: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            'name': self.name,
            'version': self.version,
            'ecosystem': self.ecosystem,
            'file': self.file,
            'description': self.description,
            'homepage': self.homepage,
            'license': self.license
        }

    def __str__(self) -> str:
        return f"{self.name}@{self.version} ({self.ecosystem})"
