from abc import ABC, abstractmethod
from pathlib import Path


class BaseParser(ABC):
    def __init__(self, path: str):
        self.path = Path(path)

    @abstractmethod
    def parse(self) -> dict:
        """Return parsed config as a dict."""
        ...

    def read(self) -> str:
        return self.path.read_text(encoding="utf-8")
