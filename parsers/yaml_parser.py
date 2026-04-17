import yaml
from .base import BaseParser


class YAMLParser(BaseParser):
    def parse(self) -> dict:
        return yaml.safe_load(self.read()) or {}
