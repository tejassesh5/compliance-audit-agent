import hcl2
from .base import BaseParser


class TerraformParser(BaseParser):
    def parse(self) -> dict:
        with open(self.path, "r", encoding="utf-8") as f:
            return hcl2.load(f) or {}
