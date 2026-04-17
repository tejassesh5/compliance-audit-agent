import json
from .base import BaseParser


class JSONParser(BaseParser):
    def parse(self) -> dict:
        return json.loads(self.read())
