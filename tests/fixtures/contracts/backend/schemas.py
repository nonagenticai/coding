# Attribution: translated from nonagenticai/contract_scanner_service
# tests/unit/test_scanner.py MOCK_SCHEMA.

from pydantic import BaseModel


class FooRequest(BaseModel):
    name: str
    description: str


class FooResponse(BaseModel):
    id: str
    name: str
