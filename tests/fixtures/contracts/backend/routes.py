# Attribution: translated from nonagenticai/contract_scanner_service
# tests/unit/test_scanner.py MOCK_ROUTES.

from fastapi import APIRouter

router = APIRouter(prefix="/api")


@router.post("/foo")
async def create(body: FooRequest):
    pass


@router.get("/foo/{id}")
async def get(id: str):
    pass
