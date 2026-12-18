# Attribution: translated from nonagenticai/contract_scanner_service
# tests/unit/test_scanner.py MOCK_CLIENT. Exercises the self._request helper and dict payload.


class FooClient:
    async def create(self):
        return await self._request("POST", "/api/foo", json={"name": "test"})

    async def get(self, item_id):
        return await self._request("GET", f"/api/foo/{item_id}")
