from fastapi import APIRouter, Depends
router = APIRouter(prefix="/items")

@router.get("/{item_id}")
async def read_item(item_id: int, user=Depends(get_current_user)):
    return {}

@router.post("/")
def create_item(item: ItemCreate):
    return {}
