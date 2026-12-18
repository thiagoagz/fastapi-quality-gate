"""A small FastAPI application used by the documentation and the test-suite.

Analyse it with::

    fqg check --app app:app --app-dir examples/shop_api
    fqg check --app app:app --app-dir examples/shop_api --format sarif -o fqg.sarif

Importing this module only builds the application object; nothing else runs.
"""

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel

app = FastAPI(title="Shop API", version="1.4.0", description="Example API for FastAPI Quality Gate.")
oauth2 = OAuth2PasswordBearer(tokenUrl="token")
AUTH_ERRORS = {401: {"description": "Not authenticated"}, 403: {"description": "Not allowed"}}


class Product(BaseModel):
    id: int
    name: str
    price_cents: int


class ProductIn(BaseModel):
    name: str
    price_cents: int


PRODUCTS: dict[int, Product] = {}


@app.get("/products", operation_id="list_products", summary="List products", response_model=list[Product])
def list_products() -> list[Product]:
    """Return every product."""
    return list(PRODUCTS.values())


@app.get("/products/{product_id}", operation_id="get_product", summary="Get a product", response_model=Product)
def get_product(product_id: int) -> Product:
    """Return one product."""
    if product_id not in PRODUCTS:
        raise HTTPException(status_code=404, detail="not found")
    return PRODUCTS[product_id]


@app.post(
    "/products",
    operation_id="create_product",
    summary="Create a product",
    response_model=Product,
    responses=AUTH_ERRORS,
    dependencies=[Depends(oauth2)],
)
def create_product(payload: ProductIn) -> Product:
    """Create a product (authentication required)."""
    product = Product(id=len(PRODUCTS) + 1, **payload.model_dump())
    PRODUCTS[product.id] = product
    return product
