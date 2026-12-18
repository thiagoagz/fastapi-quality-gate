"""A FastAPI application with many deliberate problems."""

from fastapi import Body, Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel

app = FastAPI(
    title="Messy API",
    version="0.0.1",
    debug=True,
    servers=[{"url": "http://api.example.com"}],
)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
oauth2 = OAuth2PasswordBearer(tokenUrl="token")


class UserOut(BaseModel):
    id: int
    email: str
    hashed_password: str
    cpf: str


@app.get("/users/{user_id}", operation_id="same", response_model=UserOut, dependencies=[Depends(oauth2)])
def read_user(user_id: int) -> UserOut: ...


@app.get("/users/{id}", operation_id="same")
def read_user_again(id: int): ...


@app.get("/items/{item_id}")
def read_item(item_id: str): ...


@app.get("/items/me")
def read_me(): ...


@app.post("/items", include_in_schema=False)
def hidden_create(): ...


@app.delete("/items/{item_id}")
def delete_item(item_id: str): ...


@app.get("/search")
def search(api_key: str, body: dict = Body(...)): ...
