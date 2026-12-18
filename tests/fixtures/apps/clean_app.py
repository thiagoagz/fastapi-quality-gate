"""A well-behaved FastAPI application: the reference for "no problems"."""

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel

app = FastAPI(title="Clean API", version="1.0.0", description="Reference API without findings.")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://app.example.com"],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
)

oauth2 = OAuth2PasswordBearer(tokenUrl="token")
AUTH_ERRORS = {401: {"description": "Not authenticated"}, 403: {"description": "Not allowed"}}


class Token(BaseModel):
    access_token: str
    token_type: str


class UserOut(BaseModel):
    id: int
    email: str


class UserCreate(BaseModel):
    email: str
    password: str


@app.post("/token", response_model=Token, operation_id="login", description="Exchange credentials for a token.")
def login(form: OAuth2PasswordRequestForm = Depends()) -> Token:
    """Log in."""
    return Token(access_token="x", token_type="bearer")


@app.get(
    "/users/me",
    response_model=UserOut,
    operation_id="read_current_user",
    description="Return the authenticated user.",
    dependencies=[Depends(oauth2)],
    responses=AUTH_ERRORS,
)
def read_current_user() -> UserOut:
    """Current user."""
    return UserOut(id=1, email="a@example.com")


@app.get(
    "/users/{user_id}",
    response_model=UserOut,
    operation_id="read_user",
    description="Return a user by id.",
    dependencies=[Depends(oauth2)],
    responses=AUTH_ERRORS,
)
def read_user(user_id: int) -> UserOut:
    """User by id."""
    return UserOut(id=user_id, email="a@example.com")


@app.post(
    "/users",
    response_model=UserOut,
    status_code=201,
    operation_id="create_user",
    description="Create a user.",
    dependencies=[Depends(oauth2)],
    responses=AUTH_ERRORS,
)
def create_user(user: UserCreate) -> UserOut:
    """Create."""
    return UserOut(id=2, email=user.email)
