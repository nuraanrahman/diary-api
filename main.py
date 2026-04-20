from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, status
from sqlmodel import Session, select

from auth import create_access_token, get_current_user, hash_password, verify_password
from database import create_db_and_tables, get_session
from models import (
    DiaryEntry,
    DiaryEntryCreate,
    DiaryEntryResponse,
    DiaryEntryUpdate,
    Mood,
    Token,
    User,
    UserCreate,
    UserLogin,
    UserResponse,
)

@asynccontextmanager
async def lifespan(_: FastAPI):
    """Create all DB tables on startup."""
    create_db_and_tables()
    yield


app = FastAPI(title="Secure Diary API", version="1.0.0", lifespan=lifespan)


# ---------------------------------------------------------------------------
# Auth routes
# ---------------------------------------------------------------------------

@app.post("/signup", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def signup(user_in: UserCreate, session: Session = Depends(get_session)):
    """
    Register a new user.
    We check for duplicate emails BEFORE hashing so we don't waste CPU on bcrypt
    for a request we're about to reject anyway.
    """
    existing = session.exec(select(User).where(User.email == user_in.email)).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email already registered",
        )

    user = User(
        email=user_in.email,
        hashed_password=hash_password(user_in.password),
    )
    session.add(user)
    session.commit()
    session.refresh(user)
    return user


@app.post("/login", response_model=Token)
def login(user_in: UserLogin, session: Session = Depends(get_session)):
    """
    Authenticate and return a JWT.
    We use a deliberately vague error message so attackers can't tell whether
    the email exists or the password was wrong.
    """
    user = session.exec(select(User).where(User.email == user_in.email)).first()
    if not user or not verify_password(user_in.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    assert user.id is not None
    token = create_access_token(user.id)
    return Token(access_token=token)


@app.get("/me", response_model=UserResponse)
def get_me(current_user: User = Depends(get_current_user)):
    """Return the currently authenticated user's profile."""
    return current_user


# ---------------------------------------------------------------------------
# Diary entry routes — all protected
# ---------------------------------------------------------------------------

@app.post("/entries", response_model=DiaryEntryResponse, status_code=status.HTTP_201_CREATED)
def create_entry(
    entry_in: DiaryEntryCreate,
    session: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """Create a new diary entry for the current user."""
    assert current_user.id is not None
    entry = DiaryEntry(
        user_id=current_user.id,
        title=entry_in.title,
        content=entry_in.content,
        mood=entry_in.mood.value,
    )
    session.add(entry)
    session.commit()
    session.refresh(entry)
    return entry


@app.get("/entries", response_model=list[DiaryEntryResponse])
def list_entries(
    session: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """List all diary entries belonging to the current user only."""
    entries = session.exec(
        select(DiaryEntry).where(DiaryEntry.user_id == current_user.id)
    ).all()
    return entries


@app.get("/entries/by_mood/{mood}", response_model=list[DiaryEntryResponse])
def list_entries_by_mood(
    mood: Mood,
    session: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """
    Filter the current user's entries by mood.
    IMPORTANT: This route must be declared BEFORE /entries/{entry_id} so FastAPI
    doesn't treat "by_mood" as an integer entry_id.
    """
    entries = session.exec(
        select(DiaryEntry).where(
            DiaryEntry.user_id == current_user.id,
            DiaryEntry.mood == mood.value,
        )
    ).all()
    return entries


@app.get("/entries/{entry_id}", response_model=DiaryEntryResponse)
def get_entry(
    entry_id: int,
    session: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """
    Get a single diary entry.
    We return 404 even when the entry exists but belongs to another user.
    Returning 403 would leak the fact that the entry exists — a privacy violation.
    """
    entry = session.get(DiaryEntry, entry_id)
    if not entry or entry.user_id != current_user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Entry not found")
    return entry


@app.put("/entries/{entry_id}", response_model=DiaryEntryResponse)
def update_entry(
    entry_id: int,
    entry_in: DiaryEntryUpdate,
    session: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """Update a diary entry. Only the owner can update it."""
    entry = session.get(DiaryEntry, entry_id)
    if not entry or entry.user_id != current_user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Entry not found")

    # Only update fields that were actually provided (partial update pattern)
    if entry_in.title is not None:
        entry.title = entry_in.title
    if entry_in.content is not None:
        entry.content = entry_in.content
    if entry_in.mood is not None:
        entry.mood = entry_in.mood.value

    session.add(entry)
    session.commit()
    session.refresh(entry)
    return entry


@app.delete("/entries/{entry_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_entry(
    entry_id: int,
    session: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """Delete a diary entry. Only the owner can delete it."""
    entry = session.get(DiaryEntry, entry_id)
    if not entry or entry.user_id != current_user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Entry not found")

    session.delete(entry)
    session.commit()
