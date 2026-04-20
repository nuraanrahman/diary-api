from datetime import datetime
from typing import Optional
from sqlmodel import Field, SQLModel
from pydantic import EmailStr
from enum import Enum


# --- Enums ---

class Mood(str, Enum):
    happy = "happy"
    sad = "sad"
    neutral = "neutral"
    excited = "excited"
    anxious = "anxious"


# --- Database Table Models ---

class User(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    email: str = Field(unique=True, index=True)
    hashed_password: str
    created_at: datetime = Field(default_factory=datetime.utcnow)


class DiaryEntry(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    user_id: int = Field(foreign_key="user.id")
    title: str
    content: str
    mood: str
    created_at: datetime = Field(default_factory=datetime.utcnow)


# --- Request Models (what clients send us) ---

class UserCreate(SQLModel):
    email: EmailStr
    password: str


class UserLogin(SQLModel):
    email: EmailStr
    password: str


class DiaryEntryCreate(SQLModel):
    title: str
    content: str
    mood: Mood


class DiaryEntryUpdate(SQLModel):
    title: Optional[str] = None
    content: Optional[str] = None
    mood: Optional[Mood] = None


# --- Response Models (what we send back — never include hashed_password) ---

class UserResponse(SQLModel):
    id: int
    email: str
    created_at: datetime


class Token(SQLModel):
    access_token: str
    token_type: str = "bearer"


class DiaryEntryResponse(SQLModel):
    id: int
    user_id: int
    title: str
    content: str
    mood: str
    created_at: datetime
