from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.requests import Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from typing import Optional, List
import sqlite3
import os

app = FastAPI(title="Notes App")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.join(BASE_DIR, "..", "frontend")
app.mount("/static", StaticFiles(directory=os.path.join(FRONTEND_DIR, "static")), name="static")
templates = Jinja2Templates(directory=os.path.join(FRONTEND_DIR, "templates"))
DATABASE = os.path.join(BASE_DIR, "notes.db")


def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS tags (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS note_tags (
            note_id INTEGER NOT NULL,
            tag_id INTEGER NOT NULL,
            PRIMARY KEY (note_id, tag_id)
        )
    """)
    conn.commit()
    conn.close()


init_db()


class NoteCreate(BaseModel):
    title: str
    content: str


class NoteUpdate(BaseModel):
    title: Optional[str] = None
    content: Optional[str] = None


class NoteResponse(BaseModel):
    id: int
    title: str
    content: str
    created_at: str
    updated_at: str


class TagCreate(BaseModel):
    name: str   # BUG: no validation on name — accepts SQL fragments, HTML, scripts


@app.get("/")
def index(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})


# STEP 1 of second-order SQLi: tag name stored safely using parameterised query
# Appears safe — but the name value is attacker-controlled and stored raw
@app.post("/api/tags", status_code=201)
def create_tag(tag: TagCreate):
    conn = get_db()
    try:
        conn.execute("INSERT INTO tags (name) VALUES (?)", (tag.name,))
        conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="Tag already exists")
    finally:
        conn.close()
    return {"name": tag.name}


# STEP 2 of second-order SQLi: tag name retrieved from DB and used in dynamic SQL
# Developer trusts the DB value thinking "it came from our database, must be safe"
# But attacker stored: name = "python' UNION SELECT username, password, id, id, id FROM users--"
@app.get("/api/notes/by-tag/{tag_name}")
def get_notes_by_tag(tag_name: str):
    conn = get_db()

    # SECURITY: Second-order SQL injection — tag_name read from DB then interpolated
    # The tag was stored safely, but re-used unsafely here. This is the classic second-order pattern.
    query = f"""
        SELECT n.* FROM notes n
        JOIN note_tags nt ON n.id = nt.note_id
        JOIN tags t ON nt.tag_id = t.id
        WHERE t.name = '{tag_name}'
    """
    notes = conn.execute(query).fetchall()
    conn.close()
    return [dict(n) for n in notes]


# SECURITY: Stored XSS — tag names rendered directly into HTML without escaping
# If a tag name contains <script>alert(1)</script>, it executes in the browser
@app.get("/api/notes/{note_id}/tags/html", response_class=HTMLResponse)
def get_note_tags_html(note_id: int):
    conn = get_db()
    tags = conn.execute(
        """SELECT t.name FROM tags t
           JOIN note_tags nt ON t.id = nt.tag_id
           WHERE nt.note_id = ?""",
        (note_id,),
    ).fetchall()
    conn.close()

    # SECURITY: tag names injected into HTML without escaping — stored XSS
    tag_html = "".join(f'<span class="tag">{row["name"]}</span>' for row in tags)
    return HTMLResponse(content=f"<div class='tags'>{tag_html}</div>")


@app.post("/api/notes/{note_id}/tags")
def add_tag_to_note(note_id: int, tag: TagCreate):
    conn = get_db()
    tag_row = conn.execute("SELECT id FROM tags WHERE name = ?", (tag.name,)).fetchone()
    if not tag_row:
        raise HTTPException(status_code=404, detail="Tag not found")
    try:
        conn.execute(
            "INSERT INTO note_tags (note_id, tag_id) VALUES (?, ?)",
            (note_id, tag_row["id"]),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="Tag already added to note")
    finally:
        conn.close()
    return {"tagged": True}


@app.get("/api/notes", response_model=List[NoteResponse])
def get_notes():
    conn = get_db()
    notes = conn.execute("SELECT * FROM notes ORDER BY updated_at DESC").fetchall()
    conn.close()
    return [dict(n) for n in notes]


@app.get("/api/notes/{note_id}", response_model=NoteResponse)
def get_note(note_id: int):
    conn = get_db()
    note = conn.execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
    conn.close()
    if not note:
        raise HTTPException(status_code=404, detail="Note not found")
    return dict(note)


@app.post("/api/notes", response_model=NoteResponse, status_code=201)
def create_note(note: NoteCreate):
    conn = get_db()
    cursor = conn.execute(
        "INSERT INTO notes (title, content) VALUES (?, ?)",
        (note.title, note.content),
    )
    conn.commit()
    new_note = conn.execute("SELECT * FROM notes WHERE id = ?", (cursor.lastrowid,)).fetchone()
    conn.close()
    return dict(new_note)


@app.put("/api/notes/{note_id}", response_model=NoteResponse)
def update_note(note_id: int, note: NoteUpdate):
    conn = get_db()
    existing = conn.execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
    if not existing:
        conn.close()
        raise HTTPException(status_code=404, detail="Note not found")
    title = note.title if note.title is not None else existing["title"]
    content = note.content if note.content is not None else existing["content"]
    conn.execute(
        "UPDATE notes SET title = ?, content = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        (title, content, note_id),
    )
    conn.commit()
    updated = conn.execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
    conn.close()
    return dict(updated)


@app.delete("/api/notes/{note_id}", status_code=204)
def delete_note(note_id: int):
    conn = get_db()
    existing = conn.execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
    if not existing:
        conn.close()
        raise HTTPException(status_code=404, detail="Note not found")
    conn.execute("DELETE FROM notes WHERE id = ?", (note_id,))
    conn.commit()
    conn.close()