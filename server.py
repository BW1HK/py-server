from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel
import hashlib
import secrets
import json
from pathlib import Path

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_headers=["*"],
    allow_methods=["*"]
)

BASE_DIR = Path(__file__).parent
DATA_FILE = BASE_DIR / "data.json"
INDEX_FILE = BASE_DIR / "index.html"


class Kirish_turi(BaseModel):
    login: str
    parol: str


def parolni_hashla(parol: str, salt: str | None = None):
    salt = salt or secrets.token_hex(16)
    hash_parol = hashlib.pbkdf2_hmac(
        "sha256",
        parol.encode(),
        salt.encode(),
        100_000
    ).hex()
    return hash_parol, salt


def malumotlarni_saqlash(malumotlar):
    DATA_FILE.write_text(
        json.dumps(malumotlar, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )


def malumotlarni_oqish():
    if not DATA_FILE.exists():
        malumotlarni_saqlash({"users": {}})
    return json.loads(DATA_FILE.read_text(encoding="utf-8"))


@app.get("/ping")
def ping():
    return {"natija": "server ishlayapti!"}


@app.post("/login")
def login(malumot: Kirish_turi):
    login_nomi = malumot.login.strip()
    users = malumotlarni_oqish()["users"]

    # Login bor-yo'qligini bildirmaslik uchun bitta xabar
    xato = {"natija": "Login yoki parol noto'g'ri."}

    if login_nomi not in users:
        return xato

    kiritilgan_hash, _ = parolni_hashla(malumot.parol, users[login_nomi]["salt"])

    if not secrets.compare_digest(kiritilgan_hash, users[login_nomi]["parol"]):
        return xato

    return {"natija": "Akkauntga kirdingiz!"}


@app.post("/register")
def register(malumot: Kirish_turi):
    login_nomi = malumot.login.strip()
    parol = malumot.parol

    if not login_nomi or not parol:
        return {"natija": "Login va parol kiriting"}

    malumotlar = malumotlarni_oqish()
    users = malumotlar["users"]

    if login_nomi in users:
        return {"natija": "Bu login band"}

    hash_parol, salt = parolni_hashla(parol)
    users[login_nomi] = {"parol": hash_parol, "salt": salt}
    malumotlarni_saqlash(malumotlar)

    return {"natija": "Ro'yxatdan o'tdingiz!"}


# DIQQAT: bu route doim eng oxirida tursin
@app.get("/{full_path:path}")
def index_sahifa(full_path: str):
    return FileResponse(INDEX_FILE)