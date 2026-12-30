"""Deterministic demo data: 1,284 students, 8 courses, 3 demo accounts."""
import os
import random
import secrets
from datetime import datetime, timedelta, timezone

import bcrypt
import pyotp

from . import config
from .db import connect, init_schema
from .security.crypto import encrypt

FIRST_NAMES = [
    "Ahmed", "Mohamed", "Omar", "Youssef", "Karim", "Hassan", "Ali", "Mahmoud",
    "Nour", "Salma", "Mariam", "Farida", "Hana", "Yara", "Dina", "Aya",
    "Mostafa", "Tarek", "Sherif", "Nada", "Rania", "Heba", "Amr", "Khaled",
    "Laila", "Ghada", "Basma", "Ramy", "Hisham", "Zeinab", "Ibrahim", "Menna",
]
LAST_NAMES = [
    "Ayman", "El-Sayed", "Hassan", "Fahmy", "Abdel-Rahman", "Mostafa", "Kamal",
    "Nabil", "Ragab", "Shoukry", "Zaki", "El-Masry", "Helal", "Iskander",
    "Sabry", "Tawfik", "Wahba", "Younis", "Gaber", "Halim", "Rashad", "Fouad",
]
COURSES = [
    ("SEC304", "Secure Programming", 3),
    ("SEC301", "Operating Systems Security", 3),
    ("SEC302", "Database Systems", 3),
    ("SEC303", "Computer Networks", 3),
    ("SEC305", "Cryptography Fundamentals", 3),
    ("SEC306", "Web Application Security", 4),
    ("SEC307", "Software Engineering", 3),
    ("SEC308", "Digital Forensics", 3),
]
DEMO = [
    # email, password env var, fallback, role, full name, mfa
    ("admin@ssms.edu", "SSMS_ADMIN_PASSWORD", "Admin#Demo2026", "admin",
     "System Administrator", True),
    ("doctor@ssms.edu", "SSMS_DOCTOR_PASSWORD", "Doctor#Demo2026", "doctor",
     "Dr. Hala Mansour", True),
    ("student@ssms.edu", "SSMS_STUDENT_PASSWORD", "Student#Demo2026", "student",
     "Mohamed Ayman", False),
]


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"),
                         bcrypt.gensalt(rounds=config.BCRYPT_ROUNDS)).decode("utf-8")


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def seed(conn=None, quiet: bool = False) -> dict:
    """Populate an empty database. Safe to call twice: it returns early."""
    own = conn is None
    conn = conn or connect()
    init_schema(conn)
    cur = conn.execute("SELECT COUNT(*) FROM students")
    existing = cur.fetchone()[0]
    cur.close()
    if existing:
        if own:
            conn.close()
        return {"seeded": False, "students": existing}

    rnd = random.Random(404)
    now = datetime.now(timezone.utc)

    # ---- courses -----------------------------------------------------------
    course_ids = {}
    for code, title, credits in COURSES:
        cur = conn.execute(
            "INSERT INTO courses (code, title, credits) VALUES (?, ?, ?)",
            (code, title, credits))
        course_ids[code] = cur.lastrowid

    # ---- students ----------------------------------------------------------
    rows = []
    for i in range(1284):
        code = str(2024001 + i)
        first = FIRST_NAMES[i % len(FIRST_NAMES)]
        last = LAST_NAMES[(i * 7 + 3) % len(LAST_NAMES)]
        name = f"{first} {last}"
        email = f"{first.lower()}.{last.lower().replace('-', '')}{code[-4:]}@student.ssms.edu"
        level = 1 + (i % 4)
        status = "active"
        if i % 37 == 5:
            status = "suspended"
        elif i % 53 == 11:
            status = "graduated"
        dob = f"200{2 + (i % 4)}-{(i % 12) + 1:02d}-{(i % 27) + 1:02d}"
        phone = f"01{1 + (i % 3)}{rnd.randint(10000000, 99999999)}"
        rows.append((
            code, name, email, level, status, dob,
            encrypt(phone), phone[-4:], encrypt(f"2{i:013d}"),
            _iso(now - timedelta(days=rnd.randint(30, 900))),
        ))
    conn.executemany(
        """INSERT INTO students
           (student_code, full_name, email, level, status, dob,
            phone_enc, phone_last4, national_id_enc, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""", rows)

    # ---- enrollments and grades -------------------------------------------
    student_ids = [r[0] for r in conn.execute("SELECT id FROM students").fetchall()]
    enrol = []
    grade_rows = []
    for sid in student_ids:
        picks = rnd.sample(list(course_ids.values()), rnd.randint(2, 3))
        for cid in picks:
            enrol.append((sid, cid))
            if rnd.random() < 0.82:
                grade_rows.append((sid, cid, round(rnd.uniform(45, 99), 1)))
    conn.executemany(
        "INSERT OR IGNORE INTO enrollments (student_id, course_id) VALUES (?, ?)", enrol)
    conn.executemany(
        "INSERT OR IGNORE INTO grades (student_id, course_id, score) VALUES (?, ?, ?)",
        grade_rows)

    # ---- accounts ----------------------------------------------------------
    demo_student_id = conn.execute(
        "SELECT id FROM students WHERE student_code = ?", ("2024001",)).fetchone()[0]
    lines = []
    for email, env_name, fallback, role, full_name, mfa in DEMO:
        password = os.environ.get(env_name, fallback)
        secret = pyotp.random_base32()
        student_id = demo_student_id if role == "student" else None
        conn.execute(
            """INSERT INTO users
               (email, password_hash, full_name, role, student_id,
                mfa_secret_enc, mfa_enabled)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (email, hash_password(password), full_name, role, student_id,
             encrypt(secret), 1 if mfa else 0))
        lines.append(f"{role:8s} {email:22s} password: {password}  "
                     f"TOTP secret: {secret if mfa else '(MFA off)'}")

    # Give the demo doctor the catalogue, so "courses I teach" is true on a fresh
    # install and the grade-entry page has something to grade.
    doctor_id = conn.execute("SELECT id FROM users WHERE role = 'doctor' ORDER BY id LIMIT 1").fetchone()
    if doctor_id:
        conn.execute("UPDATE courses SET doctor_id = ? WHERE doctor_id IS NULL", (doctor_id[0],))
    conn.commit()

    # The demo credentials live in instance/ (0600), never in the repository.
    cred_file = config.INSTANCE_DIR / "demo_accounts.txt"
    cred_file.write_text(
        "Demo accounts (generated by seed.py at "
        + _iso(now) + ")\n\n" + "\n".join(lines)
        + "\n\nCurrent TOTP code:  python run.py demo-code admin\n", encoding="utf-8")
    os.chmod(cred_file, 0o600)

    if not quiet:
        print("Seeded 1,284 students, 8 courses and 3 demo accounts.")
        for line in lines:
            print("  " + line)
    if own:
        conn.close()
    return {"seeded": True, "students": 1284}
