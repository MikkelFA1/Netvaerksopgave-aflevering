import sys
import random
import sqlite3
import json
from pathlib import Path
from statistics import mean

mode = sys.argv[1]
out = Path(sys.argv[2])
random.seed(42)

users = [
    {
        "id": i,
        "username": f"Player_{i:02d}",
        "messages": random.randint(0, 200),
        "latency": round(random.uniform(10, 180), 2),
        "online": random.choice([True, False])
    }
    for i in range(1, 51)
]

unique_names = {u["username"] for u in users}

print("Deltagere:", len(users))
print("Unikke brugernavne:", len(unique_names))
print("Online:", sum(u["online"] for u in users))
print("Gennemsnitlig svartid:", round(
    mean(u["latency"] for u in users), 2), "ms")
print("Beskeder i alt:", sum(u["messages"] for u in users))

(out / "participants.json").write_text(
    json.dumps(users, indent=2)
)

if mode == "sql":
    threshold = float(sys.argv[3]) if len(sys.argv) > 3 else 100

    with sqlite3.connect(out / "participants.db") as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS participants (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL,
                messages INTEGER,
                latency REAL,
                online INTEGER
            )
        """)
        db.execute("DELETE FROM participants")
        db.executemany(
            "INSERT INTO participants VALUES (?, ?, ?, ?, ?)",
            [(u["id"], u["username"], u["messages"],
              u["latency"], u["online"]) for u in users]
        )

        queries = [
            ("Online deltagere",
             "SELECT * FROM participants WHERE online = ?", (1,)),
            ("Svartid over tærskel",
             "SELECT * FROM participants WHERE latency > ?",
             (threshold,)),
            ("Sorteret efter beskeder",
             "SELECT * FROM participants ORDER BY messages DESC", ()),
            ("Gennemsnitlig svartid",
             "SELECT AVG(latency) FROM participants", ())
        ]

        for title, query, params in queries:
            print("\n", title)
            for row in db.execute(query, params):
                print(row)
