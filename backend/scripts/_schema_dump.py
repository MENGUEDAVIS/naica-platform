import sqlite3
from pathlib import Path
c = sqlite3.connect(str(Path(__file__).resolve().parent.parent / "data" / "naica.db"))
print("TABLES:")
for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY 1"):
    print(" ", r[0])
print("\nDEVICES COLS:")
for x in c.execute("PRAGMA table_info(devices)"):
    print(" ", x[1], x[2])
print("\nFINDINGS COLS:")
for x in c.execute("PRAGMA table_info(findings)"):
    print(" ", x[1], x[2])
