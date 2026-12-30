"""Demo attack: act as a hacked server and flip one byte of the newest stored file."""
import sqlite3

con = sqlite3.connect("instance/securebox.db")
row = con.execute("SELECT id, name, data FROM files ORDER BY id DESC LIMIT 1").fetchone()
if not row:
    raise SystemExit("Upload a file first.")
data = bytearray(row[2])
data[0] ^= 1
con.execute("UPDATE files SET data=? WHERE id=?", (bytes(data), row[0]))
con.commit()
print(f"Modified '{row[1]}'. Now try to download it in the browser.")
