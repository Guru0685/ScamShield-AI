
import sqlite3

connection = sqlite3.connect("scamshield.db")

cursor = connection.cursor()

cursor.execute("""
    SELECT name
    FROM sqlite_master
    WHERE type = 'table'
""")

tables = cursor.fetchall()

print("\nSCAMSHIELD DATABASE TABLES:")

for table in tables:
    print("-", table[0])

print("\nTotal tables:", len(tables))

connection.close()
