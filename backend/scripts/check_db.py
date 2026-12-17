import sqlite3
conn = sqlite3.connect('data/naica.db')
conn.row_factory = sqlite3.Row

print('=== CONFIGS collectees ===')
for r in conn.execute('SELECT d.hostname, d.site, c.collected_at FROM configs c JOIN devices d ON d.id=c.device_id ORDER BY c.collected_at').fetchall():
    print(dict(r))

print('\n=== FINDINGS par device ===')
for r in conn.execute('SELECT d.hostname, f.severity, COUNT(*) as n FROM findings f JOIN devices d ON d.id=f.device_id GROUP BY d.hostname, f.severity ORDER BY d.hostname').fetchall():
    print(dict(r))

llm_count = conn.execute("SELECT COUNT(*) FROM findings WHERE llm_context IS NOT NULL AND llm_context != ''").fetchone()[0]
print(f'\nLLM analyses: {llm_count}')
