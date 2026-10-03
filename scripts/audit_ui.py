import re

with open("dashboard/templates/index.html", "r", encoding="utf-8") as f:
    content = f.read()

# Find elements with cursor-pointer
cursor_pattern = re.compile(r'<([a-z0-9]+)\b([^>]*class=["\'][^"\']*cursor-pointer[^"\']*["\'][^>]*)>(.*?)</\1>', re.DOTALL | re.IGNORECASE)
cursor_matches = list(cursor_pattern.finditer(content))

dead_clicks = []
for m in cursor_matches:
    tag = m.group(1).lower()
    attrs = m.group(2)
    inner = re.sub(r'<[^>]+>', ' ', m.group(3)).strip()
    inner = ' '.join(inner.split())[:60]
    
    if tag in ['a', 'label', 'input', 'select']:
        continue
    if 'onclick' not in attrs.lower():
        id_m = re.search(r'id=["\']([^"\']+)["\']', attrs)
        dead_clicks.append((tag, id_m.group(1) if id_m else None, inner))

print(f"Total cursor-pointer elements: {len(cursor_matches)}, Without onclick: {len(dead_clicks)}")
for tag, el_id, text in dead_clicks:
    print(f" - <{tag}> ID: {el_id} | Text: {text!r}")
